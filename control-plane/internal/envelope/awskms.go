package envelope

// AWS KMS-backed DEK wrapping.
//
// LocalKMS keeps the master key in the process, which is fine for a
// single-tenant self-hosted deployment but not for SaaS: a copy of the database
// plus the process environment would expose every organisation's DEK. This
// adapter instead asks AWS KMS (or a KMS-compatible endpoint) to wrap and
// unwrap the DEK, so the master key never leaves the HSM-backed service.
//
// Every request carries an encryption context binding the ciphertext to the
// organisation, exactly like LocalKMS's AAD. AWS refuses a Decrypt whose
// context does not match, so a wrapped DEK copied from one organisation's row
// into another's cannot be unwrapped.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

const (
	// awsWrappedVersion prefixes KMS ciphertext so a blob produced by a
	// different wrapper is rejected before it is sent to KMS.
	awsWrappedVersion byte = 2

	defaultKMSTimeout = 10 * time.Second
)

// AWSKMSConfig configures the AWS KMS KeyWrapper.
type AWSKMSConfig struct {
	// KeyID is the KMS key id, ARN, or alias (for example "alias/esp-org-deks").
	KeyID string

	// Region is the AWS region. It falls back to the SDK's environment/config
	// resolution when empty.
	Region string

	// Endpoint overrides the KMS endpoint for a compatible server or a local
	// emulator. Production should leave it empty.
	Endpoint string

	// AccessKeyID/SecretAccessKey/SessionToken are optional static credentials.
	// When empty, the AWS default credential chain is used (environment,
	// shared config, task role, instance metadata).
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string

	// Timeout bounds one Wrap or Unwrap call. It defaults to 10 seconds.
	Timeout time.Duration
}

// kmsAPI is the subset of the KMS client used by AWSKMS. It is an interface so
// the wrapper can be tested without a network.
type kmsAPI interface {
	Encrypt(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// AWSKMS wraps DEKs with AWS KMS. It implements KeyWrapper.
type AWSKMS struct {
	client  kmsAPI
	keyID   string
	timeout time.Duration
}

var _ KeyWrapper = (*AWSKMS)(nil)

// NewAWSKMS validates the configuration and builds a KMS client. No network
// call is made until the first Wrap or Unwrap.
func NewAWSKMS(ctx context.Context, cfg AWSKMSConfig) (*AWSKMS, error) {
	cfg.KeyID = strings.TrimSpace(cfg.KeyID)
	if cfg.KeyID == "" {
		return nil, errors.New("envelope: an AWS KMS key id is required")
	}
	if (cfg.AccessKeyID == "") != (cfg.SecretAccessKey == "") {
		return nil, errors.New("envelope: both an AWS access key id and secret access key are required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultKMSTimeout
	}

	loadOptions := []func(*awsconfig.LoadOptions) error{}
	if cfg.Region != "" {
		loadOptions = append(loadOptions, awsconfig.WithRegion(cfg.Region))
	}
	if cfg.AccessKeyID != "" {
		loadOptions = append(loadOptions, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken),
		))
	}

	awsConfig, err := awsconfig.LoadDefaultConfig(ctx, loadOptions...)
	if err != nil {
		return nil, fmt.Errorf("envelope: load AWS configuration: %w", err)
	}

	client := kms.NewFromConfig(awsConfig, func(options *kms.Options) {
		if cfg.Endpoint != "" {
			options.EndpointResolver = kms.EndpointResolverFunc(
				func(region string, _ kms.EndpointResolverOptions) (aws.Endpoint, error) {
					return aws.Endpoint{
						URL:               strings.TrimRight(cfg.Endpoint, "/"),
						HostnameImmutable: true,
						SigningRegion:     region,
					}, nil
				},
			)
		}
	})

	return &AWSKMS{client: client, keyID: cfg.KeyID, timeout: cfg.Timeout}, nil
}

// KeyID implements KeyWrapper.
func (k *AWSKMS) KeyID() string { return k.keyID }

// encryptionContext binds the wrapped DEK to one organisation.
func encryptionContext(orgID string) map[string]string {
	return map[string]string{"org_id": orgID}
}

// Wrap implements KeyWrapper.
func (k *AWSKMS) Wrap(ctx context.Context, orgID string, dek []byte) ([]byte, error) {
	if orgID == "" {
		return nil, errors.New("org id is required")
	}
	if len(dek) != dekSize {
		return nil, fmt.Errorf("invalid DEK length %d", len(dek))
	}

	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()

	output, err := k.client.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             aws.String(k.keyID),
		Plaintext:         dek,
		EncryptionContext: encryptionContext(orgID),
	})
	if err != nil {
		return nil, fmt.Errorf("envelope: KMS encrypt: %w", err)
	}
	if len(output.CiphertextBlob) == 0 {
		return nil, errors.New("envelope: KMS returned an empty ciphertext")
	}

	wrapped := make([]byte, 0, 1+len(output.CiphertextBlob))
	wrapped = append(wrapped, awsWrappedVersion)
	wrapped = append(wrapped, output.CiphertextBlob...)
	return wrapped, nil
}

// Unwrap implements KeyWrapper.
func (k *AWSKMS) Unwrap(ctx context.Context, orgID string, wrapped []byte) ([]byte, error) {
	if orgID == "" {
		return nil, errors.New("org id is required")
	}
	if len(wrapped) < 2 {
		return nil, errors.New("wrapped DEK is truncated")
	}
	if wrapped[0] != awsWrappedVersion {
		return nil, fmt.Errorf("unsupported wrapped DEK version %d (was it wrapped by a different KMS?)", wrapped[0])
	}

	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()

	output, err := k.client.Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob:    wrapped[1:],
		EncryptionContext: encryptionContext(orgID),
	})
	if err != nil {
		return nil, fmt.Errorf("envelope: KMS decrypt: %w", err)
	}
	if len(output.Plaintext) != dekSize {
		return nil, fmt.Errorf("envelope: KMS returned a DEK of %d bytes, want %d", len(output.Plaintext), dekSize)
	}
	return output.Plaintext, nil
}
