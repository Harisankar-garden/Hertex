package envelope

// Integration coverage for the AWS KMS KeyWrapper against a real KMS API.
//
// It is skipped unless TEST_KMS_ENDPOINT is set, exactly like the PostgreSQL
// and S3 integration suites. A LocalStack container (or any KMS-compatible
// endpoint) is enough:
//
//	TEST_KMS_ENDPOINT='http://127.0.0.1:4566' \
//	TEST_KMS_ACCESS_KEY=test TEST_KMS_SECRET_KEY=test \
//	go test ./internal/envelope -run Integration -v -count=1
//
// The test creates its own key so a previous run cannot make it pass.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

func kmsIntegrationEnv(t *testing.T) (endpoint, region, accessKey, secretKey string) {
	t.Helper()
	endpoint = strings.TrimRight(os.Getenv("TEST_KMS_ENDPOINT"), "/")
	if endpoint == "" {
		t.Skip("set TEST_KMS_ENDPOINT to run the AWS KMS integration tests")
	}
	region = os.Getenv("TEST_KMS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	accessKey = os.Getenv("TEST_KMS_ACCESS_KEY")
	if accessKey == "" {
		accessKey = "test"
	}
	secretKey = os.Getenv("TEST_KMS_SECRET_KEY")
	if secretKey == "" {
		secretKey = "test"
	}
	return endpoint, region, accessKey, secretKey
}

// createKMSKey builds a direct client (the wrapper does not expose key
// administration) and creates a fresh key for this run.
func createKMSKey(t *testing.T, endpoint, region, accessKey, secretKey string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	awsConfig, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
		),
	)
	if err != nil {
		t.Fatalf("load AWS config: %v", err)
	}
	client := kms.NewFromConfig(awsConfig, func(options *kms.Options) {
		options.EndpointResolver = kms.EndpointResolverFunc(
			func(signingRegion string, _ kms.EndpointResolverOptions) (aws.Endpoint, error) {
				return aws.Endpoint{
					URL:               endpoint,
					HostnameImmutable: true,
					SigningRegion:     signingRegion,
				}, nil
			},
		)
	})

	output, err := client.CreateKey(ctx, &kms.CreateKeyInput{
		Description: aws.String(fmt.Sprintf("esp-envelope-test-%d", time.Now().UnixNano())),
	})
	if err != nil {
		t.Fatalf("create KMS key: %v", err)
	}
	keyID := aws.ToString(output.KeyMetadata.KeyId)
	if keyID == "" {
		t.Fatal("KMS returned an empty key id")
	}
	return keyID
}

func TestIntegrationAWSKMSWrapUnwrap(t *testing.T) {
	endpoint, region, accessKey, secretKey := kmsIntegrationEnv(t)
	keyID := createKMSKey(t, endpoint, region, accessKey, secretKey)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	wrapper, err := NewAWSKMS(ctx, AWSKMSConfig{
		KeyID:           keyID,
		Region:          region,
		Endpoint:        endpoint,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
	})
	if err != nil {
		t.Fatalf("NewAWSKMS: %v", err)
	}
	if wrapper.KeyID() != keyID {
		t.Fatalf("KeyID = %q, want %q", wrapper.KeyID(), keyID)
	}

	dek := make([]byte, dekSize)
	if _, err := rand.Read(dek); err != nil {
		t.Fatalf("random DEK: %v", err)
	}
	wrapped, err := wrapper.Wrap(ctx, testOrg, dek)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if len(wrapped) < 2 || wrapped[0] != awsWrappedVersion {
		t.Fatalf("wrapped blob is not version-tagged: %x", wrapped)
	}
	if bytes.Contains(wrapped, dek) {
		t.Fatal("wrapped blob contains the plaintext DEK")
	}

	got, err := wrapper.Unwrap(ctx, testOrg, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("unwrapped DEK differs from the original")
	}

	// The encryption context binds the blob to its organisation: KMS must
	// refuse to unwrap it for another org.
	if _, err := wrapper.Unwrap(ctx, "22222222-2222-2222-2222-222222222222", wrapped); err == nil {
		t.Fatal("a wrapped DEK from another organisation was unwrapped")
	}
}

func TestIntegrationAWSKMSManagerRoundTrip(t *testing.T) {
	endpoint, region, accessKey, secretKey := kmsIntegrationEnv(t)
	keyID := createKMSKey(t, endpoint, region, accessKey, secretKey)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	wrapper, err := NewAWSKMS(ctx, AWSKMSConfig{
		KeyID:           keyID,
		Region:          region,
		Endpoint:        endpoint,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
	})
	if err != nil {
		t.Fatalf("NewAWSKMS: %v", err)
	}

	store := newMemDEKStore()
	manager := NewManager(wrapper, store)
	plaintext := []byte(`{"usb":"block","network":"allow-list"}`)

	ciphertext, err := manager.Encrypt(ctx, testOrg, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}

	got, err := manager.Decrypt(ctx, testOrg, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: %q", got)
	}

	// A fresh manager sharing the store must recover the persisted DEK via
	// KMS, proving the wrapped form is durable rather than cached in memory.
	second := NewManager(wrapper, store)
	got, err = second.Decrypt(ctx, testOrg, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt with a second manager: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("second manager round-trip mismatch")
	}
}
