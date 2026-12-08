package anchor

// Construction of the S3 client used by the WORM sink.
//
// The AWS SDK does the credential resolution, request signing (SigV4) and
// error decoding, so the sink speaks plain S3 rather than a hand-rolled
// protocol. A custom endpoint is supported for S3-compatible servers such as
// MinIO or VersityGW, which is what the integration test runs against.

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// newS3Client builds an S3 client from the sink configuration.
//
// Static credentials are used when they are supplied; otherwise the AWS
// default credential chain applies (environment variables, the shared
// configuration file, ECS/EKS task roles, instance metadata).
func newS3Client(ctx context.Context, cfg S3Config) (s3API, error) {
	loadOptions := []func(*config.LoadOptions) error{
		config.WithRegion(cfg.Region),
	}
	if cfg.AccessKeyID != "" || cfg.SecretAccessKey != "" {
		if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
			return nil, fmt.Errorf("anchor: both an S3 access key and a secret key are required")
		}
		loadOptions = append(loadOptions, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		))
	}

	awsConfig, err := config.LoadDefaultConfig(ctx, loadOptions...)
	if err != nil {
		return nil, fmt.Errorf("anchor: load AWS configuration: %w", err)
	}

	client := s3.NewFromConfig(awsConfig, func(options *s3.Options) {
		options.UsePathStyle = cfg.ForcePathStyle
		if cfg.Endpoint != "" {
			options.EndpointResolver = s3.EndpointResolverFunc(
				func(region string, _ s3.EndpointResolverOptions) (aws.Endpoint, error) {
					return aws.Endpoint{
						URL:               strings.TrimRight(cfg.Endpoint, "/"),
						HostnameImmutable: true,
						SigningRegion:     region,
					}, nil
				},
			)
		}
	})
	return client, nil
}
