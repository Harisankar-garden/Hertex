package anchor_test

// Integration coverage for the S3 Object Lock WORM sink against a real
// S3-compatible server.
//
// The unit tests use a fake, which proves the sink asks for the right thing.
// This test proves that a real server honours it: the anchor is written with
// a COMPLIANCE retain, it cannot be overwritten, and it cannot be deleted.
//
// It is skipped unless TEST_S3_ENDPOINT is set, exactly like the PostgreSQL
// integration tests. Example:
//
//	TEST_S3_ENDPOINT='http://127.0.0.1:4566' \
//	TEST_S3_ACCESS_KEY='test' TEST_S3_SECRET_KEY='test' \
//	go test ./internal/anchor -run TestIntegrationS3ObjectLock -v -count=1

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"control-plane/internal/anchor"
)

const integrationOrg = "11111111-1111-4111-8111-111111111111"

func s3TestConfig(t *testing.T) (endpoint, accessKey, secretKey, region string) {
	t.Helper()
	endpoint = os.Getenv("TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set TEST_S3_ENDPOINT to run the S3 Object Lock integration test")
	}
	accessKey = os.Getenv("TEST_S3_ACCESS_KEY")
	if accessKey == "" {
		accessKey = "test"
	}
	secretKey = os.Getenv("TEST_S3_SECRET_KEY")
	if secretKey == "" {
		secretKey = "test"
	}
	region = os.Getenv("TEST_S3_REGION")
	if region == "" {
		region = "us-east-1"
	}
	return endpoint, accessKey, secretKey, region
}

func newIntegrationClient(t *testing.T, endpoint, accessKey, secretKey, region string) *s3.Client {
	t.Helper()
	client := s3.New(s3.Options{
		Region:       region,
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
		EndpointResolver: s3.EndpointResolverFunc(
			func(region string, _ s3.EndpointResolverOptions) (aws.Endpoint, error) {
				return aws.Endpoint{
					URL:               strings.TrimRight(endpoint, "/"),
					HostnameImmutable: true,
					SigningRegion:     region,
				}, nil
			},
		),
	})
	return client
}

// bucketName derives an S3-legal, per-run bucket name from the test name.
// Bucket names are capped at 63 characters, and a fixed name would collide
// with a bucket (and its locked objects) left behind by an earlier run.
func bucketName(t *testing.T, prefix string) string {
	t.Helper()
	suffix := fmt.Sprintf("-%d", time.Now().UnixNano())
	name := prefix + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	if max := 63 - len(suffix); len(name) > max {
		name = name[:max]
	}
	return name + suffix
}

// createLockedBucket creates a bucket with Object Lock enabled.
//
// The bucket is provisioned by the operator, not by the sink, so the test
// does it explicitly: the sink only ever writes objects. Object Lock requires
// versioning, so it is switched on at creation time; that is how AWS and
// MinIO expose it.
func createLockedBucket(t *testing.T, ctx context.Context, client *s3.Client, name string) {
	t.Helper()
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket:                     aws.String(name),
		ObjectLockEnabledForBucket: true,
	}); err != nil {
		t.Fatalf("create bucket %s: %v", name, err)
	}
	// Object Lock configuration requires versioning. AWS turns it on when the
	// bucket is created with Object Lock enabled, but some S3-compatible
	// servers (and older LocalStack builds) need it requested explicitly.
	if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: aws.String(name),
		VersioningConfiguration: &types.VersioningConfiguration{
			Status: types.BucketVersioningStatusEnabled,
		},
	}); err != nil {
		t.Fatalf("enable versioning on %s: %v", name, err)
	}
	_, err := client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String(name),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
		},
	})
	if err != nil {
		t.Fatalf("enable object lock on %s: %v", name, err)
	}
}

func TestIntegrationS3ObjectLock(t *testing.T) {
	endpoint, accessKey, secretKey, region := s3TestConfig(t)
	ctx := context.Background()

	client := newIntegrationClient(t, endpoint, accessKey, secretKey, region)
	bucket := bucketName(t, "esp-anchor-test-")
	createLockedBucket(t, ctx, client, bucket)

	sink, err := anchor.NewS3WORMSink(ctx, anchor.S3Config{
		Bucket:          bucket,
		Prefix:          "prod",
		Region:          region,
		Endpoint:        endpoint,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		ForcePathStyle:  true,
		Retention:       24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("new sink: %v", err)
	}

	root := bytes.Repeat([]byte{0x5A}, 32)
	signature := []byte("signature-bytes")

	// 1. The anchor is written.
	if err := sink.WriteAnchor(ctx, integrationOrg, 1, root, signature); err != nil {
		t.Fatalf("write anchor: %v", err)
	}

	// 2. It reads back unchanged.
	stored, err := sink.ReadAnchor(ctx, integrationOrg, 1)
	if err != nil {
		t.Fatalf("read anchor: %v", err)
	}
	if !bytes.Equal(stored.Root, root) {
		t.Fatalf("root = %x, want %x", stored.Root, root)
	}
	if !bytes.Equal(stored.Signature, signature) {
		t.Fatalf("signature = %q, want %q", stored.Signature, signature)
	}

	// 3. The server really locked the object: the retention is visible in
	// the object's metadata.
	head, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("prod/" + integrationOrg + "/00000000000000000001.json"),
	})
	if err != nil {
		t.Fatalf("head object: %v", err)
	}
	if head.ObjectLockMode != types.ObjectLockModeCompliance {
		t.Fatalf("object lock mode = %q, want COMPLIANCE", head.ObjectLockMode)
	}
	if head.ObjectLockRetainUntilDate == nil {
		t.Fatal("the object has no retain-until date")
	}
	if !head.ObjectLockRetainUntilDate.After(time.Now().Add(23 * time.Hour)) {
		t.Fatalf("the retain-until date is too close: %v", head.ObjectLockRetainUntilDate)
	}

	// 4. A different root at the same sequence is refused: the WORM storage
	// will not let the trail be rewritten.
	err = sink.WriteAnchor(ctx, integrationOrg, 1, bytes.Repeat([]byte{0x6B}, 32), signature)
	if err == nil {
		t.Fatal("expected the write of a different root to be refused")
	}
	if !errors.Is(err, anchor.ErrAnchorExists) {
		t.Fatalf("expected ErrAnchorExists, got %v", err)
	}

	// 5. The stored anchor is still the original one.
	stored, err = sink.ReadAnchor(ctx, integrationOrg, 1)
	if err != nil {
		t.Fatalf("read anchor after the refused write: %v", err)
	}
	if !bytes.Equal(stored.Root, root) {
		t.Fatalf("the stored root changed: %x", stored.Root)
	}

	// 6. A retry of the same anchor succeeds.
	if err := sink.WriteAnchor(ctx, integrationOrg, 1, root, signature); err != nil {
		t.Fatalf("retry write: %v", err)
	}

	// 7. The locked object version cannot be deleted while the retain is in
	// force. This is the whole point of Object Lock: the trail cannot be
	// erased. The version id matters — a versioned bucket lets an unversioned
	// DeleteObject add a delete marker, but the locked version must stay.
	if head.VersionId == nil || *head.VersionId == "" {
		t.Fatal("the server did not return a version id for the locked object")
	}
	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:    aws.String(bucket),
		Key:       aws.String("prod/" + integrationOrg + "/00000000000000000001.json"),
		VersionId: head.VersionId,
	})
	if err == nil {
		t.Fatal("expected the locked object to refuse deletion")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "accessdenied") &&
		!strings.Contains(strings.ToLower(err.Error()), "access denied") {
		t.Fatalf("unexpected deletion error: %v", err)
	}
}

func TestIntegrationS3BucketWithoutObjectLockIsRefused(t *testing.T) {
	endpoint, accessKey, secretKey, region := s3TestConfig(t)
	ctx := context.Background()

	client := newIntegrationClient(t, endpoint, accessKey, secretKey, region)
	bucket := bucketName(t, "esp-anchor-nolock-")
	if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket)}); err != nil {
		t.Fatalf("create bucket %s: %v", bucket, err)
	}

	sink, err := anchor.NewS3WORMSink(ctx, anchor.S3Config{
		Bucket:          bucket,
		Region:          region,
		Endpoint:        endpoint,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		ForcePathStyle:  true,
		Retention:       24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("new sink: %v", err)
	}

	err = sink.WriteAnchor(ctx, integrationOrg, 1, bytes.Repeat([]byte{0x7C}, 32), nil)
	if err == nil {
		t.Fatal("expected the write to a bucket without Object Lock to be refused")
	}
	// The sink must name the real problem, not report a generic failure.
	if !errors.Is(err, anchor.ErrObjectLockDisabled) {
		t.Fatalf("expected ErrObjectLockDisabled, got %v", err)
	}
}
