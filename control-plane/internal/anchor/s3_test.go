package anchor

// Tests for the S3 Object Lock WORM sink.
//
// The sink's job is to make an anchor immutable and to be safe to retry, so
// the tests focus on those two properties: the object is written with a
// COMPLIANCE retain, and a repeated write never overwrites or lies about
// what is already stored.

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

const testOrg = "11111111-1111-4111-8111-111111111111"

// fakeS3 records what the sink asked S3 to do.
type fakeS3 struct {
	objects map[string][]byte

	putErr     error
	getErr     error
	putCalls   int
	getCalls   int
	lastPut    *s3.PutObjectInput
	lastGetKey string
}

func newFakeS3() *fakeS3 {
	return &fakeS3{objects: map[string][]byte{}}
}

func (f *fakeS3) PutObject(_ context.Context, params *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.putCalls++
	f.lastPut = params
	if f.putErr != nil {
		return nil, f.putErr
	}
	body, err := io.ReadAll(params.Body)
	if err != nil {
		return nil, err
	}
	key := aws.ToString(params.Key)
	if _, exists := f.objects[key]; exists {
		// S3 refuses to overwrite a locked object.
		return nil, &smithy.GenericAPIError{Code: "AccessDenied", Message: "Access Denied"}
	}
	f.objects[key] = body
	return &s3.PutObjectOutput{}, nil
}

func (f *fakeS3) GetObject(_ context.Context, params *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.getCalls++
	f.lastGetKey = aws.ToString(params.Key)
	if f.getErr != nil {
		return nil, f.getErr
	}
	body, exists := f.objects[aws.ToString(params.Key)]
	if !exists {
		return nil, &smithy.GenericAPIError{Code: "NoSuchKey", Message: "The specified key does not exist."}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(body))}, nil
}

func newTestSink(client s3API, retention time.Duration) *S3WORMSink {
	return &S3WORMSink{
		client:    client,
		bucket:    "audit-anchors",
		prefix:    "prod",
		retention: retention,
		clock:     func() time.Time { return time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC) },
	}
}

func TestS3Sink_WriteUsesComplianceLock(t *testing.T) {
	client := newFakeS3()
	sink := newTestSink(client, 30*24*time.Hour)
	ctx := context.Background()

	root := bytes.Repeat([]byte{0xAB}, 32)
	if err := sink.WriteAnchor(ctx, testOrg, 7, root, []byte("signature")); err != nil {
		t.Fatalf("write: %v", err)
	}

	if client.lastPut == nil {
		t.Fatal("no PutObject call")
	}
	if client.lastPut.ObjectLockMode != "COMPLIANCE" {
		t.Fatalf("object lock mode = %q, want COMPLIANCE", client.lastPut.ObjectLockMode)
	}
	if client.lastPut.ObjectLockRetainUntilDate == nil {
		t.Fatal("no retain-until date was sent")
	}
	want := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC).Add(30 * 24 * time.Hour)
	if !client.lastPut.ObjectLockRetainUntilDate.Equal(want) {
		t.Fatalf("retain until = %v, want %v", client.lastPut.ObjectLockRetainUntilDate, want)
	}
	if got := aws.ToString(client.lastPut.ContentType); got != "application/json" {
		t.Fatalf("content type = %q, want application/json", got)
	}

	// The key must be stable and sortable.
	key := aws.ToString(client.lastPut.Key)
	if key != "prod/"+testOrg+"/00000000000000000007.json" {
		t.Fatalf("key = %q", key)
	}

	// S3 rejects an Object Lock write that has no content checksum, so the
	// sink must send the MD5 of exactly the bytes it stored.
	body := client.objects[key]
	if len(body) == 0 {
		t.Fatal("the object body was not stored")
	}
	digest := md5.Sum(body)
	wantMD5 := base64.StdEncoding.EncodeToString(digest[:])
	if got := aws.ToString(client.lastPut.ContentMD5); got != wantMD5 {
		t.Fatalf("content-md5 = %q, want %q", got, wantMD5)
	}
}

func TestS3Sink_ReadRoundTrips(t *testing.T) {
	client := newFakeS3()
	sink := newTestSink(client, 365*24*time.Hour)
	ctx := context.Background()

	root := bytes.Repeat([]byte{0x11}, 32)
	signature := []byte("signature-bytes")
	if err := sink.WriteAnchor(ctx, testOrg, 1, root, signature); err != nil {
		t.Fatalf("write: %v", err)
	}

	stored, err := sink.ReadAnchor(ctx, testOrg, 1)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(stored.Root, root) {
		t.Fatalf("root = %x, want %x", stored.Root, root)
	}
	if !bytes.Equal(stored.Signature, signature) {
		t.Fatalf("signature = %q, want %q", stored.Signature, signature)
	}
	if stored.OrgID != testOrg || stored.Seq != 1 {
		t.Fatalf("unexpected anchor: %+v", stored)
	}
	if stored.StoredAt.IsZero() {
		t.Fatal("stored_at is missing")
	}
}

func TestS3Sink_SameRootRetrySucceeds(t *testing.T) {
	client := newFakeS3()
	sink := newTestSink(client, 365*24*time.Hour)
	ctx := context.Background()

	root := bytes.Repeat([]byte{0x22}, 32)
	if err := sink.WriteAnchor(ctx, testOrg, 2, root, []byte("sig")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	// A retry after a timeout must not fail: the anchor is already stored.
	if err := sink.WriteAnchor(ctx, testOrg, 2, root, []byte("sig")); err != nil {
		t.Fatalf("retry write: %v", err)
	}
	// The retry must not write a second version at the same key: the stored
	// anchor is already correct, and a second version would shadow it.
	if client.putCalls != 1 {
		t.Fatalf("PutObject calls = %d, want 1 (the retry must not write again)", client.putCalls)
	}
}

func TestS3Sink_DifferentRootAtSameSeqIsViolation(t *testing.T) {
	client := newFakeS3()
	sink := newTestSink(client, 365*24*time.Hour)
	ctx := context.Background()

	if err := sink.WriteAnchor(ctx, testOrg, 3, bytes.Repeat([]byte{0x33}, 32), []byte("sig")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	err := sink.WriteAnchor(ctx, testOrg, 3, bytes.Repeat([]byte{0x44}, 32), []byte("sig"))
	if !errors.Is(err, ErrAnchorExists) {
		t.Fatalf("expected ErrAnchorExists, got %v", err)
	}
}

func TestS3Sink_ObjectLockDisabledIsReported(t *testing.T) {
	// AWS writes "Object Lock Configuration"; some S3-compatible servers
	// (VersityGW, for one) write "ObjectLockConfiguration". Both mean the
	// same thing and both must surface as ErrObjectLockDisabled.
	for _, message := range []string{
		"Bucket is missing Object Lock Configuration",
		"Bucket is missing ObjectLockConfiguration",
	} {
		message := message
		t.Run(message, func(t *testing.T) {
			client := newFakeS3()
			client.putErr = &smithy.GenericAPIError{
				Code:    "InvalidRequest",
				Message: message,
			}
			sink := newTestSink(client, 365*24*time.Hour)

			err := sink.WriteAnchor(context.Background(), testOrg, 1, bytes.Repeat([]byte{0x55}, 32), nil)
			if !errors.Is(err, ErrObjectLockDisabled) {
				t.Fatalf("expected ErrObjectLockDisabled, got %v", err)
			}
		})
	}
}

func TestS3Sink_OtherWriteFailureIsWrapped(t *testing.T) {
	client := newFakeS3()
	client.putErr = errors.New("dial tcp: connection refused")
	sink := newTestSink(client, 365*24*time.Hour)

	err := sink.WriteAnchor(context.Background(), testOrg, 1, bytes.Repeat([]byte{0x66}, 32), nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("unexpected error: %v", err)
	}
	if errors.Is(err, ErrObjectLockDisabled) || errors.Is(err, ErrAnchorExists) {
		t.Fatalf("a network failure must not be reported as a policy problem: %v", err)
	}
}

func TestS3Sink_MissingAnchor(t *testing.T) {
	client := newFakeS3()
	sink := newTestSink(client, 365*24*time.Hour)

	_, err := sink.ReadAnchor(context.Background(), testOrg, 99)
	if !errors.Is(err, ErrAnchorNotFound) {
		t.Fatalf("expected ErrAnchorNotFound, got %v", err)
	}
}

func TestS3Sink_RejectsMalformedStoredDocument(t *testing.T) {
	client := newFakeS3()
	sink := newTestSink(client, 365*24*time.Hour)
	key := sink.key(testOrg, 1)

	// Not JSON at all.
	client.objects[key] = []byte("not json")
	if _, err := sink.ReadAnchor(context.Background(), testOrg, 1); err == nil {
		t.Fatal("expected an error for a malformed document")
	}

	// A document that belongs to another organisation must not be served.
	doc := anchorDocument{
		Version:   anchorDocumentVersion,
		OrgID:     "22222222-2222-4222-8222-222222222222",
		Seq:       1,
		Root:      "00",
		Algorithm: anchorAlgorithm,
		StoredAt:  time.Now().UTC().Format(time.RFC3339),
	}
	raw, _ := json.Marshal(doc)
	client.objects[key] = raw
	if _, err := sink.ReadAnchor(context.Background(), testOrg, 1); err == nil {
		t.Fatal("expected an error for a foreign organisation")
	}

	// An unknown schema version must be refused rather than guessed at.
	doc.OrgID = testOrg
	doc.Version = 99
	raw, _ = json.Marshal(doc)
	client.objects[key] = raw
	if _, err := sink.ReadAnchor(context.Background(), testOrg, 1); err == nil {
		t.Fatal("expected an error for an unknown document version")
	}
}

func TestS3Sink_RejectsOversizedDocument(t *testing.T) {
	client := newFakeS3()
	sink := newTestSink(client, 365*24*time.Hour)
	client.objects[sink.key(testOrg, 1)] = bytes.Repeat([]byte("x"), maxAnchorDocumentSize+1)

	if _, err := sink.ReadAnchor(context.Background(), testOrg, 1); err == nil {
		t.Fatal("expected an error for an oversized document")
	}
}

func TestS3Sink_RequiresOrgAndRoot(t *testing.T) {
	sink := newTestSink(newFakeS3(), 365*24*time.Hour)
	ctx := context.Background()

	if err := sink.WriteAnchor(ctx, "", 1, bytes.Repeat([]byte{1}, 32), nil); err == nil {
		t.Fatal("expected an error for an empty org id")
	}
	if err := sink.WriteAnchor(ctx, testOrg, 1, nil, nil); err == nil {
		t.Fatal("expected an error for an empty root")
	}
}

func TestS3Sink_DefaultRetentionIsOneYear(t *testing.T) {
	cfg := S3Config{Bucket: "audit-anchors"}
	if cfg.Retention != 0 {
		t.Fatal("the default must be applied by the constructor")
	}
	// The constructor applies the default when the retention is not set.
	sink, err := NewS3WORMSink(context.Background(), S3Config{Bucket: "audit-anchors"})
	if err != nil {
		t.Fatalf("new sink: %v", err)
	}
	if sink.retention != defaultS3Retention {
		t.Fatalf("retention = %v, want %v", sink.retention, defaultS3Retention)
	}
	if sink.clock == nil {
		t.Fatal("the clock must be set")
	}
}

func TestS3Sink_RequiresBucket(t *testing.T) {
	if _, err := NewS3WORMSink(context.Background(), S3Config{}); err == nil {
		t.Fatal("expected an error when no bucket is configured")
	}
}

func TestParseSequence(t *testing.T) {
	seq, ok := parseSequence("prod/org-1/00000000000000000042.json")
	if !ok || seq != 42 {
		t.Fatalf("parseSequence = %d, %v", seq, ok)
	}
	if _, ok := parseSequence("prod/org-1/not-a-number.json"); ok {
		t.Fatal("expected the parse to fail")
	}
}
