package anchor

// S3 Object Lock WORM storage.
//
// A signed Merkle root is written as an immutable S3 object: the write
// carries an Object Lock COMPLIANCE-mode retain, so neither the operator nor
// a compromised credential can overwrite or delete it before the retention
// period expires. Compliance mode (rather than governance mode) is the point:
// governance mode can be bypassed with a permission, compliance mode cannot.
//
// The key is derived from the organisation and the anchor sequence number, so
// the same anchor is always written to the same place. That makes a retry
// after a timeout safe: the write is refused, the existing object is read
// back, and if it carries the same root the retry is treated as success.

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

var (
	// ErrAnchorExists means a different anchor already occupies this
	// sequence number. The WORM storage refused the write because the
	// existing object is locked, and the stored root is not the one being
	// written — that is a WORM violation, not a retry.
	ErrAnchorExists = errors.New("anchor: an anchor already exists at this sequence with a different root")

	// ErrObjectLockDisabled means the bucket does not have Object Lock
	// enabled, so the object would not actually be immutable. The sink
	// refuses to write in that case: a WORM claim that is not enforced is
	// worse than no claim at all.
	ErrObjectLockDisabled = errors.New("anchor: the bucket does not have S3 Object Lock enabled")

	// ErrAnchorNotFound means no anchor is stored at that sequence.
	ErrAnchorNotFound = errors.New("anchor: not found")
)

const (
	// anchorDocumentVersion is the schema version of the stored document.
	anchorDocumentVersion = 1

	// anchorAlgorithm names the tree the root belongs to.
	anchorAlgorithm = "sha256-binary-merkle"

	// defaultS3Retention is how long an anchor stays locked when the
	// operator does not choose a retention period. One year is the usual
	// audit-retention default.
	defaultS3Retention = 365 * 24 * time.Hour

	// maxAnchorDocumentSize bounds what the sink will read back. An anchor
	// document is a few hundred bytes; anything larger is not one.
	maxAnchorDocumentSize = 64 << 10
)

// S3Config configures the S3 Object Lock WORM sink.
type S3Config struct {
	// Bucket is the S3 bucket that holds the anchors. It must have Object
	// Lock enabled.
	Bucket string

	// Prefix is prepended to every object key, so several deployments can
	// share one bucket.
	Prefix string

	// Region is the bucket's region. It defaults to us-east-1.
	Region string

	// Endpoint overrides the S3 endpoint. It is used for S3-compatible
	// storage (MinIO, Ceph) and for local testing.
	Endpoint string

	// AccessKeyID and SecretAccessKey are static credentials. When they
	// are empty the AWS default credential chain is used (environment,
	// shared configuration, instance metadata).
	AccessKeyID     string
	SecretAccessKey string

	// ForcePathStyle addresses the bucket as a path instead of a
	// subdomain. S3-compatible servers need it.
	ForcePathStyle bool

	// Retention is how long the object stays locked. It defaults to one
	// year.
	Retention time.Duration

	// Clock is the time source, overridable in tests.
	Clock func() time.Time
}

// s3API is the subset of the S3 client the sink uses. Keeping it an
// interface lets the sink be tested without a network.
type s3API interface {
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// S3WORMSink stores signed Merkle roots as immutable S3 objects.
type S3WORMSink struct {
	client    s3API
	bucket    string
	prefix    string
	retention time.Duration
	clock     func() time.Time
}

// NewS3WORMSink builds an S3 Object Lock WORM sink.
//
// The AWS default credential chain is used unless static credentials are
// supplied, so the usual environment variables (AWS_ACCESS_KEY_ID,
// AWS_SECRET_ACCESS_KEY, AWS_REGION) work without extra configuration.
func NewS3WORMSink(ctx context.Context, cfg S3Config) (*S3WORMSink, error) {
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("anchor: S3 bucket is required")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.Retention <= 0 {
		cfg.Retention = defaultS3Retention
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}

	client, err := newS3Client(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &S3WORMSink{
		client:    client,
		bucket:    cfg.Bucket,
		prefix:    strings.Trim(cfg.Prefix, "/"),
		retention: cfg.Retention,
		clock:     cfg.Clock,
	}, nil
}

// anchorDocument is the JSON body stored in WORM storage.
type anchorDocument struct {
	Version   int    `json:"version"`
	OrgID     string `json:"org_id"`
	Seq       uint64 `json:"seq"`
	Root      string `json:"root"`
	Signature string `json:"signature"`
	Algorithm string `json:"algorithm"`
	StoredAt  string `json:"stored_at"`
}

// key returns the object key for an organisation's anchor sequence.
//
// The sequence is zero-padded so that the keys sort in anchor order, which
// matters when an auditor lists the bucket.
func (s *S3WORMSink) key(orgID string, seq uint64) string {
	name := fmt.Sprintf("%020d.json", seq)
	if s.prefix == "" {
		return orgID + "/" + name
	}
	return s.prefix + "/" + orgID + "/" + name
}

// WriteAnchor stores a signed root immutably.
//
// The object is written with an Object Lock COMPLIANCE retain, so it cannot
// be overwritten or deleted until the retention period expires. A repeated
// write of the same root is treated as success: that is a retry of an anchor
// that was already stored, not a WORM violation.
func (s *S3WORMSink) WriteAnchor(ctx context.Context, orgID string, seq uint64, root, signature []byte) error {
	if strings.TrimSpace(orgID) == "" {
		return errors.New("anchor: org id is required")
	}
	if len(root) == 0 {
		return errors.New("anchor: root is required")
	}

	doc := anchorDocument{
		Version:   anchorDocumentVersion,
		OrgID:     orgID,
		Seq:       seq,
		Root:      hex.EncodeToString(root),
		Signature: base64.StdEncoding.EncodeToString(signature),
		Algorithm: anchorAlgorithm,
		StoredAt:  s.clock().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("anchor: encode anchor document: %w", err)
	}

	key := s.key(orgID, seq)
	retainUntil := s.clock().UTC().Add(s.retention)

	// Check the slot before writing. Object Lock makes a bucket versioned,
	// and S3 happily accepts a second PutObject at the same key as a new
	// version: the locked version survives, but the "current" one would
	// shadow it. So the sink must refuse a different root itself rather
	// than rely on the server to refuse the write. The anchor service
	// serialises writers per organisation, so a retry is the only
	// legitimate second write, and a retry carries the same root.
	switch existing, err := s.readDocument(ctx, orgID, seq); {
	case err == nil:
		if existing.Root != doc.Root {
			return fmt.Errorf("%w: org=%s seq=%d key=%s", ErrAnchorExists, orgID, seq, key)
		}
		// Already stored, byte for byte: the retry succeeded.
		return nil
	case errors.Is(err, ErrAnchorNotFound):
		// The slot is free; fall through and write it.
	default:
		return fmt.Errorf("anchor: check existing WORM object %s: %w", key, err)
	}

	// S3 requires a content checksum (Content-MD5) on any PutObject that
	// carries Object Lock parameters, so that the retained bytes are
	// provably the bytes that were sent. Without it the server rejects the
	// write with InvalidRequest.
	digest := md5.Sum(body)

	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:                    aws.String(s.bucket),
		Key:                       aws.String(key),
		Body:                      bytes.NewReader(body),
		ContentMD5:                aws.String(base64.StdEncoding.EncodeToString(digest[:])),
		ContentType:               aws.String("application/json"),
		ObjectLockMode:            types.ObjectLockModeCompliance,
		ObjectLockRetainUntilDate: aws.Time(retainUntil),
	})
	if err == nil {
		return nil
	}
	if objectLockDisabled(err) {
		return fmt.Errorf("%w: bucket %q: %v", ErrObjectLockDisabled, s.bucket, err)
	}
	if !isAccessDenied(err) {
		return fmt.Errorf("anchor: write WORM object %s: %w", key, err)
	}

	// The write was refused. Either the object is already locked — which is
	// what a retry of the same anchor looks like — or the caller simply
	// lacks permission. Reading the object tells the two apart.
	existing, readErr := s.readDocument(ctx, orgID, seq)
	if readErr != nil {
		return fmt.Errorf("anchor: write WORM object %s was refused and the existing object could not be read: %w (original error: %v)", key, readErr, err)
	}
	if existing.Root != doc.Root {
		return fmt.Errorf("%w: org=%s seq=%d key=%s", ErrAnchorExists, orgID, seq, key)
	}
	// The stored anchor carries the same root: this is a retry, not a
	// violation.
	return nil
}

// ReadAnchor retrieves a previously stored anchor for verification.
func (s *S3WORMSink) ReadAnchor(ctx context.Context, orgID string, seq uint64) (*StoredAnchor, error) {
	doc, err := s.readDocument(ctx, orgID, seq)
	if err != nil {
		return nil, err
	}
	root, err := hex.DecodeString(doc.Root)
	if err != nil {
		return nil, fmt.Errorf("anchor: stored root is not valid hex: %w", err)
	}
	signature, err := base64.StdEncoding.DecodeString(doc.Signature)
	if err != nil {
		return nil, fmt.Errorf("anchor: stored signature is not valid base64: %w", err)
	}
	storedAt, err := time.Parse(time.RFC3339, doc.StoredAt)
	if err != nil {
		return nil, fmt.Errorf("anchor: stored timestamp is invalid: %w", err)
	}
	return &StoredAnchor{
		OrgID:     doc.OrgID,
		Seq:       doc.Seq,
		Root:      root,
		Signature: signature,
		StoredAt:  storedAt,
	}, nil
}

// readDocument fetches and validates the stored anchor document.
func (s *S3WORMSink) readDocument(ctx context.Context, orgID string, seq uint64) (*anchorDocument, error) {
	key := s.key(orgID, seq)
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%w: org=%s seq=%d key=%s", ErrAnchorNotFound, orgID, seq, key)
		}
		return nil, fmt.Errorf("anchor: read WORM object %s: %w", key, err)
	}
	defer out.Body.Close()

	// Bound the read: an anchor document is tiny, and a hostile or broken
	// endpoint must not be able to make the control plane allocate.
	raw, err := io.ReadAll(io.LimitReader(out.Body, maxAnchorDocumentSize+1))
	if err != nil {
		return nil, fmt.Errorf("anchor: read WORM object %s: %w", key, err)
	}
	if len(raw) > maxAnchorDocumentSize {
		return nil, fmt.Errorf("anchor: stored object %s is larger than %d bytes", key, maxAnchorDocumentSize)
	}

	var doc anchorDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("anchor: stored object %s is not a valid anchor document: %w", key, err)
	}
	if doc.Version != anchorDocumentVersion {
		return nil, fmt.Errorf("anchor: stored object %s has version %d, want %d", key, doc.Version, anchorDocumentVersion)
	}
	if doc.OrgID != orgID {
		return nil, fmt.Errorf("anchor: stored object %s belongs to org %q, not %q", key, doc.OrgID, orgID)
	}
	if doc.Seq != seq {
		return nil, fmt.Errorf("anchor: stored object %s has sequence %d, want %d", key, doc.Seq, seq)
	}
	if doc.Algorithm != anchorAlgorithm {
		return nil, fmt.Errorf("anchor: stored object %s has algorithm %q, want %q", key, doc.Algorithm, anchorAlgorithm)
	}
	if doc.Root == "" {
		return nil, fmt.Errorf("anchor: stored object %s has no root", key)
	}
	return &doc, nil
}

// isAccessDenied reports whether the error is an S3 permission refusal.
func isAccessDenied(err error) bool {
	return hasErrorCode(err, "AccessDenied")
}

// isNotFound reports whether the error is a missing object.
func isNotFound(err error) bool {
	return hasErrorCode(err, "NoSuchKey") || hasErrorCode(err, "NotFound")
}

// objectLockDisabled reports whether the error says the bucket has no Object
// Lock configuration. S3 answers a PutObject that carries object-lock
// headers with InvalidRequest and that wording; without this check the
// operator would see a generic write failure instead of the fix.
func objectLockDisabled(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	message := strings.ToLower(apiErr.ErrorMessage())
	if !strings.Contains(message, "object lock") &&
		!strings.Contains(message, "objectlock") {
		return false
	}
	switch apiErr.ErrorCode() {
	case "InvalidRequest", "InvalidBucketState", "AccessDenied", "NotImplemented":
		return true
	}
	return false
}

// hasErrorCode reports whether the error carries the given S3 error code.
func hasErrorCode(err error, code string) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode() == code
	}
	return false
}

// parseSequence extracts an anchor sequence from an object key. It is used by
// the verification tooling that lists a bucket.
func parseSequence(key string) (uint64, bool) {
	base := key
	if index := strings.LastIndex(base, "/"); index >= 0 {
		base = base[index+1:]
	}
	base = strings.TrimSuffix(base, ".json")
	value, err := strconv.ParseUint(base, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}
