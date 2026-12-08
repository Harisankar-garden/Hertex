package anchor

// HTTP-level tests for the S3 sink.
//
// The unit tests above use a fake client, so they cannot catch a mis-wired
// SDK option. These tests run the real AWS SDK client against a local HTTP
// server that speaks enough of the S3 protocol to answer, and they assert on
// the headers that actually go over the wire. If the Object Lock headers
// were not sent, the stored anchor would be mutable — and the whole
// tamper-evident claim would be false.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeS3Server is a minimal S3 endpoint: it stores what it is given and
// refuses to overwrite a key, the way a locked bucket does.
type fakeS3Server struct {
	mu      sync.Mutex
	objects map[string][]byte

	lockMode string
	retain   string
	path     string
	puts     int
}

func newFakeS3Server() *fakeS3Server {
	return &fakeS3Server{objects: map[string][]byte{}}
}

func (s *fakeS3Server) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		s.mu.Lock()
		defer s.mu.Unlock()

		switch r.Method {
		case http.MethodPut:
			s.puts++
			s.lockMode = r.Header.Get("x-amz-object-lock-mode")
			s.retain = r.Header.Get("x-amz-object-lock-retain-until-date")
			s.path = r.URL.Path
			if _, exists := s.objects[r.URL.Path]; exists {
				// A locked object cannot be overwritten.
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`)
				return
			}
			s.objects[r.URL.Path] = body
			w.Header().Set("ETag", `"fake-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			s.path = r.URL.Path
			object, exists := s.objects[r.URL.Path]
			if !exists {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(object)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func newHTTPSink(t *testing.T, server *httptest.Server, retention time.Duration) *S3WORMSink {
	t.Helper()
	sink, err := NewS3WORMSink(context.Background(), S3Config{
		Bucket:          "audit-anchors",
		Prefix:          "prod",
		Region:          "us-east-1",
		Endpoint:        server.URL,
		AccessKeyID:     "test-access-key",
		SecretAccessKey: "test-secret-key",
		ForcePathStyle:  true,
		Retention:       retention,
		Clock:           func() time.Time { return time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("new sink: %v", err)
	}
	return sink
}

func TestS3Sink_HTTP_SendsObjectLockHeaders(t *testing.T) {
	stub := newFakeS3Server()
	server := httptest.NewServer(stub.handler())
	defer server.Close()

	sink := newHTTPSink(t, server, 24*time.Hour)
	ctx := context.Background()
	root := bytes.Repeat([]byte{0x7A}, 32)

	if err := sink.WriteAnchor(ctx, testOrg, 9, root, []byte("signature")); err != nil {
		t.Fatalf("write: %v", err)
	}

	stub.mu.Lock()
	lockMode := stub.lockMode
	retain := stub.retain
	path := stub.path
	stub.mu.Unlock()

	if lockMode != "COMPLIANCE" {
		t.Fatalf("x-amz-object-lock-mode = %q, want COMPLIANCE", lockMode)
	}
	if retain == "" {
		t.Fatal("x-amz-object-lock-retain-until-date was not sent")
	}
	retainUntil, err := time.Parse(time.RFC3339, retain)
	if err != nil {
		t.Fatalf("retain-until date %q is not RFC3339: %v", retain, err)
	}
	want := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC).Add(24 * time.Hour)
	if !retainUntil.Equal(want) {
		t.Fatalf("retain until = %v, want %v", retainUntil, want)
	}
	if !strings.Contains(path, "audit-anchors") {
		t.Fatalf("the request path must name the bucket: %q", path)
	}
	if !strings.HasSuffix(path, "/prod/"+testOrg+"/00000000000000000009.json") {
		t.Fatalf("unexpected request path: %q", path)
	}
}

func TestS3Sink_HTTP_ReadBackRoundTrip(t *testing.T) {
	stub := newFakeS3Server()
	server := httptest.NewServer(stub.handler())
	defer server.Close()

	sink := newHTTPSink(t, server, 24*time.Hour)
	ctx := context.Background()
	root := bytes.Repeat([]byte{0x3C}, 32)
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
}

func TestS3Sink_HTTP_RetryOfTheSameAnchorSucceeds(t *testing.T) {
	stub := newFakeS3Server()
	server := httptest.NewServer(stub.handler())
	defer server.Close()

	sink := newHTTPSink(t, server, 24*time.Hour)
	ctx := context.Background()
	root := bytes.Repeat([]byte{0x4D}, 32)

	if err := sink.WriteAnchor(ctx, testOrg, 2, root, []byte("sig")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	// The second write is refused by the locked bucket; the sink reads the
	// stored object back, sees the same root, and treats it as a retry.
	if err := sink.WriteAnchor(ctx, testOrg, 2, root, []byte("sig")); err != nil {
		t.Fatalf("retry write: %v", err)
	}
}

func TestS3Sink_HTTP_DifferentRootIsAViolation(t *testing.T) {
	stub := newFakeS3Server()
	server := httptest.NewServer(stub.handler())
	defer server.Close()

	sink := newHTTPSink(t, server, 24*time.Hour)
	ctx := context.Background()

	if err := sink.WriteAnchor(ctx, testOrg, 3, bytes.Repeat([]byte{0x01}, 32), []byte("sig")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	err := sink.WriteAnchor(ctx, testOrg, 3, bytes.Repeat([]byte{0x02}, 32), []byte("sig"))
	if err == nil {
		t.Fatal("expected the write of a different root to be refused")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestS3Sink_HTTP_MissingObject(t *testing.T) {
	stub := newFakeS3Server()
	server := httptest.NewServer(stub.handler())
	defer server.Close()

	sink := newHTTPSink(t, server, 24*time.Hour)
	if _, err := sink.ReadAnchor(context.Background(), testOrg, 404); err == nil {
		t.Fatal("expected an error for a missing object")
	}
}
