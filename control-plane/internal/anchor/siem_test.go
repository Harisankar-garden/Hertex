package anchor

// Tests for the HTTP SIEM exporter and for the bridge that connects WORM
// storage to the audit service.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"control-plane/internal/audit"
	"control-plane/internal/merkle"
)

func sampleEvents() []audit.SIEMEvent {
	return []audit.SIEMEvent{
		{
			OrgID:     testOrg,
			DeviceID:  "laptop-1",
			EventType: "domain.blocked",
			Timestamp: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
			Payload:   "blocked whatsapp.com",
			Severity:  "warning",
		},
		{
			OrgID:     testOrg,
			DeviceID:  "laptop-2",
			EventType: "usb.storage_detected",
			Timestamp: time.Date(2026, 12, 7, 10, 5, 0, 0, time.UTC),
			Payload:   "unapproved usb stick",
			Severity:  "critical",
		},
	}
}

func TestSIEMExporter_CEFBody(t *testing.T) {
	var received string
	var contentType string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received = string(body)
		contentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	exporter, err := NewHTTPSIEMExporter(SIEMConfig{URL: server.URL, Format: SIEMFormatCEF})
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}
	if err := exporter.Export(context.Background(), sampleEvents()); err != nil {
		t.Fatalf("export: %v", err)
	}

	lines := strings.Split(strings.TrimRight(received, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 CEF lines, got %d: %q", len(lines), received)
	}
	if !strings.HasPrefix(lines[0], "CEF:0|EndpointSecurity|Agent|1.0|domain.blocked|") {
		t.Fatalf("unexpected CEF line: %q", lines[0])
	}
	if !strings.Contains(lines[0], "deviceId=laptop-1") {
		t.Fatalf("the CEF line must name the device: %q", lines[0])
	}
	if !strings.Contains(lines[1], "deviceId=laptop-2") {
		t.Fatalf("the CEF line must name the device: %q", lines[1])
	}
	if strings.Contains(lines[0], "src=") || strings.Contains(lines[1], "src=") {
		t.Fatalf("a device id must not be written to CEF's src field: %q", received)
	}
	if !strings.Contains(contentType, "text/plain") {
		t.Fatalf("content type = %q", contentType)
	}
}

func TestSIEMExporter_JSONBody(t *testing.T) {
	var received string
	var contentType string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received = string(body)
		contentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	exporter, err := NewHTTPSIEMExporter(SIEMConfig{URL: server.URL, Format: SIEMFormatJSON})
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}
	if err := exporter.Export(context.Background(), sampleEvents()); err != nil {
		t.Fatalf("export: %v", err)
	}

	if contentType != "application/x-ndjson" {
		t.Fatalf("content type = %q, want application/x-ndjson", contentType)
	}
	lines := strings.Split(strings.TrimRight(received, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON lines, got %d: %q", len(lines), received)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("the first line is not valid JSON: %v", err)
	}
	if decoded["event_type"] != "domain.blocked" {
		t.Fatalf("unexpected event: %+v", decoded)
	}
	if decoded["org_id"] != testOrg {
		t.Fatalf("unexpected org: %+v", decoded)
	}
	if decoded["timestamp"] != "2026-12-07T10:00:00Z" {
		t.Fatalf("unexpected timestamp: %+v", decoded)
	}
}

func TestSIEMExporter_SendsBearerToken(t *testing.T) {
	var authorization string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	exporter, err := NewHTTPSIEMExporter(SIEMConfig{URL: server.URL, Token: "s3cret"})
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}
	if err := exporter.Export(context.Background(), sampleEvents()); err != nil {
		t.Fatalf("export: %v", err)
	}
	if authorization != "Bearer s3cret" {
		t.Fatalf("authorization = %q", authorization)
	}
}

func TestSIEMExporter_NonSuccessIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "collector unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	exporter, err := NewHTTPSIEMExporter(SIEMConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}
	err = exporter.Export(context.Background(), sampleEvents())
	if err == nil {
		t.Fatal("expected an error for a 503 response")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("unexpected error: %v", err)
	}
	// The collector's message must reach the operator.
	if !strings.Contains(err.Error(), "collector unavailable") {
		t.Fatalf("the response body must be included: %v", err)
	}
}

func TestSIEMExporter_EmptyBatchSendsNothing(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	exporter, err := NewHTTPSIEMExporter(SIEMConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}
	if err := exporter.Export(context.Background(), nil); err != nil {
		t.Fatalf("export: %v", err)
	}
	if called {
		t.Fatal("an empty batch must not produce a request")
	}
}

func TestSIEMExporter_UnreachableCollectorIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := server.URL
	server.Close()

	exporter, err := NewHTTPSIEMExporter(SIEMConfig{URL: url})
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}
	if err := exporter.Export(context.Background(), sampleEvents()); err == nil {
		t.Fatal("expected an error when the collector is unreachable")
	}
}

func TestSIEMExporter_RequiresURLAndKnownFormat(t *testing.T) {
	if _, err := NewHTTPSIEMExporter(SIEMConfig{}); err == nil {
		t.Fatal("expected an error when no URL is configured")
	}
	if _, err := NewHTTPSIEMExporter(SIEMConfig{URL: "http://example.invalid", Format: "xml"}); err == nil {
		t.Fatal("expected an error for an unknown format")
	}
}

func TestSIEMExporter_DefaultFormatIsCEF(t *testing.T) {
	exporter, err := NewHTTPSIEMExporter(SIEMConfig{URL: "http://example.invalid"})
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}
	if exporter.Format() != SIEMFormatCEF {
		t.Fatalf("format = %q, want %q", exporter.Format(), SIEMFormatCEF)
	}
}

// --- The bridge to the audit service ---------------------------------------

// recordingWORM records what the bridge wrote.
type recordingWORM struct {
	orgID     string
	seq       uint64
	root      []byte
	signature []byte
	err       error
}

func (w *recordingWORM) WriteAnchor(_ context.Context, orgID string, seq uint64, root, signature []byte) error {
	if w.err != nil {
		return w.err
	}
	w.orgID = orgID
	w.seq = seq
	w.root = append([]byte(nil), root...)
	w.signature = append([]byte(nil), signature...)
	return nil
}

func (w *recordingWORM) ReadAnchor(context.Context, string, uint64) (*StoredAnchor, error) {
	return nil, errors.New("not used")
}

func TestSink_ForwardsRootAndSignature(t *testing.T) {
	worm := &recordingWORM{}
	sink, err := NewSink(worm)
	if err != nil {
		t.Fatalf("new sink: %v", err)
	}

	root := merkle.Leaf([]byte("payload"))
	signature := []byte("signature")
	if err := sink.Anchor(context.Background(), testOrg, 5, root, signature); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if worm.orgID != testOrg || worm.seq != 5 {
		t.Fatalf("unexpected target: org=%s seq=%d", worm.orgID, worm.seq)
	}
	if string(worm.root) != string(root[:]) {
		t.Fatalf("root = %x, want %x", worm.root, root[:])
	}
	if string(worm.signature) != string(signature) {
		t.Fatalf("signature = %q, want %q", worm.signature, signature)
	}
}

func TestSink_PropagatesFailure(t *testing.T) {
	worm := &recordingWORM{err: errors.New("sink unavailable")}
	sink, err := NewSink(worm)
	if err != nil {
		t.Fatalf("new sink: %v", err)
	}
	if err := sink.Anchor(context.Background(), testOrg, 1, merkle.Leaf([]byte("x")), nil); err == nil {
		t.Fatal("expected the WORM failure to be propagated")
	}
}

func TestSink_RequiresAWormsink(t *testing.T) {
	if _, err := NewSink(nil); !errors.Is(err, ErrNoWormsink) {
		t.Fatalf("expected ErrNoWormsink, got %v", err)
	}
}

// The bridge must satisfy the audit service's anchor contract. The audit
// package is not imported here on purpose: the check is structural.
var _ interface {
	Anchor(ctx context.Context, orgID string, seq uint64, root merkle.Hash, signature []byte) error
} = (*Sink)(nil)
