package audit

// Tests for mirroring audit events to an external SIEM.
//
// The mirror must not change what the audit trail guarantees: the event is
// stored first, the export happens afterwards, and a collector that is down
// cannot fail the submission.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	device "contracts.proto"
	"control-plane/internal/db"
)

// recordingExporter collects the events it is asked to export.
type recordingExporter struct {
	events []SIEMEvent
	err    error
	calls  int
}

func (e *recordingExporter) Export(_ context.Context, events []SIEMEvent) error {
	e.calls++
	if e.err != nil {
		return e.err
	}
	e.events = append(e.events, events...)
	return nil
}

func siemEvent(t *testing.T) *device.AuditEvent {
	t.Helper()
	hash := sha256.Sum256([]byte("payload"))
	metadata, err := json.Marshal(map[string]string{
		"severity": "warning",
		"summary":  "Blocked an unapproved USB stick",
		"target":   "ABC123",
	})
	if err != nil {
		t.Fatalf("marshal metadata: %v", err)
	}
	return &device.AuditEvent{
		EventId:       "evt-siem-1",
		EventType:     "usb.storage_detected",
		PayloadHash:   hash[:],
		TimestampUnix: 1795000000,
		MetadataJson:  metadata,
	}
}

func TestSIEMMirror_ExportsTheStoredEvent(t *testing.T) {
	svc, _ := newTestService()
	exporter := &recordingExporter{}
	svc.SetSIEMExporter(exporter)

	if _, err := svc.Submit(context.Background(), testOrg, testDevice, siemEvent(t)); err != nil {
		t.Fatalf("submit: %v", err)
	}
	if exporter.calls != 1 {
		t.Fatalf("export calls = %d, want 1", exporter.calls)
	}
	if len(exporter.events) != 1 {
		t.Fatalf("exported %d events, want 1", len(exporter.events))
	}

	event := exporter.events[0]
	if event.OrgID != testOrg {
		t.Fatalf("org = %q, want %q", event.OrgID, testOrg)
	}
	if event.DeviceID != testDevice {
		t.Fatalf("device = %q, want %q", event.DeviceID, testDevice)
	}
	if event.EventType != "usb.storage_detected" {
		t.Fatalf("event type = %q", event.EventType)
	}
	if event.Severity != "warning" {
		t.Fatalf("severity = %q, want warning", event.Severity)
	}
	if event.Payload != "Blocked an unapproved USB stick" {
		t.Fatalf("payload = %q", event.Payload)
	}
}

func TestSIEMMirror_ReplayedEventIsNotExportedTwice(t *testing.T) {
	svc, store := newTestService()
	exporter := &recordingExporter{}
	svc.SetSIEMExporter(exporter)

	event := siemEvent(t)
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("submit: %v", err)
	}

	// The agent replays the event: the audit table already has it.
	store.tx.inserted = false
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if exporter.calls != 1 {
		t.Fatalf("export calls = %d, want 1 (a replay must not be exported again)", exporter.calls)
	}
}

func TestSIEMMirror_FailureDoesNotFailTheSubmission(t *testing.T) {
	svc, _ := newTestService()
	exporter := &recordingExporter{err: errors.New("collector unreachable")}
	svc.SetSIEMExporter(exporter)

	ack, err := svc.Submit(context.Background(), testOrg, testDevice, siemEvent(t))
	if err != nil {
		t.Fatalf("the SIEM failure must not fail the submission: %v", err)
	}
	if !ack.GetAccepted() {
		t.Fatal("the event must be accepted")
	}
	if exporter.calls != 1 {
		t.Fatalf("export calls = %d, want 1", exporter.calls)
	}
}

func TestSIEMMirror_WithoutAnExporterNothingIsExported(t *testing.T) {
	svc, _ := newTestService()
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, siemEvent(t)); err != nil {
		t.Fatalf("submit: %v", err)
	}
}

func TestSIEMEvent_FallsBackWhenMetadataIsUnusable(t *testing.T) {
	svc, store := newTestService()
	exporter := &recordingExporter{}
	svc.SetSIEMExporter(exporter)

	hash := sha256.Sum256([]byte("payload"))
	event := &device.AuditEvent{
		EventId:       "evt-siem-2",
		EventType:     "enrollment.completed",
		PayloadHash:   hash[:],
		TimestampUnix: 1795000000,
		MetadataJson:  []byte(`{"severity":`),
	}
	// The metadata is malformed, so the submission itself is refused; the
	// event must not reach the SIEM either.
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err == nil {
		t.Fatal("expected the malformed metadata to be rejected")
	}
	if exporter.calls != 0 {
		t.Fatalf("export calls = %d, want 0", exporter.calls)
	}
	_ = store
}

func TestSIEMEvent_DefaultsWhenMetadataHasNoContext(t *testing.T) {
	record := &db.AuditEvent{
		OrgID:         testOrg,
		DeviceID:      testDevice,
		EventID:       "evt-siem-3",
		EventType:     "enrollment.completed",
		TimestampUnix: 1795000000,
	}
	event := siemEventFrom(record)
	if event.Severity != "info" {
		t.Fatalf("severity = %q, want info", event.Severity)
	}
	if event.Payload != record.EventType {
		t.Fatalf("payload = %q, want %q", event.Payload, record.EventType)
	}
	if event.OrgID != testOrg || event.DeviceID != testDevice {
		t.Fatalf("unexpected event: %+v", event)
	}
}
