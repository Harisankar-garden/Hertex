package anchor

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"control-plane/internal/audit"
)

func TestWORMSink_Immutable(t *testing.T) {
	sink := NewMemoryWORMSink()
	ctx := context.Background()
	root := sha256.Sum256([]byte("root-1"))

	err := sink.WriteAnchor(ctx, "org-1", 1, root[:], []byte("sig"))
	if err != nil {
		t.Fatalf("first write: %v", err)
	}

	// Second write to same seq must fail (WORM immutability).
	err = sink.WriteAnchor(ctx, "org-1", 1, root[:], []byte("sig2"))
	if err == nil {
		t.Fatal("expected WORM violation on duplicate write")
	}
}

func TestVerifyAgainstWORM_ValidRoot(t *testing.T) {
	sink := NewMemoryWORMSink()
	ctx := context.Background()

	// Simulate 3 audit events.
	events := [][]byte{
		[]byte("event-1"),
		[]byte("event-2"),
		[]byte("event-3"),
	}
	root := computeMerkleRoot(events)
	if err := sink.WriteAnchor(ctx, "org-1", 1, root, []byte("sig")); err != nil {
		t.Fatal(err)
	}

	// Verification with same events passes.
	err := VerifyAgainstWORM(ctx, sink, "org-1", 1, events)
	if err != nil {
		t.Fatalf("valid verification failed: %v", err)
	}
}

func TestVerifyAgainstWORM_TamperedEvent_Detected(t *testing.T) {
	sink := NewMemoryWORMSink()
	ctx := context.Background()

	events := [][]byte{
		[]byte("event-1"),
		[]byte("event-2"),
		[]byte("event-3"),
	}
	root := computeMerkleRoot(events)
	if err := sink.WriteAnchor(ctx, "org-1", 1, root, []byte("sig")); err != nil {
		t.Fatal(err)
	}

	// Tamper with ONE event (simulates DB row modification).
	tampered := [][]byte{
		[]byte("event-1"),
		[]byte("TAMPERED-event-2"), // attacker modified this row
		[]byte("event-3"),
	}

	err := VerifyAgainstWORM(ctx, sink, "org-1", 1, tampered)
	if err == nil {
		t.Fatal("expected TAMPER DETECTED but verification passed")
	}
	t.Logf("Tamper detection: %v", err)
}

func TestVerifyAgainstWORM_DeletedEvent_Detected(t *testing.T) {
	sink := NewMemoryWORMSink()
	ctx := context.Background()

	events := [][]byte{
		[]byte("event-1"),
		[]byte("event-2"),
		[]byte("event-3"),
	}
	root := computeMerkleRoot(events)
	if err := sink.WriteAnchor(ctx, "org-1", 1, root, []byte("sig")); err != nil {
		t.Fatal(err)
	}

	// Attacker deletes one event.
	deleted := [][]byte{
		[]byte("event-1"),
		[]byte("event-3"),
	}

	err := VerifyAgainstWORM(ctx, sink, "org-1", 1, deleted)
	if err == nil {
		t.Fatal("expected TAMPER DETECTED for deleted event")
	}
}

func TestVerifyAgainstWORM_AddedEvent_Detected(t *testing.T) {
	sink := NewMemoryWORMSink()
	ctx := context.Background()

	events := [][]byte{[]byte("event-1"), []byte("event-2")}
	root := computeMerkleRoot(events)
	if err := sink.WriteAnchor(ctx, "org-1", 1, root, []byte("sig")); err != nil {
		t.Fatal(err)
	}

	// Attacker inserts a fake event.
	inserted := [][]byte{[]byte("event-1"), []byte("fake-event"), []byte("event-2")}

	err := VerifyAgainstWORM(ctx, sink, "org-1", 1, inserted)
	if err == nil {
		t.Fatal("expected TAMPER DETECTED for inserted event")
	}
}

func TestSIEMExport_CEF(t *testing.T) {
	exporter := &MemorySIEMExporter{}
	event := audit.SIEMEvent{
		OrgID: "org-1", DeviceID: "d1", EventType: "tamper",
		Severity: "critical", Payload: "binary modified",
	}
	cef := FormatCEF(event)
	if cef == "" {
		t.Fatal("empty CEF")
	}
	if err := exporter.Export(context.Background(), []audit.SIEMEvent{event}); err != nil {
		t.Fatal(err)
	}
	if len(exporter.Events) != 1 {
		t.Fatalf("expected 1 exported event, got %d", len(exporter.Events))
	}
}

func TestSIEMExport_CEFEscapesUntrustedFields(t *testing.T) {
	event := audit.SIEMEvent{
		DeviceID: "d1", EventType: "tamper", Severity: "critical",
		Payload: "line one\nCEF:0|forged|event=1",
	}
	cef := FormatCEF(event)
	if strings.Contains(cef, "\n") {
		t.Fatalf("CEF contains a raw newline: %q", cef)
	}
	if !strings.Contains(cef, `msg=line one\nCEF:0|forged|event\=1`) {
		t.Fatalf("payload was not escaped: %q", cef)
	}
}

func TestSIEMExport_CEFDeviceIDUsesExtensionKey(t *testing.T) {
	event := audit.SIEMEvent{
		DeviceID: "d1=x|2", EventType: "tamper", Severity: "critical",
	}
	cef := FormatCEF(event)
	if strings.Contains(cef, "src=") {
		t.Fatalf("CEF must not use the src (source address) field for a device id: %q", cef)
	}
	// The device id is an extension value, so its reserved characters are
	// escaped and it cannot forge another extension field.
	if !strings.Contains(cef, `deviceId=d1\=x|2`) {
		t.Fatalf("device id was not escaped: %q", cef)
	}
}

func TestSIEMExport_JSON(t *testing.T) {
	event := audit.SIEMEvent{OrgID: "org-1", DeviceID: "d1", EventType: "compliance"}
	data, err := FormatJSON(event)
	if err != nil {
		t.Fatalf("format JSON: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("empty JSON")
	}
}

func TestMerkleRoot_Deterministic(t *testing.T) {
	events := [][]byte{[]byte("a"), []byte("b"), []byte("c")}
	r1 := computeMerkleRoot(events)
	r2 := computeMerkleRoot(events)
	if string(r1) != string(r2) {
		t.Fatal("Merkle root not deterministic")
	}
}

func TestMerkleRoot_SingleEvent(t *testing.T) {
	events := [][]byte{[]byte("only-event")}
	root := computeMerkleRoot(events)
	if len(root) != 32 {
		t.Fatalf("expected 32-byte root, got %d", len(root))
	}
}
