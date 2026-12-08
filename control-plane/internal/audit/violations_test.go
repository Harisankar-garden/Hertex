package audit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	device "contracts.proto"
	"control-plane/internal/db"
)

// projectionTx records the violations a submission produces.
type projectionTx struct {
	db.Tx
	violations []*db.Violation
	insertErr  error
	inserted   bool
}

func (p *projectionTx) InsertAuditEvent(_ context.Context, _ *db.AuditEvent) (bool, error) {
	return p.inserted, nil
}

func (p *projectionTx) InsertViolation(_ context.Context, violation *db.Violation) error {
	if p.insertErr != nil {
		return p.insertErr
	}
	p.violations = append(p.violations, violation)
	return nil
}

type projectionStore struct {
	tx *projectionTx
}

func (p *projectionStore) WithOrgTx(_ context.Context, _ string, fn func(db.Tx) error) error {
	return fn(p.tx)
}

func newProjectionService() (*Service, *projectionTx) {
	tx := &projectionTx{inserted: true}
	svc := NewService(&projectionStore{tx: tx})
	svc.now = func() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) }
	return svc, tx
}

func enforcementEvent(eventType, eventID string, metadata map[string]string) *device.AuditEvent {
	hash := sha256.Sum256([]byte("payload"))
	raw, err := json.Marshal(metadata)
	if err != nil {
		panic(err)
	}
	return &device.AuditEvent{
		EventId:       eventID,
		EventType:     eventType,
		PayloadHash:   hash[:],
		TimestampUnix: uint64(time.Date(2026, 11, 21, 11, 30, 0, 0, time.UTC).Unix()),
		MetadataJson:  raw,
	}
}

func TestSubmitProjectsEnforcementEventsOntoViolations(t *testing.T) {
	cases := []struct {
		name       string
		eventType  string
		metadata   map[string]string
		wantKind   string
		wantTarget string
	}{
		{
			name:       "domain",
			eventType:  EventDomainBlocked,
			metadata:   map[string]string{"action": "blocked", "target": "github.com", "policy_id": "pol-1"},
			wantKind:   "domain",
			wantTarget: "github.com",
		},
		{
			name:       "application",
			eventType:  EventApplicationBlocked,
			metadata:   map[string]string{"action": "blocked", "target": "evil.exe", "policy_id": "pol-1"},
			wantKind:   "application",
			wantTarget: "evil.exe",
		},
		{
			name:       "storage device",
			eventType:  EventUSBStorageDetected,
			metadata:   map[string]string{"action": "blocked", "target": "SN-123", "policy_id": "pol-2"},
			wantKind:   "external_device",
			wantTarget: "SN-123",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, tx := newProjectionService()

			event := enforcementEvent(tc.eventType, "evt-block-1", tc.metadata)
			if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
				t.Fatalf("Submit: %v", err)
			}

			if len(tx.violations) != 1 {
				t.Fatalf("expected one violation, got %d", len(tx.violations))
			}
			violation := tx.violations[0]
			if violation.Kind != tc.wantKind {
				t.Fatalf("expected kind %q, got %q", tc.wantKind, violation.Kind)
			}
			if violation.Target != tc.wantTarget {
				t.Fatalf("expected target %q, got %q", tc.wantTarget, violation.Target)
			}
			if violation.Action != ActionBlocked {
				t.Fatalf("expected action %q, got %q", ActionBlocked, violation.Action)
			}
			if violation.ViolationID != "evt-block-1" {
				t.Fatalf("expected the event id as violation id, got %q", violation.ViolationID)
			}
			if violation.OrgID != testOrg || violation.DeviceID != testDevice {
				t.Fatalf("wrong identity on the violation: %+v", violation)
			}
			if violation.PolicyID != tc.metadata["policy_id"] {
				t.Fatalf("expected policy %q, got %q", tc.metadata["policy_id"], violation.PolicyID)
			}
			wantOccurred := time.Unix(int64(event.TimestampUnix), 0).UTC()
			if !violation.OccurredAt.Equal(wantOccurred) {
				t.Fatalf("expected occurred_at %s, got %s", wantOccurred, violation.OccurredAt)
			}
		})
	}
}

func TestSubmitDoesNotProjectPermittedDevice(t *testing.T) {
	svc, tx := newProjectionService()

	event := enforcementEvent(EventUSBStorageDetected, "evt-allowed-1", map[string]string{
		"action": "allowed",
		"target": "SN-123",
	})
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("Submit: %v", err)
	}

	if len(tx.violations) != 0 {
		t.Fatalf("a permitted device is not a violation, got %+v", tx.violations)
	}
}

func TestSubmitDoesNotProjectTelemetryEvents(t *testing.T) {
	svc, tx := newProjectionService()

	event := enforcementEvent("agent.enrolled", "evt-enrolled-1", map[string]string{
		"action": "blocked",
		"target": "device-1",
	})
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("Submit: %v", err)
	}

	if len(tx.violations) != 0 {
		t.Fatalf("lifecycle events are not violations, got %+v", tx.violations)
	}
}

func TestSubmitDoesNotProjectEventWithoutTarget(t *testing.T) {
	svc, tx := newProjectionService()

	event := enforcementEvent(EventDomainBlocked, "evt-no-target", map[string]string{
		"action": "blocked",
	})
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("Submit: %v", err)
	}

	if len(tx.violations) != 0 {
		t.Fatalf("a violation without a target cannot be rendered, got %+v", tx.violations)
	}
}

func TestSubmitDoesNotProjectDuplicateEvent(t *testing.T) {
	svc, tx := newProjectionService()
	tx.inserted = false

	event := enforcementEvent(EventDomainBlocked, "evt-dup", map[string]string{
		"action": "blocked",
		"target": "github.com",
	})
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("Submit: %v", err)
	}

	if len(tx.violations) != 0 {
		t.Fatalf("a replayed event must not produce a second violation, got %+v", tx.violations)
	}
}

func TestSubmitFailsWhenTheViolationCannotBeStored(t *testing.T) {
	svc, tx := newProjectionService()
	tx.insertErr = errors.New("insert violation: connection reset")

	event := enforcementEvent(EventDomainBlocked, "evt-fail", map[string]string{
		"action": "blocked",
		"target": "github.com",
	})
	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err == nil {
		t.Fatal("expected the submission to fail so the agent retries the event")
	}
}

func TestProjectViolationRejectsUnknownAction(t *testing.T) {
	record := &db.AuditEvent{
		EventType: EventDomainBlocked,
		EventID:   "evt-1",
		Metadata:  []byte(`{"action":"maybe","target":"github.com"}`),
	}
	if _, ok := projectViolation(record); ok {
		t.Fatal("an action the console does not understand must not be projected")
	}
}

func TestProjectViolationIsCaseInsensitiveOnAction(t *testing.T) {
	record := &db.AuditEvent{
		EventType: EventDomainBlocked,
		EventID:   "evt-1",
		Metadata:  []byte(`{"action":"BLOCKED","target":"github.com"}`),
	}
	violation, ok := projectViolation(record)
	if !ok {
		t.Fatal("expected the event to be projected")
	}
	if violation.Action != ActionBlocked {
		t.Fatalf("expected action %q, got %q", ActionBlocked, violation.Action)
	}
}

func TestProjectViolationIgnoresMalformedMetadata(t *testing.T) {
	record := &db.AuditEvent{
		EventType: EventDomainBlocked,
		EventID:   "evt-1",
		Metadata:  []byte(`{"action":`),
	}
	if _, ok := projectViolation(record); ok {
		t.Fatal("malformed metadata must not produce a violation")
	}
}

func TestProjectViolationIgnoresEmptyMetadata(t *testing.T) {
	record := &db.AuditEvent{
		EventType: EventDomainBlocked,
		EventID:   "evt-1",
	}
	if _, ok := projectViolation(record); ok {
		t.Fatal("an event without metadata has no action, so it is not a violation")
	}
}
