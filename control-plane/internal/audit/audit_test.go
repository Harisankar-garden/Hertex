package audit

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	device "contracts.proto"
	"control-plane/internal/db"
)

const (
	testOrg    = "11111111-1111-1111-1111-111111111111"
	testDevice = "laptop-1"
)

type fakeTx struct {
	db.Tx
	event     *db.AuditEvent
	inserted  bool
	insertErr error
}

func (f *fakeTx) InsertAuditEvent(_ context.Context, event *db.AuditEvent) (bool, error) {
	if f.insertErr != nil {
		return false, f.insertErr
	}
	f.event = event
	return f.inserted, nil
}

type fakeStore struct {
	tx    *fakeTx
	orgID string
}

func (f *fakeStore) WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error {
	f.orgID = orgID
	return fn(f.tx)
}

func newTestService() (*Service, *fakeStore) {
	store := &fakeStore{tx: &fakeTx{inserted: true}}
	svc := NewService(store)
	svc.now = func() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) }
	return svc, store
}

func validEvent() *device.AuditEvent {
	hash := sha256.Sum256([]byte("payload"))
	return &device.AuditEvent{
		EventId:       "evt-1",
		OrgId:         "99999999-9999-9999-9999-999999999999",
		DeviceId:      "spoofed",
		EventType:     "usb_blocked",
		PayloadHash:   hash[:],
		TimestampUnix: 1795000000,
	}
}

func TestSubmitStoresAuthenticatedIdentity(t *testing.T) {
	svc, store := newTestService()

	ack, err := svc.Submit(context.Background(), testOrg, testDevice, validEvent())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if !ack.GetAccepted() || ack.GetEventId() != "evt-1" {
		t.Fatalf("unexpected ack: %+v", ack)
	}
	if store.orgID != testOrg || store.tx.event.OrgID != testOrg || store.tx.event.DeviceID != testDevice {
		t.Fatalf("spoofed identity was used: tx=%+v", store.tx.event)
	}
	if store.tx.event.EventType != "usb_blocked" || len(store.tx.event.PayloadHash) != sha256.Size {
		t.Fatalf("event fields not preserved: %+v", store.tx.event)
	}
}

func TestSubmitDuplicateIsIdempotent(t *testing.T) {
	svc, store := newTestService()
	store.tx.inserted = false

	ack, err := svc.Submit(context.Background(), testOrg, testDevice, validEvent())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if !ack.GetAccepted() {
		t.Fatalf("duplicate event should be acknowledged: %+v", ack)
	}
}

func TestSubmitDefaultsMissingTimestamp(t *testing.T) {
	svc, store := newTestService()
	event := validEvent()
	event.TimestampUnix = 0

	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	want := uint64(time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC).Unix())
	if store.tx.event.TimestampUnix != want {
		t.Fatalf("expected timestamp %d, got %d", want, store.tx.event.TimestampUnix)
	}
}

func TestSubmitRejectsMalformedEvents(t *testing.T) {
	svc, _ := newTestService()

	cases := []struct {
		name   string
		mutate func(*device.AuditEvent)
	}{
		{"missing event id", func(e *device.AuditEvent) { e.EventId = "" }},
		{"missing event type", func(e *device.AuditEvent) { e.EventType = "" }},
		{"short hash", func(e *device.AuditEvent) { e.PayloadHash = []byte("short") }},
		{"future timestamp", func(e *device.AuditEvent) {
			e.TimestampUnix = uint64(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Unix())
		}},
		{"ancient timestamp", func(e *device.AuditEvent) {
			e.TimestampUnix = uint64(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Unix())
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := validEvent()
			tc.mutate(event)
			if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("expected ErrInvalidRequest, got %v", err)
			}
		})
	}
}

func TestSubmitRequiresAuthenticatedIdentity(t *testing.T) {
	svc, _ := newTestService()
	if _, err := svc.Submit(context.Background(), "", testDevice, validEvent()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest, got %v", err)
	}
	if _, err := svc.Submit(context.Background(), testOrg, "", validEvent()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest, got %v", err)
	}
}

func TestSubmitPersistsMetadata(t *testing.T) {
	svc, store := newTestService()
	event := validEvent()
	event.MetadataJson = []byte(`{"severity":"warning","summary":"Blocked github.com","target":"github.com"}`)

	if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if string(store.tx.event.Metadata) != string(event.MetadataJson) {
		t.Fatalf("metadata not preserved: %s", store.tx.event.Metadata)
	}
}

func TestSubmitRejectsInvalidMetadata(t *testing.T) {
	svc, _ := newTestService()

	oversized := make([]byte, maxMetadataLen+1)
	for i := range oversized {
		oversized[i] = 'x'
	}

	cases := []struct {
		name     string
		metadata []byte
	}{
		{"not an object", []byte(`["severity"]`)},
		{"invalid json", []byte(`{"severity":`)},
		{"too large", oversized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := validEvent()
			event.MetadataJson = tc.metadata
			if _, err := svc.Submit(context.Background(), testOrg, testDevice, event); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("expected ErrInvalidRequest, got %v", err)
			}
		})
	}
}

func TestSubmitMapsUnknownDevice(t *testing.T) {
	svc, store := newTestService()
	store.tx.insertErr = db.ErrDeviceNotFound

	if _, err := svc.Submit(context.Background(), testOrg, testDevice, validEvent()); !errors.Is(err, ErrDeviceUnknown) {
		t.Fatalf("expected ErrDeviceUnknown, got %v", err)
	}
}
