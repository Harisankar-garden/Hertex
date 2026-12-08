// Package audit implements append-only audit event ingestion.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	device "contracts.proto"
	"control-plane/internal/db"
)

var (
	// ErrInvalidRequest marks a malformed audit event.
	ErrInvalidRequest = errors.New("invalid audit event")
	// ErrDeviceUnknown marks an event from a device that is not enrolled.
	ErrDeviceUnknown = errors.New("audit device is not enrolled")
)

const (
	maxEventTypeLen = 128
	maxEventIDLen   = 128
	// maxMetadataLen bounds the optional operator context an agent may attach.
	// It is small on purpose: metadata is context, not a payload channel.
	maxMetadataLen = 8 * 1024
	// Accept events from devices that were offline for up to a year, but
	// reject timestamps too far in the future.
	maxFutureSkew = 10 * time.Minute
	maxEventAge   = 365 * 24 * time.Hour
)

// Store opens org-scoped transactions. *db.DB satisfies it.
type Store interface {
	WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error
}

// Service ingests device audit events.
type Service struct {
	store    Store
	now      func() time.Time
	exporter SIEMExporter
}

// NewService creates an audit ingestion service.
func NewService(store Store) *Service {
	return &Service{store: store, now: time.Now}
}

// SetSIEMExporter mirrors every accepted audit event to an external SIEM.
//
// The export is best effort: the audit table is the source of truth, and a
// collector that is down must not stop an endpoint from reporting. It is
// safe to call before the service starts serving.
func (s *Service) SetSIEMExporter(exporter SIEMExporter) {
	s.exporter = exporter
}

// Submit validates and stores one audit event for the authenticated org/device.
// Device-supplied org_id/device_id fields are deliberately ignored.
func (s *Service) Submit(ctx context.Context, orgID, deviceID string, event *device.AuditEvent) (*device.AuditAck, error) {
	if event == nil {
		return nil, fmt.Errorf("%w: event is required", ErrInvalidRequest)
	}
	if orgID == "" || deviceID == "" {
		return nil, fmt.Errorf("%w: authenticated org_id and device_id are required", ErrInvalidRequest)
	}

	eventID := event.GetEventId()
	if eventID == "" || len(eventID) > maxEventIDLen {
		return nil, fmt.Errorf("%w: event_id must be 1-%d bytes", ErrInvalidRequest, maxEventIDLen)
	}
	eventType := event.GetEventType()
	if eventType == "" || len(eventType) > maxEventTypeLen {
		return nil, fmt.Errorf("%w: event_type must be 1-%d bytes", ErrInvalidRequest, maxEventTypeLen)
	}
	if len(event.GetPayloadHash()) != sha256.Size {
		return nil, fmt.Errorf("%w: payload_hash must be a %d-byte SHA-256 digest", ErrInvalidRequest, sha256.Size)
	}

	metadata, err := normaliseMetadata(event.GetMetadataJson())
	if err != nil {
		return nil, err
	}

	ts := event.GetTimestampUnix()
	if ts == 0 {
		ts = uint64(s.now().Unix())
	}
	eventTime := time.Unix(int64(ts), 0).UTC()
	now := s.now().UTC()
	if eventTime.After(now.Add(maxFutureSkew)) {
		return nil, fmt.Errorf("%w: timestamp is %s in the future", ErrInvalidRequest, eventTime.Sub(now))
	}
	if eventTime.Before(now.Add(-maxEventAge)) {
		return nil, fmt.Errorf("%w: timestamp is older than %s", ErrInvalidRequest, maxEventAge)
	}

	record := &db.AuditEvent{
		OrgID:         orgID,
		DeviceID:      deviceID,
		EventID:       eventID,
		EventType:     eventType,
		PayloadHash:   append([]byte(nil), event.GetPayloadHash()...),
		TimestampUnix: ts,
		Metadata:      metadata,
	}

	inserted := false
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		stored, err := tx.InsertAuditEvent(ctx, record)
		if err != nil {
			return err
		}
		if !stored {
			// The event id was already recorded. The audit record and any
			// violation it produced are already there, so there is nothing
			// left to do: replaying an event must not duplicate it.
			return nil
		}
		inserted = true

		// Enforcement events also feed the console's violations list. The
		// projection happens in the same transaction as the audit record so a
		// violation can never exist without the audit entry that justifies
		// it: the console would otherwise be able to show an enforcement
		// action that the tamper-evident log does not contain.
		//
		// A failure here rolls the audit record back too, and the agent
		// retries the event: delivery is at-least-once and the event id is
		// the identity of the record, so a retry cannot duplicate anything.
		if violation, ok := projectViolation(record); ok {
			if err := tx.InsertViolation(ctx, violation); err != nil {
				return err
			}
		}

		return nil
	}); err != nil {
		if errors.Is(err, db.ErrDeviceNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrDeviceUnknown, deviceID)
		}
		return nil, err
	}

	// Mirror the event to the SIEM once it is durable. A replayed event is
	// not exported again: the collector already has it.
	if inserted {
		s.exportToSIEM(ctx, record)
	}

	return &device.AuditAck{
		EventId:  eventID,
		Accepted: true,
	}, nil
}

// normaliseMetadata validates the optional context object an agent attaches.
// An empty value is allowed; anything else must be a JSON object within the
// size cap so a device cannot use the audit channel as bulk storage.
func normaliseMetadata(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxMetadataLen {
		return nil, fmt.Errorf("%w: metadata_json must be at most %d bytes", ErrInvalidRequest, maxMetadataLen)
	}

	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("%w: metadata_json must be a JSON object", ErrInvalidRequest)
	}

	return append([]byte(nil), raw...), nil
}
