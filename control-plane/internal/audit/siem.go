package audit

// Mirroring audit events to an external SIEM.
//
// The PostgreSQL audit log is the source of truth; the SIEM is a mirror that
// makes the trail searchable in the operator's existing tooling. A collector
// that is unreachable must not stop an endpoint from reporting, so an export
// failure is logged loudly and the submission still succeeds — the event is
// already durable in the audit table, and the Merkle anchors cover it.

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"time"

	"control-plane/internal/db"
)

// SIEMEvent is one audit event in the shape a SIEM collector expects.
type SIEMEvent struct {
	OrgID     string
	DeviceID  string
	EventType string
	Timestamp time.Time
	Payload   string
	Severity  string
}

// SIEMExporter mirrors audit events to an external collector.
type SIEMExporter interface {
	Export(ctx context.Context, events []SIEMEvent) error
}

// siemMetadata is the operator context an agent attaches to an event.
type siemMetadata struct {
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Target   string `json:"target"`
}

// siemEventFrom turns a stored audit event into its SIEM representation.
//
// The agent's own context is preferred, because that is what the operator
// reads: the severity and the plain-language summary. Malformed metadata
// falls back to the event type rather than failing the export.
func siemEventFrom(record *db.AuditEvent) SIEMEvent {
	event := SIEMEvent{
		OrgID:     record.OrgID,
		DeviceID:  record.DeviceID,
		EventType: record.EventType,
		Timestamp: time.Unix(int64(record.TimestampUnix), 0).UTC(),
		Severity:  "info",
		Payload:   record.EventType,
	}

	var meta siemMetadata
	if len(record.Metadata) > 0 {
		if err := json.Unmarshal(record.Metadata, &meta); err == nil {
			if severity := strings.TrimSpace(meta.Severity); severity != "" {
				event.Severity = severity
			}
			if summary := strings.TrimSpace(meta.Summary); summary != "" {
				event.Payload = summary
			} else if target := strings.TrimSpace(meta.Target); target != "" {
				event.Payload = target
			}
		}
	}
	return event
}

// exportToSIEM mirrors one event and reports a failure without failing the
// audit submission.
func (s *Service) exportToSIEM(ctx context.Context, record *db.AuditEvent) {
	if s.exporter == nil {
		return
	}
	if err := s.exporter.Export(ctx, []SIEMEvent{siemEventFrom(record)}); err != nil {
		log.Printf("audit: SIEM export failed for event %s (device %s): %v",
			record.EventID, record.DeviceID, err)
	}
}
