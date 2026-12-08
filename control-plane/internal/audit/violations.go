package audit

import (
	"encoding/json"
	"strings"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/eventtypes"
)

// The enforcement event types an agent emits when a control actually acted on
// something. Everything else the agent reports (enrollment, policy lifecycle,
// certificate renewal) is telemetry, not a violation, and must never appear in
// the console's violations feed.
const (
	EventDomainBlocked      = eventtypes.DomainBlocked
	EventApplicationBlocked = eventtypes.ApplicationBlocked
	EventUSBStorageDetected = eventtypes.USBStorageDetected
)

// The actions the console understands. The same set is constrained by a CHECK
// constraint on app.violations.action.
const (
	ActionBlocked = eventtypes.ActionBlocked
	ActionAllowed = eventtypes.ActionAllowed
)

// violationKind maps an enforcement event type onto the violation kinds the
// console understands.
//
// The values are constrained by a CHECK constraint on app.violations.kind, so
// they must match exactly.
var violationKind = map[string]string{
	EventDomainBlocked:      "domain",
	EventApplicationBlocked: "application",
	EventUSBStorageDetected: "external_device",
}

// enforcementMetadata is the operator context an agent attaches to an
// enforcement event. Only the fields the projection needs are decoded.
type enforcementMetadata struct {
	// Target is what the control acted on: the domain, the executable or the
	// storage device's serial number.
	Target string `json:"target"`
	// Action is what the endpoint did: "blocked" or "allowed".
	Action string `json:"action"`
	// PolicyID names the policy that made the decision.
	PolicyID string `json:"policy_id"`
}

// projectViolation turns an enforcement audit event into the violation row it
// represents.
//
// It returns false when the event is not an enforcement event, when the agent
// did not say what happened, or when the agent said the attempt was permitted.
// A device the policy allows is not a violation, and counting it as one would
// make the dashboard lie about how much the organisation is actually blocking.
func projectViolation(record *db.AuditEvent) (*db.Violation, bool) {
	kind, ok := violationKind[record.EventType]
	if !ok {
		return nil, false
	}

	meta, err := decodeEnforcementMetadata(record.Metadata)
	if err != nil {
		return nil, false
	}

	action := strings.ToLower(strings.TrimSpace(meta.Action))
	if action != ActionBlocked {
		return nil, false
	}

	target := strings.TrimSpace(meta.Target)
	if target == "" {
		return nil, false
	}

	return &db.Violation{
		OrgID:       record.OrgID,
		DeviceID:    record.DeviceID,
		ViolationID: record.EventID,
		Kind:        kind,
		Target:      target,
		Action:      ActionBlocked,
		PolicyID:    strings.TrimSpace(meta.PolicyID),
		OccurredAt:  time.Unix(int64(record.TimestampUnix), 0).UTC(),
	}, true
}

// decodeEnforcementMetadata reads the optional context object an agent
// attached. Malformed metadata is not fatal here: the audit record itself is
// already valid and must be kept, so a violation is simply not projected.
func decodeEnforcementMetadata(raw []byte) (enforcementMetadata, error) {
	if len(raw) == 0 {
		return enforcementMetadata{}, nil
	}

	var meta enforcementMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return enforcementMetadata{}, err
	}
	return meta, nil
}
