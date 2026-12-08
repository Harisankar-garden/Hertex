package inventory

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"control-plane/internal/db"
)

// AuditEventView is one immutable audit event as the console shows it.
type AuditEventView struct {
	EventID      string    `json:"event_id"`
	DeviceID     string    `json:"device_id"`
	EventType    string    `json:"event_type"`
	Timestamp    time.Time `json:"timestamp"`
	Severity     string    `json:"severity"`
	Summary      string    `json:"summary"`
	Actor        string    `json:"actor,omitempty"`
	Policy       string    `json:"policy,omitempty"`
	Target       string    `json:"target,omitempty"`
	SerialNumber string    `json:"serial_number,omitempty"`
	// Action is what the endpoint did: "blocked" or "allowed". Only
	// enforcement events carry it, and it is what tells a blocked attempt
	// apart from a permitted one.
	Action       string         `json:"action,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	EventHash    string         `json:"event_hash,omitempty"`
	PreviousHash string         `json:"previous_hash,omitempty"`
	MerkleRoot   string         `json:"merkle_root,omitempty"`
}

// AuditAnchorView is the newest signed Merkle root covering the chain.
type AuditAnchorView struct {
	Seq       uint64    `json:"seq"`
	Root      string    `json:"root"`
	Signature string    `json:"signature,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// auditMetadata is the optional context an agent attached to an event.
type auditMetadata struct {
	Severity         string `json:"severity"`
	Summary          string `json:"summary"`
	Actor            string `json:"actor"`
	Policy           string `json:"policy"`
	PolicyID         string `json:"policy_id"`
	Target           string `json:"target"`
	SerialNumber     string `json:"serial_number"`
	Action           string `json:"action"`
	Vendor           string `json:"vendor"`
	Model            string `json:"model"`
	Scope            string `json:"scope"`
	ScopeTarget      string `json:"scope_target"`
	AccessMode       string `json:"access_mode"`
	Status           string `json:"status"`
	DetectedDeviceID string `json:"detected_device_id"`
}

// AuditEvents returns the organisation's audit trail and the newest anchor.
//
// The trail is read-only: the portal can inspect it but never change it.
func (s *Service) AuditEvents(ctx context.Context, orgID string, limit int) ([]AuditEventView, *AuditAnchorView, error) {
	var records []*db.AuditEvent
	var anchor *db.Anchor

	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListAuditEvents(ctx, orgID, limit)
		if txErr != nil {
			return txErr
		}
		anchor, txErr = tx.LatestAnchor(ctx, orgID)
		if txErr != nil && !errors.Is(txErr, db.ErrNotFound) {
			return txErr
		}
		if errors.Is(txErr, db.ErrNotFound) {
			anchor = nil
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("inventory: list audit events: %w", err)
	}

	var root string
	var anchorView *AuditAnchorView
	if anchor != nil {
		root = hex.EncodeToString(anchor.Root)
		anchorView = &AuditAnchorView{
			Seq:       anchor.Seq,
			Root:      root,
			Signature: hex.EncodeToString(anchor.Signature),
			CreatedAt: anchor.CreatedAt.UTC(),
		}
	}

	views := make([]AuditEventView, 0, len(records))
	for _, record := range records {
		metadata := decodeAuditMetadata(record.Metadata)
		rawMetadata := decodeAuditMetadataMap(record.Metadata)
		view := AuditEventView{
			EventID:      record.EventID,
			DeviceID:     record.DeviceID,
			EventType:    record.EventType,
			Timestamp:    time.Unix(int64(record.TimestampUnix), 0).UTC(),
			Severity:     severityFor(record.EventType, metadata.Severity),
			Summary:      summaryFor(record.EventType, metadata.Summary, metadata),
			Actor:        firstNonEmpty(metadata.Actor, defaultActor(record.DeviceID)),
			Policy:       firstNonEmpty(metadata.PolicyID, metadata.Policy),
			Target:       metadata.Target,
			SerialNumber: metadata.SerialNumber,
			Action:       metadata.Action,
			Metadata:     rawMetadata,
			EventHash:    hex.EncodeToString(record.PayloadHash),
			PreviousHash: hex.EncodeToString(record.PreviousHash),
			MerkleRoot:   root,
		}
		views = append(views, view)
	}
	return views, anchorView, nil
}

// decodeAuditMetadata parses the optional event metadata.
func decodeAuditMetadata(raw []byte) auditMetadata {
	metadata := auditMetadata{}
	if len(raw) == 0 {
		return metadata
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return auditMetadata{}
	}
	return metadata
}

// decodeAuditMetadataMap returns the complete metadata object for the API.
func decodeAuditMetadataMap(raw []byte) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	metadata := map[string]any{}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return nil
	}
	return metadata
}

// severityFor derives the severity shown on the event. The agent's own value
// wins; otherwise the event type decides.
func severityFor(eventType, declared string) string {
	switch strings.ToLower(declared) {
	case "critical", "warning", "info":
		return strings.ToLower(declared)
	}

	typeName := strings.ToLower(eventType)
	switch typeName {
	case USBEventStorageDetected, USBEventSerialRegistered, USBEventSerialApproved:
		return "info"
	case USBEventSerialBlocked, USBEventSerialRevoked:
		return "warning"
	case "policy.apply_failed":
		// Enforcement could not be updated; the endpoint is still on the last
		// good policy, which may be stale.
		return "critical"
	case "policy.rejected", "policy.exempt":
		return "warning"
	case "certificate.renewal_failed":
		// The device still holds a valid certificate, but it will expire
		// unless the next renewal succeeds.
		return "critical"
	case "certificate.renewed":
		return "info"
	}
	switch {
	case strings.Contains(typeName, "tamper"), strings.Contains(typeName, "critical"),
		strings.Contains(typeName, "integrity"), strings.Contains(typeName, "revoked"):
		return "critical"
	case strings.Contains(typeName, "blocked"), strings.Contains(typeName, "denied"),
		strings.Contains(typeName, "violation"), strings.Contains(typeName, "warning"),
		strings.Contains(typeName, "offline"), strings.Contains(typeName, "expired"):
		return "warning"
	default:
		return "info"
	}
}

// summaryFor writes the one-line explanation shown in the event list.
func summaryFor(eventType, declared string, metadata ...auditMetadata) string {
	if declared != "" {
		return declared
	}
	if len(metadata) > 0 {
		if summary := usbSummaryFor(eventType, metadata[0]); summary != "" {
			return summary
		}
	}
	words := strings.NewReplacer(".", " ", "_", " ", "-", " ").Replace(eventType)
	return capitalise(words)
}

// usbSummaryFor writes a readable one-line explanation for registry events.
func usbSummaryFor(eventType string, metadata auditMetadata) string {
	serial := strings.TrimSpace(metadata.SerialNumber)
	if serial == "" {
		return ""
	}
	endpoint := strings.TrimSpace(metadata.DetectedDeviceID)
	if endpoint == "" && metadata.Scope == USBScopeDevice {
		endpoint = strings.TrimSpace(metadata.ScopeTarget)
	}
	forEndpoint := ""
	if endpoint != "" {
		forEndpoint = " for " + endpoint
	}

	switch eventType {
	case USBEventStorageDetected:
		return "USB storage " + serial + " detected" + forEndpoint
	case USBEventSerialRegistered:
		return "USB serial " + serial + " registered"
	case USBEventSerialApproved:
		return "USB serial " + serial + " approved" + forEndpoint
	case USBEventSerialBlocked:
		return "USB serial " + serial + " blocked" + forEndpoint
	case USBEventSerialRevoked:
		return "USB serial " + serial + " decision revoked" + forEndpoint
	default:
		return ""
	}
}

// capitalise upper-cases the first letter of every word.
func capitalise(value string) string {
	fields := strings.Fields(value)
	for index, field := range fields {
		if field == "" {
			continue
		}
		runes := []rune(field)
		runes[0] = unicode.ToUpper(runes[0])
		fields[index] = string(runes)
	}
	return strings.Join(fields, " ")
}

// defaultActor names the component that produced an event without metadata.
func defaultActor(deviceID string) string {
	if deviceID != "" {
		return "endpoint-agent"
	}
	return "control-plane"
}

// firstNonEmpty returns the first non-empty candidate.
func firstNonEmpty(candidates ...string) string {
	for _, candidate := range candidates {
		if candidate != "" {
			return candidate
		}
	}
	return ""
}
