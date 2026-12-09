package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Domain errors returned by the store layer. Services map these to gRPC codes.
var (
	ErrInvalidArgument = errors.New("invalid argument")
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrTokenInvalid    = errors.New("enrollment token invalid, expired, or already used")
	ErrDeviceNotFound  = errors.New("device not found")
	ErrOrgNotFound     = errors.New("organisation not found")
)

// EnrollmentToken is a device enrollment credential.
//
// A token is single-use by default. A reusable token is a "group deployment
// key": it may be redeemed up to MaxUses times (or without limit when MaxUses
// is nil) until it expires or is revoked. Every redemption places the device in
// GroupID, so a fleet rollout needs one key instead of one token per PC.
type EnrollmentToken struct {
	ID           string
	OrgID        string
	JTI          string
	DeviceIDHint string
	// GroupID is the device group the enrolled device joins. Empty means the
	// organisation default ("no group").
	GroupID    string
	Reusable   bool
	MaxUses    *int
	Uses       int
	ExpiresAt  time.Time
	CreatedAt  time.Time
	UsedAt     *time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// Status is the lifecycle state the console renders for a token.
func (t *EnrollmentToken) Status(now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case !t.ExpiresAt.After(now):
		return "expired"
	case t.Reusable:
		if t.MaxUses != nil && t.Uses >= *t.MaxUses {
			return "exhausted"
		}
		return "active"
	case t.UsedAt != nil:
		return "used"
	default:
		return "active"
	}
}

// Device is a registered endpoint within an organisation.
type Device struct {
	ID           string
	OrgID        string
	DeviceID     string
	Serial       string
	CommonName   string
	Status       string
	EnrolledAt   time.Time
	LastSeenAt   time.Time
	CertNotAfter time.Time
	Metadata     []byte
}

// USBDevice is one removable-storage serial in the organisation registry.
// DetectedDeviceID is the endpoint's external identifier; it is empty when
// the drive was pre-registered before an agent reported it.
type USBDevice struct {
	ID               string
	OrgID            string
	SerialNumber     string
	Vendor           string
	Model            string
	Capacity         string
	Label            string
	AccessMode       string
	Scope            string
	ScopeTarget      string
	Status           string
	DetectedDeviceID string
	DetectedAt       time.Time
	DecidedAt        time.Time
	DecidedBy        string
	Metadata         []byte
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// PeripheralRule is one organisation-level rule for a peripheral class.
type PeripheralRule struct {
	OrgID       string
	ID          string
	Name        string
	Description string
	Enabled     bool
	UpdatedAt   time.Time
}

// DeviceGroup is one node in the organisation's device-group hierarchy.
//
// GroupID is the external identifier the admin API exposes and the policy
// scope refers to; it is unique within the organisation. ParentGroupID is
// empty for a root group.
type DeviceGroup struct {
	ID            string
	OrgID         string
	GroupID       string
	Name          string
	ParentGroupID string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Group returns the device group label carried in the metadata JSON blob.
// It returns an empty string when the metadata has no group tag.
func (d *Device) Group() string {
	return metadataString(d.Metadata, "group")
}

// Platform returns the operating-system platform recorded in metadata.
func (d *Device) Platform() string {
	return metadataString(d.Metadata, "os")
}

// AgentVersion returns the agent version recorded in metadata.
func (d *Device) AgentVersion() string {
	return metadataString(d.Metadata, "agent_version")
}

// metadataString extracts a top-level string field from a JSON metadata blob.
// Malformed metadata is treated as absent rather than an error so a corrupt
// row can never break the whole device listing.
func metadataString(metadata []byte, key string) string {
	if len(metadata) == 0 {
		return ""
	}
	var fields map[string]any
	if err := json.Unmarshal(metadata, &fields); err != nil {
		return ""
	}
	value, ok := fields[key].(string)
	if !ok {
		return ""
	}
	return value
}

// Certificate is the metadata record for an issued X.509 certificate.
type Certificate struct {
	ID           string
	OrgID        string
	DeviceRowID  *string
	SerialNumber string
	Profile      string
	Subject      string
	NotBefore    time.Time
	NotAfter     time.Time
	IssuerSerial string
	Status       string
}

// Policy is a signed policy bundle. Payload is the DEK-encrypted canonical
// policy document; Signature is the Ed25519 signature over the plaintext.
type Policy struct {
	ID           string
	OrgID        string
	PolicyID     string
	VersionEpoch uint64
	Payload      []byte
	Signature    []byte
	SigningKeyID string
	Description  string
	CreatedBy    string
}

// PolicyRuleSet is the plaintext, editable policy document for an org. The
// JSON slices are stored as JSONB; the inventory service owns their shape.
//
// Scope selects which document this is: "global" is the organisation default
// and a device-group id scopes the document to that group.
type PolicyRuleSet struct {
	OrgID               string
	Scope               string
	Revision            uint64
	DefaultDomainAction string
	// AuditOnly puts application control into audit mode: the endpoint
	// reports what it would have blocked without blocking it.
	AuditOnly       bool
	Applications    []byte
	ExternalDevices []byte
	Domains         []byte
	UpdatedAt       time.Time
	UpdatedBy       string
}

// DevicePolicyOverride carries the per-device exceptions managed from the
// admin portal: an exemption flag for administrator workstations and explicit
// domain overrides that differ from the organisation rule set.
type DevicePolicyOverride struct {
	OrgID           string
	DeviceRowID     string
	DeviceID        string
	Exempt          bool
	ExemptReason    string
	DomainOverrides map[string]bool
	UpdatedAt       time.Time
}

// DeviceProtection is the compact protection summary joined onto the device
// listing so the portal can show exemption and violation badges without an
// extra request per row.
type DeviceProtection struct {
	DeviceID       string
	Exempt         bool
	ExemptReason   string
	ViolationCount int
}

// Violation is one blocked (or explicitly allowed) attempt reported by an
// endpoint agent. Kind is one of domain, application or external_device.
type Violation struct {
	ID          string
	OrgID       string
	DeviceID    string
	ViolationID string
	Kind        string
	Target      string
	Action      string
	PolicyID    string
	OccurredAt  time.Time
	ReceivedAt  time.Time
}

// ViolationCounts aggregates violation totals for the dashboard and the
// per-device report.
type ViolationCounts struct {
	Total          int
	Last24h        int
	Domain         int
	Application    int
	ExternalDevice int
}

// PolicyAssignment links a policy to devices or device groups within an org.
// A nil DeviceID means the assignment applies to all devices in the org.
// DeviceGroup, when set, further scopes the assignment to devices tagged with
// that group label. Priority orders assignments: lower numbers win.
type PolicyAssignment struct {
	ID          string
	OrgID       string
	PolicyID    string  // app.policies.id
	DeviceID    *string // nil = all devices in org
	DeviceGroup string
	Priority    int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// AuditEvent is an append-only audit record submitted by a device.
type AuditEvent struct {
	ID               string
	OrgID            string
	DeviceID         string
	EventID          string
	EventType        string
	PayloadHash      []byte
	PayloadEncrypted []byte
	TimestampUnix    uint64
	// Metadata carries the optional context an agent attached to the event
	// (severity, actor, policy and target). It is stored as JSONB.
	Metadata []byte
	// PreviousHash is the payload hash of the preceding event in the same
	// organisation, which is what makes the chain verifiable.
	PreviousHash []byte
}

// Anchor is one signed Merkle root that covers a slice of the audit chain.
type Anchor struct {
	OrgID     string
	Seq       uint64
	Root      []byte
	Signature []byte
	CreatedAt time.Time
}

func fmtErr(base error, format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", base, fmt.Sprintf(format, args...))
}
