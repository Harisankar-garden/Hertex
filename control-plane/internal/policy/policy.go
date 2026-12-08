// Package policy implements the canonical policy compiler, Ed25519 signing,
// per-org DEK encryption, and policy distribution for the control plane.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/envelope"
	"control-plane/internal/rules"
)

var (
	// ErrInvalidRequest marks malformed policy input.
	ErrInvalidRequest = errors.New("invalid policy request")
	// ErrSignatureInvalid marks a stored policy whose signature no longer
	// verifies (tampering or wrong signing key).
	ErrSignatureInvalid = errors.New("policy signature verification failed")
)

var policyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

const (
	defaultTTL = 24 * time.Hour
	maxTTL     = 365 * 24 * time.Hour
)

// Signer signs and verifies policy payloads. pki.PKIInterface satisfies it.
type Signer interface {
	SignPolicy(ctx context.Context, orgID string, payload []byte) ([]byte, error)
	VerifyPolicySignature(ctx context.Context, orgID string, payload, signature []byte) error
}

// Store opens org-scoped transactions. *db.DB satisfies it.
type Store interface {
	WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error
}

// Document is the canonical, signable policy representation. Field order is
// fixed by the struct, and Rules is canonicalised before signing.
type Document struct {
	OrgID        string          `json:"org_id"`
	PolicyID     string          `json:"policy_id"`
	VersionEpoch uint64          `json:"version_epoch"`
	IssuedAt     string          `json:"issued_at"`
	ExpiresAt    string          `json:"expires_at"`
	Rules        json.RawMessage `json:"rules"`
}

// Bundle is a policy ready for delivery to a device.
type Bundle struct {
	PolicyID     string
	VersionEpoch uint64
	Payload      []byte // canonical plaintext document
	Signature    []byte // Ed25519 over Payload
	SigningKeyID string
}

// Service creates and serves policy bundles.
type Service struct {
	store    Store
	signer   Signer
	envelope *envelope.Manager
	now      func() time.Time
}

// NewService creates a policy service.
func NewService(store Store, signer Signer, env *envelope.Manager) *Service {
	return &Service{
		store:    store,
		signer:   signer,
		envelope: env,
		now:      time.Now,
	}
}

// Compile builds the canonical JSON document that is signed and delivered.
// Rules are re-encoded with sorted object keys so identical logical policies
// always produce byte-identical payloads.
func Compile(orgID, policyID string, versionEpoch uint64, rules json.RawMessage, issuedAt, expiresAt time.Time) ([]byte, error) {
	if orgID == "" {
		return nil, fmt.Errorf("%w: org_id is required", ErrInvalidRequest)
	}
	if !policyIDPattern.MatchString(policyID) {
		return nil, fmt.Errorf("%w: policy_id must match %s", ErrInvalidRequest, policyIDPattern)
	}
	if versionEpoch == 0 {
		return nil, fmt.Errorf("%w: version_epoch must be non-zero", ErrInvalidRequest)
	}
	if expiresAt.Before(issuedAt) {
		return nil, fmt.Errorf("%w: expires_at is before issued_at", ErrInvalidRequest)
	}

	canonicalRules, err := canonicaliseRules(rules)
	if err != nil {
		return nil, err
	}

	doc := Document{
		OrgID:        orgID,
		PolicyID:     policyID,
		VersionEpoch: versionEpoch,
		IssuedAt:     issuedAt.UTC().Format(time.RFC3339),
		ExpiresAt:    expiresAt.UTC().Format(time.RFC3339),
		Rules:        canonicalRules,
	}
	return json.Marshal(doc)
}

// Create compiles, signs, encrypts, and stores a new policy version.
func (s *Service) Create(ctx context.Context, orgID, policyID string, rules json.RawMessage, ttl time.Duration) (*Bundle, error) {
	if !policyIDPattern.MatchString(policyID) {
		return nil, fmt.Errorf("%w: policy_id must match %s", ErrInvalidRequest, policyIDPattern)
	}
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if ttl > maxTTL {
		return nil, fmt.Errorf("%w: ttl exceeds %s", ErrInvalidRequest, maxTTL)
	}

	version, err := s.nextEpoch(ctx, orgID)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	payload, err := Compile(orgID, policyID, version, rules, now, now.Add(ttl))
	if err != nil {
		return nil, err
	}

	signature, err := s.signer.SignPolicy(ctx, orgID, payload)
	if err != nil {
		return nil, fmt.Errorf("sign policy: %w", err)
	}

	encrypted, err := s.envelope.Encrypt(ctx, orgID, payload)
	if err != nil {
		return nil, fmt.Errorf("encrypt policy: %w", err)
	}

	record := &db.Policy{
		OrgID:        orgID,
		PolicyID:     policyID,
		VersionEpoch: version,
		Payload:      encrypted,
		Signature:    signature,
		SigningKeyID: SigningKeyID(orgID),
	}
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.InsertPolicy(ctx, record)
	}); err != nil {
		return nil, err
	}

	return &Bundle{
		PolicyID:     policyID,
		VersionEpoch: version,
		Payload:      payload,
		Signature:    signature,
		SigningKeyID: record.SigningKeyID,
	}, nil
}

// Get returns a policy by version (0 means latest), decrypting and verifying it.
func (s *Service) Get(ctx context.Context, orgID, policyID string, versionEpoch uint64) (*Bundle, error) {
	var record *db.Policy
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var err error
		record, err = tx.GetPolicy(ctx, orgID, policyID, versionEpoch)
		return err
	}); err != nil {
		return nil, err
	}
	return s.openBundle(ctx, orgID, record)
}

// GetAssigned returns policies assigned to deviceID with epoch > sinceEpoch.
// deviceGroup, when non-empty, further scopes assignments to that group label.
// Assignments are ordered by priority (lower first) then by version epoch.
func (s *Service) GetAssigned(ctx context.Context, orgID, deviceID, deviceGroup string, sinceEpoch uint64) ([]*Bundle, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("%w: device_id is required", ErrInvalidRequest)
	}

	var records []*db.Policy
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var err error
		records, err = tx.GetAssignedPolicies(ctx, orgID, deviceID, deviceGroup, sinceEpoch)
		return err
	}); err != nil {
		return nil, err
	}

	bundles := make([]*Bundle, 0, len(records))
	for _, record := range records {
		bundle, err := s.openBundle(ctx, orgID, record)
		if err != nil {
			return nil, err
		}
		bundles = append(bundles, bundle)
	}
	return bundles, nil
}

// CompiledPolicyID identifies the bundle compiled from the editable rule set
// and per-device overrides. It is not a stored policy version.
const CompiledPolicyID = "device-rules"

// CompiledForDevice builds and signs a policy bundle for one endpoint from the
// editable rule document that applies to its group plus the device's overrides.
// The delivered version_epoch is derived from the org's monotonic rule
// revision, so every edit re-applies without needing a stored policy row.
func (s *Service) CompiledForDevice(ctx context.Context, orgID, deviceID string) (*Bundle, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("%w: device_id is required", ErrInvalidRequest)
	}

	var document *rules.Document
	var override *db.DevicePolicyOverride
	var revision uint64

	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		device, txErr := tx.GetDevice(ctx, orgID, deviceID)
		if txErr != nil {
			return txErr
		}
		override, txErr = tx.GetDevicePolicy(ctx, orgID, deviceID)
		if txErr != nil {
			return txErr
		}
		revision, txErr = tx.CurrentPolicyRevision(ctx, orgID)
		if txErr != nil {
			return txErr
		}

		// Resolve the rule set from the most specific scope to the least:
		// the device's group, each ancestor group, then the org default. That
		// makes a document authored on a parent group reach every device in
		// its subtree instead of silently falling straight through to global.
		scope := device.Group()
		candidates := make([]string, 0, 4)
		if scope != "" {
			candidates = append(candidates, scope)
			ancestors, txErr := tx.GetDeviceGroupAncestors(ctx, orgID, scope)
			if txErr != nil {
				return txErr
			}
			for _, ancestor := range ancestors {
				if ancestor != scope {
					candidates = append(candidates, ancestor)
				}
			}
		}
		candidates = append(candidates, "global")

		var record *db.PolicyRuleSet
		for _, candidate := range candidates {
			candidateRecord, txErr := tx.GetPolicyRuleSet(ctx, orgID, candidate)
			if txErr == nil {
				record = candidateRecord
				break
			}
			if !errors.Is(txErr, db.ErrNotFound) {
				return txErr
			}
		}
		if record == nil {
			document = rules.DefaultDocument()
			return nil
		}

		document, txErr = rules.FromStored(
			record.Revision,
			record.UpdatedAt,
			record.DefaultDomainAction,
			record.AuditOnly,
			record.Applications,
			record.ExternalDevices,
			record.Domains,
		)
		return txErr
	})
	if err != nil {
		return nil, err
	}

	compiled := document.CompileForDevice(override.Exempt, override.DomainOverrides)
	compiledJSON, err := json.Marshal(compiled)
	if err != nil {
		return nil, fmt.Errorf("encode compiled rules: %w", err)
	}

	// Revision 0 means nothing has been edited yet; still deliver the starter
	// document with a non-zero epoch so the agent applies it.
	epoch := revision + 1
	now := s.now().UTC()
	payload, err := Compile(orgID, CompiledPolicyID, epoch, compiledJSON, now, now.Add(defaultTTL))
	if err != nil {
		return nil, err
	}
	signature, err := s.signer.SignPolicy(ctx, orgID, payload)
	if err != nil {
		return nil, fmt.Errorf("sign compiled policy: %w", err)
	}

	return &Bundle{
		PolicyID:     CompiledPolicyID,
		VersionEpoch: epoch,
		Payload:      payload,
		Signature:    signature,
		SigningKeyID: SigningKeyID(orgID),
	}, nil
}

// AssignPolicy links a policy to a device or device group within an org.
// A nil deviceID means the assignment applies to all devices in the org.
// A non-empty deviceGroup further scopes the assignment to devices tagged
// with that group label. Priority orders assignments (lower wins).
func (s *Service) AssignPolicy(ctx context.Context, orgID string, assignment *db.PolicyAssignment) error {
	if assignment.PolicyID == "" {
		return fmt.Errorf("%w: policy_id is required", ErrInvalidRequest)
	}
	assignment.OrgID = orgID
	return s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.AssignPolicy(ctx, assignment)
	})
}

// UnassignPolicy removes a policy assignment.
func (s *Service) UnassignPolicy(ctx context.Context, orgID, policyID string, deviceID *string, deviceGroup string) error {
	return s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.UnassignPolicy(ctx, orgID, policyID, deviceID, deviceGroup)
	})
}

// ListAssignments returns all policy assignments for an org, optionally
// filtered by policy_id.
func (s *Service) ListAssignments(ctx context.Context, orgID, policyID string) ([]*db.PolicyAssignment, error) {
	var assignments []*db.PolicyAssignment
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var err error
		assignments, err = tx.ListAssignments(ctx, orgID, policyID)
		return err
	})
	return assignments, err
}

// CurrentEpoch returns the highest stored policy epoch for an organisation.
func (s *Service) CurrentEpoch(ctx context.Context, orgID string) (uint64, error) {
	var epoch uint64
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		epoch, txErr = tx.CurrentPolicyEpoch(ctx, orgID)
		return txErr
	})
	return epoch, err
}

func (s *Service) nextEpoch(ctx context.Context, orgID string) (uint64, error) {
	var version uint64
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		version, txErr = tx.NextPolicyEpoch(ctx)
		return txErr
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

func (s *Service) openBundle(ctx context.Context, orgID string, record *db.Policy) (*Bundle, error) {
	payload, err := s.envelope.Decrypt(ctx, orgID, record.Payload)
	if err != nil {
		return nil, fmt.Errorf("decrypt policy %s: %w", record.PolicyID, err)
	}
	if err := s.signer.VerifyPolicySignature(ctx, orgID, payload, record.Signature); err != nil {
		return nil, fmt.Errorf("%w: policy %s epoch %d: %v",
			ErrSignatureInvalid, record.PolicyID, record.VersionEpoch, err)
	}
	return &Bundle{
		PolicyID:     record.PolicyID,
		VersionEpoch: record.VersionEpoch,
		Payload:      payload,
		Signature:    record.Signature,
		SigningKeyID: record.SigningKeyID,
	}, nil
}

// SigningKeyID is the deterministic PKI key id for an org policy key.
func SigningKeyID(orgID string) string {
	return "policy-signing-" + orgID
}

func canonicaliseRules(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: rules are required", ErrInvalidRequest)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var value interface{}
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: rules are not valid JSON: %v", ErrInvalidRequest, err)
	}
	if _, ok := value.(map[string]interface{}); !ok {
		return nil, fmt.Errorf("%w: rules must be a JSON object", ErrInvalidRequest)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("%w: trailing data after rules", ErrInvalidRequest)
	}

	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: canonicalise rules: %v", ErrInvalidRequest, err)
	}
	return canonical, nil
}

func ensureEOF(dec *json.Decoder) error {
	var trailing interface{}
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("expected end of input")
	}
	return nil
}
