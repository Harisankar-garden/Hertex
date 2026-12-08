package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/rules"
)

// DevicePolicyView is the per-device exemption and override state.
type DevicePolicyView struct {
	DeviceID        string          `json:"device_id"`
	Exempt          bool            `json:"exempt"`
	ExemptReason    string          `json:"exempt_reason"`
	DomainOverrides map[string]bool `json:"domain_overrides"`
}

// ViolationView is one blocked attempt reported by an endpoint agent.
type ViolationView struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	Action    string    `json:"action"`
	Timestamp time.Time `json:"timestamp"`
	Policy    string    `json:"policy,omitempty"`
}

// ViolationCountsView aggregates violation totals.
type ViolationCountsView struct {
	Total          int `json:"total"`
	Last24h        int `json:"last_24h"`
	Domain         int `json:"domain"`
	Application    int `json:"application"`
	ExternalDevice int `json:"external_device"`
}

// DeviceReportView is the plain-language report the portal shows when an
// administrator clicks a device.
type DeviceReportView struct {
	Device         DeviceView          `json:"device"`
	Policy         DevicePolicyView    `json:"policy"`
	Violations     []ViolationView     `json:"violations"`
	Counts         ViolationCountsView `json:"counts"`
	AllowedDomains []string            `json:"allowed_domains"`
	Summary        string              `json:"summary"`
}

// ScopeGlobal is the organisation-wide policy scope. Every other scope is a
// device-group id.
const ScopeGlobal = "global"

// PolicyRuleSetView is the editable rule document plus the scope metadata the
// portal needs: which scope it belongs to and whether it inherits the global
// document.
type PolicyRuleSetView struct {
	rules.Document
	// Scope is "global" or a device-group id.
	Scope string `json:"scope"`
	// Inherited is true when the scope has no own document and therefore
	// follows the organisation default.
	Inherited bool `json:"inherited"`
}

// PolicyRules returns the editable rule document for one scope. When the org
// has never saved one, the built-in starter document is returned so the portal
// always has something coherent to render.
//
// A device-group scope without its own document inherits the global one: the
// same rules apply until an administrator saves a group-specific copy.
func (s *Service) PolicyRules(ctx context.Context, orgID, scope string) (*PolicyRuleSetView, error) {
	if scope == "" {
		scope = ScopeGlobal
	}

	var record *db.PolicyRuleSet
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.GetPolicyRuleSet(ctx, orgID, scope)
		if txErr != nil && !errors.Is(txErr, db.ErrNotFound) {
			return txErr
		}
		if errors.Is(txErr, db.ErrNotFound) && scope != ScopeGlobal {
			// Fall back to the global document for an inherited scope.
			record, txErr = tx.GetPolicyRuleSet(ctx, orgID, ScopeGlobal)
			if txErr != nil && !errors.Is(txErr, db.ErrNotFound) {
				return txErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("inventory: get policy rules: %w", err)
	}

	inherited := false
	if record == nil {
		document := rules.DefaultDocument()
		document.UpdatedAt = time.Time{}
		return &PolicyRuleSetView{Document: *document, Scope: scope, Inherited: scope != ScopeGlobal}, nil
	}
	if record.Scope != scope {
		// The global document is standing in for a group scope.
		inherited = scope != ScopeGlobal
	}
	document, err := decodeRuleSet(record)
	if err != nil {
		return nil, err
	}
	return &PolicyRuleSetView{Document: *document, Scope: scope, Inherited: inherited}, nil
}

// SavePolicyRules validates and stores the editable rule document for one
// scope. The revision is assigned by the database so every save is auditable.
func (s *Service) SavePolicyRules(ctx context.Context, orgID, scope string, document *rules.Document, updatedBy string) (*PolicyRuleSetView, error) {
	if document == nil {
		return nil, fmt.Errorf("%w: document is nil", rules.ErrInvalid)
	}
	if err := document.Validate(); err != nil {
		return nil, err
	}
	if scope == "" {
		scope = ScopeGlobal
	}
	if !validScope(scope) {
		return nil, fmt.Errorf("%w: invalid scope %q", rules.ErrInvalid, scope)
	}

	applications, err := json.Marshal(document.Applications)
	if err != nil {
		return nil, fmt.Errorf("inventory: encode applications: %w", err)
	}
	externalDevices, err := json.Marshal(document.ExternalDevices)
	if err != nil {
		return nil, fmt.Errorf("inventory: encode external devices: %w", err)
	}
	domains, err := json.Marshal(document.Domains)
	if err != nil {
		return nil, fmt.Errorf("inventory: encode domains: %w", err)
	}

	record := &db.PolicyRuleSet{
		OrgID:               orgID,
		Scope:               scope,
		DefaultDomainAction: document.DefaultDomainAction,
		AuditOnly:           document.AuditOnly,
		Applications:        applications,
		ExternalDevices:     externalDevices,
		Domains:             domains,
		UpdatedBy:           updatedBy,
	}
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.UpsertPolicyRuleSet(ctx, record)
		if txErr != nil {
			return txErr
		}
		// Advance the org policy revision so every device recompiles the
		// edited rules on its next stream connection.
		_, txErr = tx.NextPolicyRevision(ctx, orgID)
		return txErr
	}); err != nil {
		return nil, fmt.Errorf("inventory: save policy rules: %w", err)
	}
	decoded, err := decodeRuleSet(record)
	if err != nil {
		return nil, err
	}
	return &PolicyRuleSetView{Document: *decoded, Scope: scope, Inherited: false}, nil
}

// validScope keeps scope identifiers simple and safe to store.
func validScope(scope string) bool {
	if len(scope) == 0 || len(scope) > 64 {
		return false
	}
	for _, char := range scope {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= '0' && char <= '9':
		case char == '-' || char == '_':
		default:
			return false
		}
	}
	return true
}

// DomainCatalog searches the built-in service catalogue and resolves every
// related domain against the rules that apply to the given scope.
func (s *Service) DomainCatalog(ctx context.Context, orgID, scope, query string) ([]rules.ResolvedService, error) {
	view, err := s.PolicyRules(ctx, orgID, scope)
	if err != nil {
		return nil, err
	}
	return rules.SearchCatalogue(&view.Document, query), nil
}

// DevicePolicy returns the per-device exemption and overrides.
func (s *Service) DevicePolicy(ctx context.Context, orgID, deviceID string) (*DevicePolicyView, error) {
	var record *db.DevicePolicyOverride
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.GetDevicePolicy(ctx, orgID, deviceID)
		return txErr
	})
	if err != nil {
		if errors.Is(err, db.ErrDeviceNotFound) {
			return nil, fmt.Errorf("%w: device %s", ErrNotFound, deviceID)
		}
		return nil, fmt.Errorf("inventory: get device policy: %w", err)
	}
	view := devicePolicyView(record)
	return &view, nil
}

// SaveDevicePolicy stores the exemption flag and the per-device domain
// overrides. Overrides are normalised so the portal and the agent agree on
// the exact hostname that is allowed or blocked.
func (s *Service) SaveDevicePolicy(
	ctx context.Context,
	orgID, deviceID string,
	exempt bool,
	exemptReason string,
	overrides map[string]bool,
) (*DevicePolicyView, error) {
	normalised := make(map[string]bool, len(overrides))
	for domain, allowed := range overrides {
		clean, err := rules.NormaliseDomain(domain)
		if err != nil {
			return nil, err
		}
		normalised[clean] = allowed
	}
	if exempt && exemptReason == "" {
		exemptReason = "Administrator device"
	}
	if !exempt {
		exemptReason = ""
	}

	record := &db.DevicePolicyOverride{
		OrgID:           orgID,
		DeviceID:        deviceID,
		Exempt:          exempt,
		ExemptReason:    exemptReason,
		DomainOverrides: normalised,
	}
	if err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.UpsertDevicePolicy(ctx, record)
		if txErr != nil {
			return txErr
		}
		// Overrides change one device's compiled bundle, so advance the org
		// revision too; unaffected devices simply recompile identical rules.
		_, txErr = tx.NextPolicyRevision(ctx, orgID)
		return txErr
	}); err != nil {
		if errors.Is(err, db.ErrDeviceNotFound) {
			return nil, fmt.Errorf("%w: device %s", ErrNotFound, deviceID)
		}
		return nil, fmt.Errorf("inventory: save device policy: %w", err)
	}
	view := devicePolicyView(record)
	return &view, nil
}

// Violations returns recent blocked attempts and their totals.
func (s *Service) Violations(ctx context.Context, orgID, deviceID string, limit int) ([]ViolationView, *ViolationCountsView, error) {
	var records []*db.Violation
	var counts *db.ViolationCounts
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListViolations(ctx, orgID, deviceID, limit)
		if txErr != nil {
			return txErr
		}
		counts, txErr = tx.ViolationCounts(ctx, orgID, deviceID, s.now().UTC().Add(-24*time.Hour))
		return txErr
	})
	if err != nil {
		return nil, nil, fmt.Errorf("inventory: list violations: %w", err)
	}

	views := make([]ViolationView, 0, len(records))
	for _, record := range records {
		views = append(views, ViolationView{
			ID:        record.ViolationID,
			DeviceID:  record.DeviceID,
			Kind:      record.Kind,
			Target:    record.Target,
			Action:    record.Action,
			Timestamp: record.OccurredAt.UTC(),
			Policy:    record.PolicyID,
		})
	}
	countView := violationCountsView(counts)
	return views, &countView, nil
}

// DeviceReport assembles the human-readable report for one endpoint.
func (s *Service) DeviceReport(ctx context.Context, orgID, deviceID string) (*DeviceReportView, error) {
	var record *db.Device
	var override *db.DevicePolicyOverride
	var records []*db.Violation
	var counts *db.ViolationCounts
	var ruleSet *db.PolicyRuleSet
	var deviceScope string

	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.GetDevice(ctx, orgID, deviceID)
		if txErr != nil {
			return txErr
		}
		override, txErr = tx.GetDevicePolicy(ctx, orgID, deviceID)
		if txErr != nil {
			return txErr
		}
		records, txErr = tx.ListViolations(ctx, orgID, deviceID, 100)
		if txErr != nil {
			return txErr
		}
		counts, txErr = tx.ViolationCounts(ctx, orgID, deviceID, s.now().UTC().Add(-24*time.Hour))
		if txErr != nil {
			return txErr
		}
		// The device follows its group's policy scope when it has one.
		deviceScope = record.Group()
		if deviceScope == "" {
			deviceScope = ScopeGlobal
		}
		ruleSet, txErr = tx.GetPolicyRuleSet(ctx, orgID, deviceScope)
		if txErr != nil && !errors.Is(txErr, db.ErrNotFound) {
			return txErr
		}
		if errors.Is(txErr, db.ErrNotFound) && deviceScope != ScopeGlobal {
			// The group inherits the organisation default.
			ruleSet, txErr = tx.GetPolicyRuleSet(ctx, orgID, ScopeGlobal)
			if txErr != nil && !errors.Is(txErr, db.ErrNotFound) {
				return txErr
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, db.ErrDeviceNotFound) {
			return nil, fmt.Errorf("%w: device %s", ErrNotFound, deviceID)
		}
		return nil, fmt.Errorf("inventory: device report: %w", err)
	}

	document := rules.DefaultDocument()
	if ruleSet != nil {
		decoded, decodeErr := decodeRuleSet(ruleSet)
		if decodeErr != nil {
			return nil, decodeErr
		}
		document = decoded
	}

	policy := devicePolicyView(override)
	allowedDomains := rules.EffectiveDomains(document, policy.Exempt, policy.DomainOverrides)

	now := s.now().UTC()
	device := DeviceView{
		DeviceID:                record.DeviceID,
		CommonName:              record.CommonName,
		Serial:                  record.Serial,
		Status:                  record.Status,
		Presence:                derivePresence(record.LastSeenAt, now),
		Group:                   record.Group(),
		Platform:                record.Platform(),
		AgentVersion:            record.AgentVersion(),
		EnrolledAt:              record.EnrolledAt.UTC(),
		LastSeenAt:              record.LastSeenAt.UTC(),
		CertNotAfter:            record.CertNotAfter.UTC(),
		CertificateExpiring:     isExpiring(record.CertNotAfter, now),
		CertificateExpiryUrgent: isExpiringWithin(record.CertNotAfter, now, urgentCertWindow),
		Exempt:                  policy.Exempt,
		ExemptReason:            policy.ExemptReason,
	}

	views := make([]ViolationView, 0, len(records))
	for _, item := range records {
		views = append(views, ViolationView{
			ID:        item.ViolationID,
			DeviceID:  item.DeviceID,
			Kind:      item.Kind,
			Target:    item.Target,
			Action:    item.Action,
			Timestamp: item.OccurredAt.UTC(),
			Policy:    item.PolicyID,
		})
	}

	countView := violationCountsView(counts)
	summary := deviceSummary(device, policy, allowedDomains, countView)
	return &DeviceReportView{
		Device:         device,
		Policy:         policy,
		Violations:     views,
		Counts:         countView,
		AllowedDomains: allowedDomains,
		Summary:        summary,
	}, nil
}

// decodeRuleSet converts the stored JSONB columns into a rule document.
func decodeRuleSet(record *db.PolicyRuleSet) (*rules.Document, error) {
	if record == nil {
		return rules.DefaultDocument(), nil
	}
	return rules.FromStored(
		record.Revision,
		record.UpdatedAt,
		record.DefaultDomainAction,
		record.AuditOnly,
		record.Applications,
		record.ExternalDevices,
		record.Domains,
	)
}

func devicePolicyView(record *db.DevicePolicyOverride) DevicePolicyView {
	view := DevicePolicyView{
		Exempt:          false,
		ExemptReason:    "",
		DomainOverrides: map[string]bool{},
	}
	if record == nil {
		return view
	}
	view.DeviceID = record.DeviceID
	view.Exempt = record.Exempt
	view.ExemptReason = record.ExemptReason
	for domain, allowed := range record.DomainOverrides {
		view.DomainOverrides[domain] = allowed
	}
	return view
}

func violationCountsView(counts *db.ViolationCounts) ViolationCountsView {
	if counts == nil {
		return ViolationCountsView{}
	}
	return ViolationCountsView{
		Total:          counts.Total,
		Last24h:        counts.Last24h,
		Domain:         counts.Domain,
		Application:    counts.Application,
		ExternalDevice: counts.ExternalDevice,
	}
}

// deviceSummary writes the one-paragraph explanation shown at the top of the
// device report.
func deviceSummary(device DeviceView, policy DevicePolicyView, allowedDomains []string, counts ViolationCountsView) string {
	if policy.Exempt {
		reason := policy.ExemptReason
		if reason == "" {
			reason = "administrator device"
		}
		return fmt.Sprintf("%s is %s and is unrestricted (%s). No rules are applied on this endpoint.",
			device.DeviceID, device.Presence, reason)
	}
	plural := ""
	if len(allowedDomains) != 1 {
		plural = "s"
	}
	violations := ""
	if counts.Last24h == 1 {
		violations = "1 violation"
	} else {
		violations = fmt.Sprintf("%d violations", counts.Last24h)
	}
	return fmt.Sprintf("%s is %s. %d domain%s allowed; every other domain is blocked. %s in the last 24 hours.",
		device.DeviceID, device.Presence, len(allowedDomains), plural, violations)
}
