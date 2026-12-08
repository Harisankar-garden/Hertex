// Package inventory provides the read model that powers the admin portal.
//
// It joins three previously disconnected sources into a single view:
//
//   - PostgreSQL (RLS-scoped) for policies, devices and enrollment state.
//   - The hierarchical device-group store for targeting topology.
//   - The fine-grained RBAC matrix for permission decisions.
//
// The admin API serves this model as JSON. Every method is org-scoped and
// every database read runs through WithOrgTx so the RLS policies apply.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
	"control-plane/internal/rbac"
)

// ErrNotFound is returned when a requested entity does not exist in the org.
var ErrNotFound = errors.New("inventory: not found")

// Presence thresholds used to derive the online/offline device state.
// A device that has not checked in within onlineWindow is considered stale;
// within staleWindow it is considered offline; beyond that it is unknown.
const (
	onlineWindow = 2 * time.Minute
	staleWindow  = 15 * time.Minute
)

// Store is the tenant-scoped database surface required by the inventory
// service. *db.DB satisfies it.
type Store interface {
	WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error
}

// PolicyView is the portal-facing representation of a policy version.
type PolicyView struct {
	PolicyID     string `json:"policy_id"`
	VersionEpoch uint64 `json:"version_epoch"`
	Description  string `json:"description,omitempty"`
	SigningKeyID string `json:"signing_key_id"`
	CreatedBy    string `json:"created_by,omitempty"`
	PayloadSize  int    `json:"payload_size"`
	HasSignature bool   `json:"has_signature"`
	// Status is "active" for the newest version of a policy and "superseded"
	// for every older version.
	Status string `json:"status"`
}

// DeviceView is the portal-facing representation of an enrolled device.
type DeviceView struct {
	DeviceID     string    `json:"device_id"`
	CommonName   string    `json:"common_name,omitempty"`
	Serial       string    `json:"serial,omitempty"`
	Status       string    `json:"status"`
	Presence     string    `json:"presence"`
	Group        string    `json:"group,omitempty"`
	Platform     string    `json:"platform,omitempty"`
	AgentVersion string    `json:"agent_version,omitempty"`
	EnrolledAt   time.Time `json:"enrolled_at,omitzero"`
	LastSeenAt   time.Time `json:"last_seen_at,omitzero"`
	CertNotAfter time.Time `json:"cert_not_after,omitzero"`
	// CertificateExpiring reports whether the device certificate expires
	// within the next seven days.
	CertificateExpiring bool `json:"certificate_expiring"`
	// CertificateExpiryUrgent reports whether the certificate expires within
	// 48 hours. The console escalates these from amber to red.
	CertificateExpiryUrgent bool `json:"certificate_expiry_urgent"`
	// Exempt marks an administrator device that skips all enforcement.
	Exempt bool `json:"exempt"`
	// ExemptReason explains why the device is unrestricted.
	ExemptReason string `json:"exempt_reason,omitempty"`
	// ViolationCount is the number of blocked attempts recorded for the device.
	ViolationCount int `json:"violation_count"`
}

// GroupView is the portal-facing representation of a device group node.
type GroupView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ParentID    string `json:"parent_id,omitempty"`
	DeviceCount int    `json:"device_count"`
	Depth       int    `json:"depth"`
}

// StatsView is the aggregate dashboard payload.
type StatsView struct {
	TotalDevices    int            `json:"total_devices"`
	OnlineDevices   int            `json:"online_devices"`
	OfflineDevices  int            `json:"offline_devices"`
	TotalPolicies   int            `json:"total_policies"`
	ActivePolicies  int            `json:"active_policies"`
	TotalGroups     int            `json:"total_groups"`
	ExpiringCerts   int            `json:"expiring_certificates"`
	UrgentCerts     int            `json:"urgent_certificates"`
	DevicePresence  map[string]int `json:"device_presence"`
	PolicyStatus    map[string]int `json:"policy_status"`
	LatestHeartbeat time.Time      `json:"latest_heartbeat,omitzero"`
	// Violations24h and ViolationsTotal count blocked attempts.
	Violations24h   int `json:"violations_24h"`
	ViolationsTotal int `json:"violations_total"`
	// ExemptDevices counts administrator devices that skip enforcement.
	ExemptDevices int `json:"exempt_devices"`
}

// Service builds inventory views for the admin portal.
type Service struct {
	store  Store
	groups *devicegroup.Service
	now    func() time.Time
}

// NewService creates an inventory service backed by the database and the
// device-group hierarchy.
func NewService(store Store, groups *devicegroup.Service) *Service {
	return &Service{
		store:  store,
		groups: groups,
		now:    time.Now,
	}
}

// Policies returns the policy inventory for the org.
//
// Only the newest version of each policy is marked active; older versions are
// retained in the response so the portal can show a version history.
func (s *Service) Policies(ctx context.Context, orgID string) ([]PolicyView, error) {
	var records []*db.Policy
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListPolicies(ctx, orgID)
		return txErr
	})
	if err != nil {
		return nil, fmt.Errorf("inventory: list policies: %w", err)
	}

	// The query orders by policy_id then version_epoch DESC, so the first
	// occurrence of each policy_id is the newest version.
	views := make([]PolicyView, 0, len(records))
	newestSeen := make(map[string]bool)
	for _, record := range records {
		status := "superseded"
		if !newestSeen[record.PolicyID] {
			status = "active"
			newestSeen[record.PolicyID] = true
		}
		views = append(views, PolicyView{
			PolicyID:     record.PolicyID,
			VersionEpoch: record.VersionEpoch,
			Description:  record.Description,
			SigningKeyID: record.SigningKeyID,
			CreatedBy:    record.CreatedBy,
			PayloadSize:  len(record.Payload),
			HasSignature: len(record.Signature) > 0,
			Status:       status,
		})
	}
	return views, nil
}

// Devices returns the device inventory for the org, annotated with presence
// state derived from the last heartbeat.
func (s *Service) Devices(ctx context.Context, orgID string) ([]DeviceView, error) {
	var records []*db.Device
	var protection map[string]*db.DeviceProtection
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListDevices(ctx, orgID)
		if txErr != nil {
			return txErr
		}
		protection, txErr = tx.ListDeviceProtection(ctx, orgID)
		return txErr
	})
	if err != nil {
		return nil, fmt.Errorf("inventory: list devices: %w", err)
	}

	now := s.now().UTC()
	views := make([]DeviceView, 0, len(records))
	for _, record := range records {
		view := DeviceView{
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
		}
		if state, ok := protection[record.DeviceID]; ok && state != nil {
			view.Exempt = state.Exempt
			view.ExemptReason = state.ExemptReason
			view.ViolationCount = state.ViolationCount
		}
		views = append(views, view)
	}
	return views, nil
}

// HasDevice reports whether an enrolled device exists in the org. The admin API
// uses it before issuing a recovery enrollment token so a typo cannot create a
// new device record.
func (s *Service) HasDevice(ctx context.Context, orgID, deviceID string) (bool, error) {
	exists := false
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		_, txErr := tx.GetDevice(ctx, orgID, deviceID)
		if errors.Is(txErr, db.ErrDeviceNotFound) {
			return nil
		}
		if txErr != nil {
			return txErr
		}
		exists = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("inventory: lookup device: %w", err)
	}
	return exists, nil
}

// Groups returns the device-group hierarchy for the org with per-group device
// counts. The hierarchy is sorted so parents always precede their children.
func (s *Service) Groups(ctx context.Context, orgID string) ([]GroupView, error) {
	groups, err := s.groups.List(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("inventory: list groups: %w", err)
	}

	// Count devices per group so the portal can show a population figure.
	counts := make(map[string]int)
	var records []*db.Device
	err = s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		records, txErr = tx.ListDevices(ctx, orgID)
		return txErr
	})
	if err != nil {
		return nil, fmt.Errorf("inventory: list devices for groups: %w", err)
	}
	for _, record := range records {
		group := record.Group()
		if group == "" {
			continue
		}
		counts[group]++
	}

	views := make([]GroupView, 0, len(groups))
	for _, group := range groups {
		views = append(views, GroupView{
			ID:          group.ID,
			Name:        group.Name,
			ParentID:    group.ParentID,
			DeviceCount: counts[group.ID],
			Depth:       devicegroup.Depth(groups, group.ID),
		})
	}
	return sortGroups(views), nil
}

// CreateGroup adds a device group under an existing parent. The identifier is
// normalised so the group id can be used as a policy scope.
func (s *Service) CreateGroup(ctx context.Context, orgID, id, name, parentID string) (*GroupView, error) {
	cleanID := strings.ToLower(strings.TrimSpace(id))
	cleanName := strings.TrimSpace(name)
	if cleanID == "" || cleanName == "" {
		return nil, fmt.Errorf("%w: group id and name are required", devicegroup.ErrInvalid)
	}
	if err := validateGroupID(cleanID); err != nil {
		return nil, err
	}

	// The parent is normalised the same way as the identifier: it refers to
	// another group's stored id, which is always lower-case.
	cleanParent := strings.ToLower(strings.TrimSpace(parentID))
	if cleanParent != "" {
		if err := validateGroupID(cleanParent); err != nil {
			return nil, err
		}
	}

	if err := s.groups.Create(ctx, orgID, cleanID, cleanName, cleanParent); err != nil {
		return nil, fmt.Errorf("inventory: create group: %w", err)
	}
	return &GroupView{
		ID:          cleanID,
		Name:        cleanName,
		ParentID:    cleanParent,
		DeviceCount: 0,
		Depth:       s.depthOf(ctx, orgID, cleanID),
	}, nil
}

// validateGroupID rejects identifiers that cannot be stored as a group id.
// The allowed alphabet is the same one the policy scope uses.
func validateGroupID(groupID string) error {
	for _, char := range groupID {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= '0' && char <= '9':
		case char == '-' || char == '_':
		default:
			return fmt.Errorf("%w: group id %q contains unsupported characters", devicegroup.ErrInvalid, groupID)
		}
	}
	return nil
}

// Stats returns the aggregate dashboard figures for the org.
func (s *Service) Stats(ctx context.Context, orgID string) (*StatsView, error) {
	policies, err := s.Policies(ctx, orgID)
	if err != nil {
		return nil, err
	}
	devices, err := s.Devices(ctx, orgID)
	if err != nil {
		return nil, err
	}
	groups, err := s.Groups(ctx, orgID)
	if err != nil {
		return nil, err
	}

	stats := &StatsView{
		TotalDevices:   len(devices),
		TotalPolicies:  len(policies),
		TotalGroups:    len(groups),
		DevicePresence: map[string]int{},
		PolicyStatus:   map[string]int{},
	}
	for _, device := range devices {
		stats.DevicePresence[device.Presence]++
		switch device.Presence {
		case "online":
			stats.OnlineDevices++
		case "offline":
			stats.OfflineDevices++
		}
		if device.CertificateExpiring {
			stats.ExpiringCerts++
		}
		if device.CertificateExpiryUrgent {
			stats.UrgentCerts++
		}
		if device.Exempt {
			stats.ExemptDevices++
		}
		if device.LastSeenAt.After(stats.LatestHeartbeat) {
			stats.LatestHeartbeat = device.LastSeenAt
		}
	}
	for _, policy := range policies {
		stats.PolicyStatus[policy.Status]++
		if policy.Status == "active" {
			stats.ActivePolicies++
		}
	}

	var counts *db.ViolationCounts
	err = s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		counts, txErr = tx.ViolationCounts(ctx, orgID, "", s.now().UTC().Add(-24*time.Hour))
		return txErr
	})
	if err != nil {
		return nil, fmt.Errorf("inventory: violation counts: %w", err)
	}
	stats.Violations24h = counts.Last24h
	stats.ViolationsTotal = counts.Total

	return stats, nil
}

// Policy returns a single policy version by id and epoch.
func (s *Service) Policy(ctx context.Context, orgID, policyID string, versionEpoch uint64) (*PolicyView, error) {
	var record *db.Policy
	err := s.store.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var txErr error
		record, txErr = tx.GetPolicy(ctx, orgID, policyID, versionEpoch)
		return txErr
	})
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return nil, fmt.Errorf("%w: policy %s", ErrNotFound, policyID)
		}
		return nil, fmt.Errorf("inventory: get policy: %w", err)
	}

	view := PolicyView{
		PolicyID:     record.PolicyID,
		VersionEpoch: record.VersionEpoch,
		Description:  record.Description,
		SigningKeyID: record.SigningKeyID,
		CreatedBy:    record.CreatedBy,
		PayloadSize:  len(record.Payload),
		HasSignature: len(record.Signature) > 0,
		Status:       "active",
	}
	return &view, nil
}

// Permissions returns the effective permission set for a role. The admin API
// exposes it so the portal can render exactly the actions the server allows.
func Permissions(role rbac.Role) map[string]bool {
	permissions := make(map[string]bool)
	for _, permission := range allPermissions() {
		permissions[string(permission)] = rbac.HasPermission(role, permission)
	}
	return permissions
}

// allPermissions lists every permission defined by the RBAC matrix.
func allPermissions() []rbac.Permission {
	return []rbac.Permission{
		rbac.PermViewPolicies,
		rbac.PermCreatePolicy,
		rbac.PermPushPolicy,
		rbac.PermDeletePolicy,
		rbac.PermViewDevices,
		rbac.PermManageDevices,
		rbac.PermViewGroups,
		rbac.PermManageGroups,
		rbac.PermTargetGroup,
		rbac.PermViewAudit,
		rbac.PermManageTokens,
		rbac.PermManageOrg,
	}
}

// derivePresence maps a last-seen timestamp to a presence state.
func derivePresence(lastSeen time.Time, now time.Time) string {
	if lastSeen.IsZero() {
		return "unknown"
	}
	age := now.Sub(lastSeen)
	switch {
	case age <= onlineWindow:
		return "online"
	case age <= staleWindow:
		return "offline"
	default:
		return "unknown"
	}
}

// isExpiring reports whether a certificate expires within seven days.
const (
	// expiringCertWindow is the early-warning window shown as "Exp" in the
	// device list.
	expiringCertWindow = 7 * 24 * time.Hour
	// urgentCertWindow is when the console escalates the warning to red.
	urgentCertWindow = 48 * time.Hour
)

func isExpiring(notAfter time.Time, now time.Time) bool {
	return isExpiringWithin(notAfter, now, expiringCertWindow)
}

func isExpiringWithin(notAfter time.Time, now time.Time, window time.Duration) bool {
	if notAfter.IsZero() {
		return false
	}
	return !notAfter.After(now.Add(window))
}

// depthOf returns how deep a group sits in the hierarchy (roots are 0).
func (s *Service) depthOf(ctx context.Context, orgID, groupID string) int {
	groups, err := s.groups.List(ctx, orgID)
	if err != nil {
		return 0
	}
	return devicegroup.Depth(groups, groupID)
}

// sortGroups orders groups so that a parent always appears before its
// children and siblings are ordered by name. It returns a new slice; the
// input is not modified.
func sortGroups(views []GroupView) []GroupView {
	byParent := make(map[string][]GroupView)
	for _, view := range views {
		byParent[view.ParentID] = append(byParent[view.ParentID], view)
	}
	for parent := range byParent {
		children := byParent[parent]
		sort.Slice(children, func(i, j int) bool {
			return children[i].Name < children[j].Name
		})
		byParent[parent] = children
	}

	// Depth-first walk from the roots. A depth-first traversal guarantees a
	// parent is emitted before any of its descendants.
	sorted := make([]GroupView, 0, len(views))
	visited := make(map[string]bool)
	var walk func(parentID string)
	walk = func(parentID string) {
		for _, child := range byParent[parentID] {
			if visited[child.ID] {
				continue
			}
			visited[child.ID] = true
			sorted = append(sorted, child)
			walk(child.ID)
		}
	}
	walk("")

	// Any group whose parent is missing from the store (dangling reference)
	// would be skipped by the walk above; append those at the end so the
	// portal never silently hides a group.
	for _, view := range views {
		if !visited[view.ID] {
			visited[view.ID] = true
			sorted = append(sorted, view)
		}
	}
	return sorted
}

// MarshalStats is a helper used by tests and diagnostics to render stats as
// indented JSON.
func MarshalStats(stats *StatsView) ([]byte, error) {
	return json.MarshalIndent(stats, "", "  ")
}
