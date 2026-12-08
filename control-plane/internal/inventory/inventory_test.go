package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
	"control-plane/internal/rbac"
)

// fakeTx implements the subset of db.Tx that the inventory service uses.
type fakeTx struct {
	db.Tx
	policies []*db.Policy
	devices  []*db.Device
	err      error

	protection     map[string]*db.DeviceProtection
	ruleSet        *db.PolicyRuleSet
	scopedRules    map[string]*db.PolicyRuleSet
	deviceRules    map[string]*db.DevicePolicyOverride
	violations     []*db.Violation
	counts         *db.ViolationCounts
	auditEvents    []*db.AuditEvent
	anchor         *db.Anchor
	policyRevision uint64
	groups         map[string]*db.DeviceGroup
}

func (f *fakeTx) CreateDeviceGroup(_ context.Context, group *db.DeviceGroup) error {
	if f.err != nil {
		return f.err
	}
	if f.groups == nil {
		f.groups = map[string]*db.DeviceGroup{}
	}
	key := group.OrgID + "\x00" + group.GroupID
	if _, exists := f.groups[key]; exists {
		return db.ErrConflict
	}
	if group.ParentGroupID != "" {
		if _, exists := f.groups[group.OrgID+"\x00"+group.ParentGroupID]; !exists {
			return db.ErrNotFound
		}
	}
	stored := *group
	stored.ID = "row-" + group.GroupID
	f.groups[key] = &stored
	*group = stored
	return nil
}

func (f *fakeTx) GetDeviceGroup(_ context.Context, orgID, groupID string) (*db.DeviceGroup, error) {
	if f.err != nil {
		return nil, f.err
	}
	group, ok := f.groups[orgID+"\x00"+groupID]
	if !ok {
		return nil, db.ErrNotFound
	}
	copied := *group
	return &copied, nil
}

func (f *fakeTx) ListDeviceGroups(_ context.Context, orgID string) ([]*db.DeviceGroup, error) {
	if f.err != nil {
		return nil, f.err
	}
	groups := make([]*db.DeviceGroup, 0, len(f.groups))
	for _, group := range f.groups {
		if group.OrgID != orgID {
			continue
		}
		copied := *group
		groups = append(groups, &copied)
	}
	return groups, nil
}

func (f *fakeTx) DeleteDeviceGroup(_ context.Context, orgID, groupID string) error {
	if f.err != nil {
		return f.err
	}
	key := orgID + "\x00" + groupID
	if _, ok := f.groups[key]; !ok {
		return db.ErrNotFound
	}
	for _, group := range f.groups {
		if group.OrgID == orgID && group.ParentGroupID == groupID {
			return db.ErrConflict
		}
	}
	delete(f.groups, key)
	return nil
}

func (f *fakeTx) ListPolicies(_ context.Context, _ string) ([]*db.Policy, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.policies, nil
}

func (f *fakeTx) ListDevices(_ context.Context, _ string) ([]*db.Device, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.devices, nil
}

func (f *fakeTx) GetDevice(_ context.Context, _, deviceID string) (*db.Device, error) {
	if f.err != nil {
		return nil, f.err
	}
	for _, device := range f.devices {
		if device.DeviceID == deviceID {
			return device, nil
		}
	}
	return nil, db.ErrDeviceNotFound
}

func (f *fakeTx) ListDeviceProtection(_ context.Context, _ string) (map[string]*db.DeviceProtection, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.protection == nil {
		return map[string]*db.DeviceProtection{}, nil
	}
	return f.protection, nil
}

func (f *fakeTx) ViolationCounts(_ context.Context, _, _ string, _ time.Time) (*db.ViolationCounts, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.counts == nil {
		return &db.ViolationCounts{}, nil
	}
	return f.counts, nil
}

func (f *fakeTx) GetPolicyRuleSet(_ context.Context, _, scope string) (*db.PolicyRuleSet, error) {
	if f.err != nil {
		return nil, f.err
	}
	if scoped, ok := f.scopedRules[scope]; ok {
		return scoped, nil
	}
	if scope != ScopeGlobal {
		return nil, db.ErrNotFound
	}
	if f.ruleSet == nil {
		return nil, db.ErrNotFound
	}
	return f.ruleSet, nil
}

func (f *fakeTx) UpsertPolicyRuleSet(_ context.Context, ruleSet *db.PolicyRuleSet) (*db.PolicyRuleSet, error) {
	if f.err != nil {
		return nil, f.err
	}
	next := uint64(1)
	scope := ruleSet.Scope
	if scope == "" {
		scope = ScopeGlobal
		ruleSet.Scope = scope
	}
	if scope == ScopeGlobal {
		if f.ruleSet != nil {
			next = f.ruleSet.Revision + 1
		}
		ruleSet.Revision = next
		f.ruleSet = ruleSet
		return ruleSet, nil
	}
	if f.scopedRules == nil {
		f.scopedRules = map[string]*db.PolicyRuleSet{}
	}
	if existing, ok := f.scopedRules[scope]; ok {
		next = existing.Revision + 1
	}
	ruleSet.Revision = next
	f.scopedRules[scope] = ruleSet
	return ruleSet, nil
}

func (f *fakeTx) ListAuditEvents(_ context.Context, _ string, _ int) ([]*db.AuditEvent, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.auditEvents, nil
}

func (f *fakeTx) LatestAnchor(_ context.Context, _ string) (*db.Anchor, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.anchor == nil {
		return nil, db.ErrNotFound
	}
	return f.anchor, nil
}

func (f *fakeTx) GetDevicePolicy(_ context.Context, _, deviceID string) (*db.DevicePolicyOverride, error) {
	if f.err != nil {
		return nil, f.err
	}
	if override, ok := f.deviceRules[deviceID]; ok {
		return override, nil
	}
	return nil, db.ErrDeviceNotFound
}

func (f *fakeTx) UpsertDevicePolicy(_ context.Context, override *db.DevicePolicyOverride) (*db.DevicePolicyOverride, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.deviceRules == nil {
		f.deviceRules = map[string]*db.DevicePolicyOverride{}
	}
	f.deviceRules[override.DeviceID] = override
	return override, nil
}

func (f *fakeTx) NextPolicyRevision(_ context.Context, _ string) (uint64, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.policyRevision++
	return f.policyRevision, nil
}

func (f *fakeTx) CurrentPolicyRevision(_ context.Context, _ string) (uint64, error) {
	if f.err != nil {
		return 0, f.err
	}
	return f.policyRevision, nil
}

func (f *fakeTx) ListViolations(_ context.Context, _, deviceID string, _ int) ([]*db.Violation, error) {
	if f.err != nil {
		return nil, f.err
	}
	if deviceID == "" {
		return f.violations, nil
	}
	filtered := make([]*db.Violation, 0, len(f.violations))
	for _, violation := range f.violations {
		if violation.DeviceID == deviceID {
			filtered = append(filtered, violation)
		}
	}
	return filtered, nil
}

func (f *fakeTx) GetPolicy(_ context.Context, _, policyID string, versionEpoch uint64) (*db.Policy, error) {
	if f.err != nil {
		return nil, f.err
	}
	for _, p := range f.policies {
		if p.PolicyID != policyID {
			continue
		}
		if versionEpoch == 0 || p.VersionEpoch == versionEpoch {
			return p, nil
		}
	}
	return nil, db.ErrNotFound
}

// fakeStore hands out the fakeTx to every org-scoped transaction.
type fakeStore struct {
	tx *fakeTx
}

func (f *fakeStore) WithOrgTx(_ context.Context, _ string, fn func(db.Tx) error) error {
	return fn(f.tx)
}

func newService(t *testing.T, policies []*db.Policy, devices []*db.Device) (*Service, *devicegroup.Service) {
	t.Helper()
	store := &fakeStore{tx: &fakeTx{policies: policies, devices: devices}}
	groups := devicegroup.NewService(store)
	svc := NewService(store, groups)
	return svc, groups
}

func TestPolicies_MarksNewestVersionActive(t *testing.T) {
	svc, _ := newService(t, []*db.Policy{
		{PolicyID: "baseline", VersionEpoch: 7, Payload: []byte("a"), Signature: []byte("sig")},
		{PolicyID: "baseline", VersionEpoch: 6, Payload: []byte("b"), Signature: []byte("sig")},
		{PolicyID: "network", VersionEpoch: 2, Payload: []byte("c")},
	}, nil)

	views, err := svc.Policies(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("policies: %v", err)
	}
	if len(views) != 3 {
		t.Fatalf("expected 3 views, got %d", len(views))
	}
	if views[0].PolicyID != "baseline" || views[0].VersionEpoch != 7 {
		t.Fatalf("unexpected first policy: %+v", views[0])
	}
	if views[0].Status != "active" {
		t.Fatalf("expected newest version to be active, got %q", views[0].Status)
	}
	if views[1].Status != "superseded" {
		t.Fatalf("expected older version to be superseded, got %q", views[1].Status)
	}
	if !views[0].HasSignature {
		t.Fatal("expected HasSignature to be true")
	}
	if views[2].HasSignature {
		t.Fatal("expected HasSignature to be false for unsigned policy")
	}
}

func TestDevices_DerivesPresence(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc, _ := newService(t, nil, []*db.Device{
		{DeviceID: "online-1", LastSeenAt: now.Add(-30 * time.Second)},
		{DeviceID: "offline-1", LastSeenAt: now.Add(-5 * time.Minute)},
		{DeviceID: "stale-1", LastSeenAt: now.Add(-2 * time.Hour)},
		{DeviceID: "never-1"},
	})
	svc.now = func() time.Time { return now }

	views, err := svc.Devices(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("devices: %v", err)
	}
	want := map[string]string{
		"online-1":  "online",
		"offline-1": "offline",
		"stale-1":   "unknown",
		"never-1":   "unknown",
	}
	for _, view := range views {
		if view.Presence != want[view.DeviceID] {
			t.Fatalf("device %s presence = %q, want %q", view.DeviceID, view.Presence, want[view.DeviceID])
		}
	}
}

func TestDevices_EscalatesCertificatesExpiringWithin48Hours(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc, _ := newService(t, nil, []*db.Device{
		{DeviceID: "urgent-1", CertNotAfter: now.Add(24 * time.Hour)},
		{DeviceID: "soon-1", CertNotAfter: now.Add(5 * 24 * time.Hour)},
		{DeviceID: "valid-1", CertNotAfter: now.Add(30 * 24 * time.Hour)},
	})
	svc.now = func() time.Time { return now }

	views, err := svc.Devices(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("devices: %v", err)
	}

	byID := make(map[string]DeviceView, len(views))
	for _, view := range views {
		byID[view.DeviceID] = view
	}
	if !byID["urgent-1"].CertificateExpiryUrgent || !byID["urgent-1"].CertificateExpiring {
		t.Fatalf("24h certificate not escalated: %+v", byID["urgent-1"])
	}
	if byID["soon-1"].CertificateExpiryUrgent || !byID["soon-1"].CertificateExpiring {
		t.Fatalf("5d certificate escalated incorrectly: %+v", byID["soon-1"])
	}
	if byID["valid-1"].CertificateExpiryUrgent || byID["valid-1"].CertificateExpiring {
		t.Fatalf("30d certificate flagged incorrectly: %+v", byID["valid-1"])
	}
}

func TestHasDevice(t *testing.T) {
	svc, _ := newService(t, nil, []*db.Device{{DeviceID: "LAPTOP-1"}})

	exists, err := svc.HasDevice(context.Background(), "org-1", "LAPTOP-1")
	if err != nil || !exists {
		t.Fatalf("HasDevice(existing) = %v, %v; want true, nil", exists, err)
	}

	exists, err = svc.HasDevice(context.Background(), "org-1", "MISSING")
	if err != nil || exists {
		t.Fatalf("HasDevice(missing) = %v, %v; want false, nil", exists, err)
	}
}

func TestDevices_ExtractsMetadata(t *testing.T) {
	metadata, err := json.Marshal(map[string]string{
		"group":         "engineering",
		"os":            "Windows 11",
		"agent_version": "1.4.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, _ := newService(t, nil, []*db.Device{
		{DeviceID: "dev-1", Metadata: metadata},
	})

	views, err := svc.Devices(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("devices: %v", err)
	}
	if views[0].Group != "engineering" {
		t.Fatalf("group = %q, want engineering", views[0].Group)
	}
	if views[0].Platform != "Windows 11" {
		t.Fatalf("platform = %q, want Windows 11", views[0].Platform)
	}
	if views[0].AgentVersion != "1.4.0" {
		t.Fatalf("agent version = %q, want 1.4.0", views[0].AgentVersion)
	}
}

func TestDevices_MalformedMetadataIsIgnored(t *testing.T) {
	svc, _ := newService(t, nil, []*db.Device{
		{DeviceID: "dev-1", Metadata: []byte("not-json")},
	})

	views, err := svc.Devices(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("devices: %v", err)
	}
	if views[0].Group != "" || views[0].Platform != "" {
		t.Fatalf("expected empty metadata fields, got %+v", views[0])
	}
}

func TestGroups_ParentsBeforeChildren(t *testing.T) {
	svc, groups := newService(t, nil, nil)
	ctx := context.Background()
	if err := groups.Create(ctx, "org-1", "root", "All Devices", ""); err != nil {
		t.Fatal(err)
	}
	if err := groups.Create(ctx, "org-1", "engineering", "Engineering", "root"); err != nil {
		t.Fatal(err)
	}
	if err := groups.Create(ctx, "org-1", "eng-laptops", "Eng Laptops", "engineering"); err != nil {
		t.Fatal(err)
	}

	views, err := svc.Groups(ctx, "org-1")
	if err != nil {
		t.Fatalf("groups: %v", err)
	}
	if len(views) != 3 {
		t.Fatalf("expected 3 groups, got %d", len(views))
	}

	position := make(map[string]int)
	for index, view := range views {
		position[view.ID] = index
	}
	if position["root"] > position["engineering"] {
		t.Fatal("root must appear before engineering")
	}
	if position["engineering"] > position["eng-laptops"] {
		t.Fatal("engineering must appear before eng-laptops")
	}
	if views[1].Depth != 1 {
		t.Fatalf("engineering depth = %d, want 1", views[1].Depth)
	}
	if views[2].Depth != 2 {
		t.Fatalf("eng-laptops depth = %d, want 2", views[2].Depth)
	}
}

func TestGroups_CountsDevicesPerGroup(t *testing.T) {
	svc, groups := newService(t, nil, nil)
	if err := groups.Create(context.Background(), "org-1", "engineering", "Engineering", ""); err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(map[string]string{"group": "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	svc.store = &fakeStore{tx: &fakeTx{devices: []*db.Device{
		{DeviceID: "dev-1", Metadata: metadata},
		{DeviceID: "dev-2", Metadata: metadata},
		{DeviceID: "dev-3"},
	}}}

	views, err := svc.Groups(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("groups: %v", err)
	}
	if len(views) != 1 {
		t.Fatalf("expected 1 group, got %d", len(views))
	}
	if views[0].DeviceCount != 2 {
		t.Fatalf("device count = %d, want 2", views[0].DeviceCount)
	}
}

func TestCreateGroup_NormalisesIdentifiers(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	ctx := context.Background()

	if _, err := svc.CreateGroup(ctx, "org-1", "Root", "Root", ""); err != nil {
		t.Fatalf("create root: %v", err)
	}
	view, err := svc.CreateGroup(ctx, "org-1", "Engineering", "Engineering", "Root")
	if err != nil {
		t.Fatalf("create child: %v", err)
	}
	if view.ID != "engineering" {
		t.Fatalf("group id = %q, want engineering", view.ID)
	}
	if view.ParentID != "root" {
		t.Fatalf("parent id = %q, want root", view.ParentID)
	}
	if view.Depth != 1 {
		t.Fatalf("depth = %d, want 1", view.Depth)
	}
}

func TestCreateGroup_UnknownParent(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	_, err := svc.CreateGroup(context.Background(), "org-1", "child", "Child", "missing")
	if !errors.Is(err, devicegroup.ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound, got %v", err)
	}
}

func TestCreateGroup_Duplicate(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	ctx := context.Background()
	if _, err := svc.CreateGroup(ctx, "org-1", "engineering", "Engineering", ""); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err := svc.CreateGroup(ctx, "org-1", "engineering", "Engineering again", "")
	if !errors.Is(err, devicegroup.ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
}

func TestCreateGroup_RejectsInvalidIdentifier(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	ctx := context.Background()
	if _, err := svc.CreateGroup(ctx, "org-1", "bad id", "Bad", ""); !errors.Is(err, devicegroup.ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
	if _, err := svc.CreateGroup(ctx, "org-1", "child", "Child", "bad parent"); !errors.Is(err, devicegroup.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for the parent id, got %v", err)
	}
}

func TestStats_Aggregates(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	svc, _ := newService(t, []*db.Policy{
		{PolicyID: "baseline", VersionEpoch: 3, Signature: []byte("s")},
		{PolicyID: "baseline", VersionEpoch: 2, Signature: []byte("s")},
	}, []*db.Device{
		{DeviceID: "dev-1", LastSeenAt: now.Add(-time.Minute)},
		{DeviceID: "dev-2", LastSeenAt: now.Add(-time.Hour)},
	})
	svc.now = func() time.Time { return now }

	stats, err := svc.Stats(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.TotalDevices != 2 {
		t.Fatalf("total devices = %d, want 2", stats.TotalDevices)
	}
	if stats.OnlineDevices != 1 {
		t.Fatalf("online devices = %d, want 1", stats.OnlineDevices)
	}
	if stats.ActivePolicies != 1 {
		t.Fatalf("active policies = %d, want 1", stats.ActivePolicies)
	}
	if stats.TotalPolicies != 2 {
		t.Fatalf("total policies = %d, want 2", stats.TotalPolicies)
	}
}

func TestPolicy_NotFound(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	_, err := svc.Policy(context.Background(), "org-1", "missing", 0)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestPermissions_MatrixMatchesRBAC(t *testing.T) {
	viewer := Permissions(rbac.RoleViewer)
	if viewer[string(rbac.PermViewPolicies)] != true {
		t.Fatal("viewer should be able to view policies")
	}
	if viewer[string(rbac.PermPushPolicy)] != false {
		t.Fatal("viewer should not be able to push policies")
	}

	operator := Permissions(rbac.RoleOperator)
	if operator[string(rbac.PermPushPolicy)] != true {
		t.Fatal("operator should be able to push policies")
	}
	if operator[string(rbac.PermDeletePolicy)] != false {
		t.Fatal("operator should not be able to delete policies")
	}

	admin := Permissions(rbac.RoleAdmin)
	if admin[string(rbac.PermDeletePolicy)] != true {
		t.Fatal("admin should be able to delete policies")
	}
	if admin[string(rbac.PermManageOrg)] != true {
		t.Fatal("admin should be able to manage the organisation")
	}
}

func TestStats_MarshalIsValidJSON(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	stats, err := svc.Stats(context.Background(), "org-1")
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	data, err := MarshalStats(stats)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !json.Valid(data) {
		t.Fatal("expected valid JSON")
	}
}
