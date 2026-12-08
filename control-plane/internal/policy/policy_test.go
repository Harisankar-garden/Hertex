package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/envelope"
	"control-plane/internal/rules"
)

const testOrg = "11111111-1111-1111-1111-111111111111"

type fakeSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newFakeSigner(t *testing.T) *fakeSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return &fakeSigner{pub: pub, priv: priv}
}

func (s *fakeSigner) SignPolicy(_ context.Context, _ string, payload []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, payload), nil
}

func (s *fakeSigner) VerifyPolicySignature(_ context.Context, _ string, payload, signature []byte) error {
	if !ed25519.Verify(s.pub, payload, signature) {
		return errors.New("bad signature")
	}
	return nil
}

type fakeTx struct {
	db.Tx
	policies       map[string]*db.Policy
	assignments    map[string]*db.PolicyAssignment
	deviceGroups   map[string]string // deviceID -> group label
	groupParents   map[string]string // groupID -> parent groupID
	epoch          uint64
	devices        map[string]*db.Device
	devicePolicies map[string]*db.DevicePolicyOverride
	ruleSets       map[string]*db.PolicyRuleSet
	revision       uint64
}

func newFakeTx() *fakeTx {
	return &fakeTx{
		policies:       make(map[string]*db.Policy),
		assignments:    make(map[string]*db.PolicyAssignment),
		deviceGroups:   make(map[string]string),
		groupParents:   make(map[string]string),
		devices:        make(map[string]*db.Device),
		devicePolicies: make(map[string]*db.DevicePolicyOverride),
		ruleSets:       make(map[string]*db.PolicyRuleSet),
	}
}

func (f *fakeTx) GetDevice(_ context.Context, _, deviceID string) (*db.Device, error) {
	if device, ok := f.devices[deviceID]; ok {
		return device, nil
	}
	return nil, db.ErrDeviceNotFound
}

func (f *fakeTx) GetDevicePolicy(_ context.Context, _, deviceID string) (*db.DevicePolicyOverride, error) {
	if override, ok := f.devicePolicies[deviceID]; ok {
		return override, nil
	}
	return &db.DevicePolicyOverride{
		DeviceID:        deviceID,
		DomainOverrides: map[string]bool{},
	}, nil
}

func (f *fakeTx) GetPolicyRuleSet(_ context.Context, _, scope string) (*db.PolicyRuleSet, error) {
	if set, ok := f.ruleSets[scope]; ok {
		return set, nil
	}
	return nil, db.ErrNotFound
}

func (f *fakeTx) NextPolicyRevision(_ context.Context, _ string) (uint64, error) {
	f.revision++
	return f.revision, nil
}

func (f *fakeTx) CurrentPolicyRevision(_ context.Context, _ string) (uint64, error) {
	return f.revision, nil
}

func policyKey(id string, epoch uint64) string {
	return fmt.Sprintf("%s/%d", id, epoch)
}

func (f *fakeTx) NextPolicyEpoch(context.Context) (uint64, error) {
	f.epoch++
	return f.epoch, nil
}

func (f *fakeTx) InsertPolicy(_ context.Context, p *db.Policy) error {
	if p.VersionEpoch == 0 {
		f.epoch++
		p.VersionEpoch = f.epoch
	}
	key := policyKey(p.PolicyID, p.VersionEpoch)
	if _, exists := f.policies[key]; exists {
		return db.ErrConflict
	}
	p.ID = key
	copied := *p
	f.policies[key] = &copied
	return nil
}

func (f *fakeTx) GetPolicy(_ context.Context, _, policyID string, version uint64) (*db.Policy, error) {
	var matches []*db.Policy
	for _, p := range f.policies {
		if p.PolicyID != policyID || (version != 0 && p.VersionEpoch != version) {
			continue
		}
		matches = append(matches, p)
	}
	if len(matches) == 0 {
		return nil, db.ErrNotFound
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].VersionEpoch > matches[j].VersionEpoch })
	copied := *matches[0]
	return &copied, nil
}

// ancestorChain returns the group followed by its ancestors, nearest first.
// A group not present in the hierarchy resolves to just itself, which keeps a
// legacy metadata label matching an assignment scoped to that same label.
func (f *fakeTx) ancestorChain(group string) []string {
	if group == "" {
		return nil
	}
	var chain []string
	seen := make(map[string]bool)
	for current := group; current != "" && !seen[current] && len(chain) < 64; current = f.groupParents[current] {
		seen[current] = true
		chain = append(chain, current)
	}
	return chain
}

func (f *fakeTx) GetDeviceGroupAncestors(_ context.Context, _, groupID string) ([]string, error) {
	return f.ancestorChain(groupID), nil
}

func (f *fakeTx) GetAssignedPolicies(_ context.Context, _, deviceID, deviceGroup string, since uint64) ([]*db.Policy, error) {
	if deviceGroup == "" {
		deviceGroup = f.deviceGroups[deviceID]
	}
	applicableGroups := make(map[string]bool)
	for _, group := range f.ancestorChain(deviceGroup) {
		applicableGroups[group] = true
	}

	// Collect matching policies, then pick the highest epoch per policy_id.
	best := make(map[string]*db.Policy)
	for _, p := range f.policies {
		if p.VersionEpoch <= since {
			continue
		}
		applies := false
		for _, a := range f.assignments {
			if a.PolicyID != p.ID {
				continue
			}
			if a.DeviceID != nil && *a.DeviceID != deviceID {
				continue
			}
			// An empty device_group is org-wide; otherwise the scope must be
			// on the device's ancestor path.
			if a.DeviceID == nil && a.DeviceGroup != "" && !applicableGroups[a.DeviceGroup] {
				continue
			}
			applies = true
			break
		}
		if !applies {
			continue
		}
		if existing, ok := best[p.PolicyID]; !ok || p.VersionEpoch > existing.VersionEpoch {
			best[p.PolicyID] = p
		}
	}
	var result []*db.Policy
	for _, p := range best {
		copied := *p
		result = append(result, &copied)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].PolicyID < result[j].PolicyID })
	return result, nil
}

func (f *fakeTx) AssignPolicy(_ context.Context, a *db.PolicyAssignment) error {
	key := fmt.Sprintf("%s/%s/%v/%s", a.PolicyID,
		func() string {
			if a.DeviceID != nil {
				return *a.DeviceID
			}
			return ""
		}(),
		a.Priority, a.DeviceGroup)
	if _, exists := f.assignments[key]; exists {
		return db.ErrConflict
	}
	a.ID = key
	copied := *a
	f.assignments[key] = &copied
	return nil
}

func (f *fakeTx) UnassignPolicy(_ context.Context, _, policyID string, deviceID *string, deviceGroup string) error {
	devID := ""
	if deviceID != nil {
		devID = *deviceID
	}
	found := false
	for k, a := range f.assignments {
		if a.PolicyID == policyID {
			aDid := ""
			if a.DeviceID != nil {
				aDid = *a.DeviceID
			}
			if aDid == devID && a.DeviceGroup == deviceGroup {
				delete(f.assignments, k)
				found = true
			}
		}
	}
	if !found {
		return db.ErrNotFound
	}
	return nil
}

func (f *fakeTx) ListAssignments(_ context.Context, orgID, policyID string) ([]*db.PolicyAssignment, error) {
	var result []*db.PolicyAssignment
	for _, a := range f.assignments {
		if a.OrgID == orgID && (policyID == "" || a.PolicyID == policyID) {
			copied := *a
			result = append(result, &copied)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].PolicyID < result[j].PolicyID })
	return result, nil
}

func (f *fakeTx) CurrentPolicyEpoch(context.Context, string) (uint64, error) {
	var max uint64
	for _, p := range f.policies {
		if p.VersionEpoch > max {
			max = p.VersionEpoch
		}
	}
	return max, nil
}

type fakeStore struct {
	tx     *fakeTx
	orgIDs []string
}

func (f *fakeStore) WithOrgTx(ctx context.Context, orgID string, fn func(db.Tx) error) error {
	f.orgIDs = append(f.orgIDs, orgID)
	return fn(f.tx)
}

type memDEKStore struct{ wrapped map[string][]byte }

func (m *memDEKStore) GetOrgDEK(_ context.Context, orgID string) ([]byte, error) {
	if wrapped, ok := m.wrapped[orgID]; ok {
		return wrapped, nil
	}
	return nil, sql.ErrNoRows
}

func (m *memDEKStore) SetOrgDEK(_ context.Context, orgID string, candidate []byte, _ string) ([]byte, error) {
	if existing, ok := m.wrapped[orgID]; ok {
		return existing, nil
	}
	m.wrapped[orgID] = candidate
	return candidate, nil
}

func newTestService(t *testing.T) (*Service, *fakeStore, *fakeSigner) {
	t.Helper()
	kms, err := envelope.GenerateLocalKMS()
	if err != nil {
		t.Fatalf("GenerateLocalKMS: %v", err)
	}
	manager := envelope.NewManager(kms, &memDEKStore{wrapped: make(map[string][]byte)})
	signer := newFakeSigner(t)
	store := &fakeStore{tx: newFakeTx()}
	svc := NewService(store, signer, manager)
	svc.now = func() time.Time { return time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC) }
	return svc, store, signer
}

func TestCompileIsCanonical(t *testing.T) {
	issued := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	expires := issued.Add(time.Hour)

	first, err := Compile(testOrg, "baseline", 7, json.RawMessage(`{"usb":"block","network":{"b":2,"a":1}}`), issued, expires)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	second, err := Compile(testOrg, "baseline", 7, json.RawMessage(`{"network":{"a":1,"b":2},"usb":"block"}`), issued, expires)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("canonical payloads differ:\n%s\n%s", first, second)
	}

	var doc Document
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	if doc.OrgID != testOrg || doc.PolicyID != "baseline" || doc.VersionEpoch != 7 {
		t.Fatalf("unexpected document: %+v", doc)
	}
	if doc.IssuedAt != "2026-11-21T12:00:00Z" || doc.ExpiresAt != "2026-11-21T13:00:00Z" {
		t.Fatalf("unexpected timestamps: %s / %s", doc.IssuedAt, doc.ExpiresAt)
	}
}

func TestCompileRejectsInvalidRules(t *testing.T) {
	issued := time.Now()
	expires := issued.Add(time.Hour)
	cases := []json.RawMessage{
		nil,
		json.RawMessage(`null`),
		json.RawMessage(`[]`),
		json.RawMessage(`"rules"`),
		json.RawMessage(`{"broken":`),
		json.RawMessage(`{"a":1} trailing`),
	}
	for _, rules := range cases {
		if _, err := Compile(testOrg, "p1", 1, rules, issued, expires); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("rules %q: expected ErrInvalidRequest, got %v", rules, err)
		}
	}
}

func TestServiceCreateAndGet(t *testing.T) {
	svc, store, signer := newTestService(t)
	ctx := context.Background()

	bundle, err := svc.Create(ctx, testOrg, "baseline", json.RawMessage(`{"usb":"block"}`), time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if bundle.VersionEpoch == 0 {
		t.Fatal("expected a non-zero policy epoch")
	}
	if err := signer.VerifyPolicySignature(ctx, testOrg, bundle.Payload, bundle.Signature); err != nil {
		t.Fatalf("returned bundle signature invalid: %v", err)
	}

	record := store.tx.policies[policyKey("baseline", bundle.VersionEpoch)]
	if record == nil {
		t.Fatal("policy was not stored")
	}
	if bytes.Equal(record.Payload, bundle.Payload) {
		t.Fatal("stored policy payload must be DEK-encrypted")
	}
	if record.SigningKeyID != SigningKeyID(testOrg) {
		t.Fatalf("unexpected signing key id: %s", record.SigningKeyID)
	}

	got, err := svc.Get(ctx, testOrg, "baseline", 0)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.VersionEpoch != bundle.VersionEpoch || !bytes.Equal(got.Payload, bundle.Payload) {
		t.Fatal("Get returned a different bundle")
	}
}

func TestServiceGetRejectsTamperedSignature(t *testing.T) {
	svc, store, signer := newTestService(t)
	ctx := context.Background()

	bundle, err := svc.Create(ctx, testOrg, "baseline", json.RawMessage(`{"usb":"block"}`), time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	record := store.tx.policies[policyKey("baseline", bundle.VersionEpoch)]
	record.Signature = ed25519.Sign(signer.priv, []byte("different payload"))

	if _, err := svc.Get(ctx, testOrg, "baseline", bundle.VersionEpoch); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}
}

func TestServiceGetMissingPolicy(t *testing.T) {
	svc, _, _ := newTestService(t)
	if _, err := svc.Get(context.Background(), testOrg, "missing", 0); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected db.ErrNotFound, got %v", err)
	}
}

func TestServiceRejectsInvalidPolicyID(t *testing.T) {
	svc, _, _ := newTestService(t)
	for _, id := range []string{"", " ", "../etc/passwd", "has space", string(make([]byte, 200))} {
		if _, err := svc.Create(context.Background(), testOrg, id, json.RawMessage(`{}`), time.Hour); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("policy id %q: expected ErrInvalidRequest, got %v", id, err)
		}
	}
}

func TestServiceGetAssigned(t *testing.T) {
	svc, store, _ := newTestService(t)
	ctx := context.Background()

	first, err := svc.Create(ctx, testOrg, "baseline", json.RawMessage(`{"usb":"block"}`), time.Hour)
	if err != nil {
		t.Fatalf("Create first: %v", err)
	}
	second, err := svc.Create(ctx, testOrg, "network", json.RawMessage(`{"network":"allow-list"}`), time.Hour)
	if err != nil {
		t.Fatalf("Create second: %v", err)
	}

	// Assign both policies org-wide so GetAssigned returns them.
	firstRecord := store.tx.policies[policyKey("baseline", first.VersionEpoch)]
	secondRecord := store.tx.policies[policyKey("network", second.VersionEpoch)]
	for _, rec := range []*db.Policy{firstRecord, secondRecord} {
		if err := svc.AssignPolicy(ctx, testOrg, &db.PolicyAssignment{
			PolicyID: rec.ID,
			Priority: 100,
		}); err != nil {
			t.Fatalf("AssignPolicy: %v", err)
		}
	}

	bundles, err := svc.GetAssigned(ctx, testOrg, "laptop-1", "", 0)
	if err != nil {
		t.Fatalf("GetAssigned: %v", err)
	}
	if len(bundles) != 2 {
		t.Fatalf("expected 2 bundles, got %d", len(bundles))
	}
	epochs := map[string]uint64{first.PolicyID: first.VersionEpoch, second.PolicyID: second.VersionEpoch}
	for _, bundle := range bundles {
		if epochs[bundle.PolicyID] != bundle.VersionEpoch {
			t.Errorf("unexpected epoch for %s: %d", bundle.PolicyID, bundle.VersionEpoch)
		}
	}

	empty, err := svc.GetAssigned(ctx, testOrg, "laptop-1", "", second.VersionEpoch)
	if err != nil {
		t.Fatalf("GetAssigned since latest: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected no bundles after latest epoch, got %d", len(empty))
	}
}

func TestServiceAssignAndList(t *testing.T) {
	svc, store, _ := newTestService(t)
	ctx := context.Background()

	// Create a policy first so we have a policy ID to assign.
	bundle, err := svc.Create(ctx, testOrg, "baseline", json.RawMessage(`{"usb":"block"}`), time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	record := store.tx.policies[policyKey("baseline", bundle.VersionEpoch)]
	if record == nil {
		t.Fatal("policy record not found")
	}

	// Assign to a specific device.
	deviceID := "laptop-1"
	if err := svc.AssignPolicy(ctx, testOrg, &db.PolicyAssignment{
		PolicyID: record.ID,
		DeviceID: &deviceID,
		Priority: 10,
	}); err != nil {
		t.Fatalf("AssignPolicy: %v", err)
	}

	// Assign org-wide to a device group.
	group := "engineering"
	if err := svc.AssignPolicy(ctx, testOrg, &db.PolicyAssignment{
		PolicyID:    record.ID,
		DeviceGroup: group,
		Priority:    50,
	}); err != nil {
		t.Fatalf("AssignPolicy group: %v", err)
	}

	// List assignments.
	assignments, err := svc.ListAssignments(ctx, testOrg, record.ID)
	if err != nil {
		t.Fatalf("ListAssignments: %v", err)
	}
	if len(assignments) != 2 {
		t.Fatalf("expected 2 assignments, got %d", len(assignments))
	}

	// Unassign the device-specific assignment.
	if err := svc.UnassignPolicy(ctx, testOrg, record.ID, &deviceID, ""); err != nil {
		t.Fatalf("UnassignPolicy: %v", err)
	}

	assignments, err = svc.ListAssignments(ctx, testOrg, record.ID)
	if err != nil {
		t.Fatalf("ListAssignments after unassign: %v", err)
	}
	if len(assignments) != 1 {
		t.Fatalf("expected 1 assignment after unassign, got %d", len(assignments))
	}
	if assignments[0].DeviceGroup != group {
		t.Fatalf("expected device_group %q, got %q", group, assignments[0].DeviceGroup)
	}
}

func TestServiceUnassignMissing(t *testing.T) {
	svc, store, _ := newTestService(t)
	ctx := context.Background()

	bundle, err := svc.Create(ctx, testOrg, "baseline", json.RawMessage(`{"usb":"block"}`), time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	record := store.tx.policies[policyKey("baseline", bundle.VersionEpoch)]
	if record == nil {
		t.Fatal("policy record not found")
	}

	deviceID := "laptop-1"
	if err := svc.UnassignPolicy(ctx, testOrg, record.ID, &deviceID, ""); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unassign of missing assignment, got %v", err)
	}
}

func TestServiceDeviceGroupTargetingV1ToV2(t *testing.T) {
	svc, store, _ := newTestService(t)
	ctx := context.Background()

	// Tag the device as being in the "engineering" group.
	store.tx.deviceGroups["laptop-eng"] = "engineering"

	// v1 policy: assigned to all devices in org (no group).
	v1bundle, err := svc.Create(ctx, testOrg, "firewall", json.RawMessage(`{"version":1,"rules":{"mode":"block"}}`), time.Hour)
	if err != nil {
		t.Fatalf("Create v1: %v", err)
	}
	v1record := store.tx.policies[policyKey("firewall", v1bundle.VersionEpoch)]
	if v1record == nil {
		t.Fatal("v1 policy record not found")
	}
	if err := svc.AssignPolicy(ctx, testOrg, &db.PolicyAssignment{
		PolicyID: v1record.ID,
		Priority: 100,
	}); err != nil {
		t.Fatalf("AssignPolicy v1: %v", err)
	}

	// v2 policy: targeted at the "engineering" device group only.
	v2bundle, err := svc.Create(ctx, testOrg, "firewall", json.RawMessage(`{"version":2,"rules":{"mode":"allow"}}`), time.Hour)
	if err != nil {
		t.Fatalf("Create v2: %v", err)
	}
	v2record := store.tx.policies[policyKey("firewall", v2bundle.VersionEpoch)]
	if v2record == nil {
		t.Fatal("v2 policy record not found")
	}
	if err := svc.AssignPolicy(ctx, testOrg, &db.PolicyAssignment{
		PolicyID:    v2record.ID,
		DeviceGroup: "engineering",
		Priority:    10,
	}); err != nil {
		t.Fatalf("AssignPolicy v2: %v", err)
	}

	// v2 has lower priority (10 vs 100) and matches the device group,
	// so an engineering device should get v2.
	bundles, err := svc.GetAssigned(ctx, testOrg, "laptop-eng", "engineering", 0)
	if err != nil {
		t.Fatalf("GetAssigned: %v", err)
	}
	if len(bundles) != 1 {
		t.Fatalf("expected 1 bundle for engineering device, got %d", len(bundles))
	}
	if bundles[0].VersionEpoch != v2bundle.VersionEpoch {
		t.Fatalf("expected v2 epoch %d, got %d", v2bundle.VersionEpoch, bundles[0].VersionEpoch)
	}

	// A non-engineering device should only get v1 (org-wide).
	bundles, err = svc.GetAssigned(ctx, testOrg, "laptop-sales", "", 0)
	if err != nil {
		t.Fatalf("GetAssigned sales: %v", err)
	}
	if len(bundles) != 1 {
		t.Fatalf("expected 1 bundle for sales device, got %d", len(bundles))
	}
	if bundles[0].VersionEpoch != v1bundle.VersionEpoch {
		t.Fatalf("expected v1 epoch %d, got %d", v1bundle.VersionEpoch, bundles[0].VersionEpoch)
	}
}

func TestServiceGetAssignedCascadesThroughGroupHierarchy(t *testing.T) {
	svc, store, _ := newTestService(t)
	ctx := context.Background()
	tx := store.tx

	// root -> engineering -> eng-laptops, plus an unrelated sales group.
	tx.groupParents["engineering"] = "root"
	tx.groupParents["eng-laptops"] = "engineering"
	tx.groupParents["sales"] = "root"
	tx.deviceGroups["laptop-eng"] = "eng-laptops"
	tx.deviceGroups["laptop-sales"] = "sales"

	create := func(id string) *Bundle {
		t.Helper()
		bundle, err := svc.Create(ctx, testOrg, id, json.RawMessage(`{"usb":"block"}`), time.Hour)
		if err != nil {
			t.Fatalf("Create %s: %v", id, err)
		}
		return bundle
	}
	assign := func(bundle *Bundle, group string) {
		t.Helper()
		record := tx.policies[policyKey(bundle.PolicyID, bundle.VersionEpoch)]
		if record == nil {
			t.Fatalf("policy %s/%d not found", bundle.PolicyID, bundle.VersionEpoch)
		}
		if err := svc.AssignPolicy(ctx, testOrg, &db.PolicyAssignment{
			PolicyID:    record.ID,
			DeviceGroup: group,
			Priority:    100,
		}); err != nil {
			t.Fatalf("AssignPolicy %s: %v", bundle.PolicyID, err)
		}
	}

	global := create("global-policy")
	root := create("root-policy")
	engineering := create("engineering-policy")
	sales := create("sales-policy")
	assign(global, "")
	assign(root, "root")
	assign(engineering, "engineering")
	assign(sales, "sales")

	// An eng-laptops device inherits the engineering and root assignments.
	bundles, err := svc.GetAssigned(ctx, testOrg, "laptop-eng", "", 0)
	if err != nil {
		t.Fatalf("GetAssigned eng: %v", err)
	}
	got := make(map[string]bool, len(bundles))
	for _, bundle := range bundles {
		got[bundle.PolicyID] = true
	}
	for _, want := range []string{"global-policy", "root-policy", "engineering-policy"} {
		if !got[want] {
			t.Errorf("expected %s to cascade to eng-laptops, got %v", want, got)
		}
	}
	if got["sales-policy"] {
		t.Errorf("sales-policy must not reach an eng-laptops device: %v", got)
	}

	// A sibling path gets its own leaf plus the shared ancestors, never the
	// engineering subtree.
	bundles, err = svc.GetAssigned(ctx, testOrg, "laptop-sales", "", 0)
	if err != nil {
		t.Fatalf("GetAssigned sales: %v", err)
	}
	got = make(map[string]bool, len(bundles))
	for _, bundle := range bundles {
		got[bundle.PolicyID] = true
	}
	for _, want := range []string{"global-policy", "root-policy", "sales-policy"} {
		if !got[want] {
			t.Errorf("expected %s for a sales device, got %v", want, got)
		}
	}
	if got["engineering-policy"] {
		t.Errorf("engineering-policy must not reach a sales device: %v", got)
	}
}

func TestCompiledForDevice_InheritsAncestorRuleSet(t *testing.T) {
	svc, store, _ := newTestService(t)
	tx := store.tx

	tx.groupParents["engineering"] = "root"
	tx.groupParents["eng-laptops"] = "engineering"

	global := rules.DefaultDocument()
	global.Revision = 2
	global.Domains = []rules.Domain{{Domain: "github.com", Allowed: true, IncludeSubdomains: true}}
	storeRules(t, tx, "global", global)

	engineering := rules.DefaultDocument()
	engineering.Revision = 7
	engineering.Domains = []rules.Domain{{Domain: "example.com", Allowed: true, IncludeSubdomains: true}}
	storeRules(t, tx, "engineering", engineering)

	tx.revision = 7
	tx.devices["laptop-eng"] = &db.Device{
		DeviceID: "laptop-eng",
		Metadata: []byte(`{"group":"eng-laptops"}`),
	}
	tx.devices["laptop-unassigned"] = &db.Device{DeviceID: "laptop-unassigned"}

	// The leaf group has no document of its own, so it must inherit the
	// parent document instead of skipping to the org default.
	bundle, err := svc.CompiledForDevice(context.Background(), testOrg, "laptop-eng")
	if err != nil {
		t.Fatalf("CompiledForDevice eng-laptops: %v", err)
	}
	compiled := decodeCompiledRules(t, bundle)
	if len(compiled.Domains) != 1 || compiled.Domains[0].Domain != "example.com" {
		t.Fatalf("expected the engineering document, got %+v", compiled.Domains)
	}

	// A device with no group still gets the org default.
	bundle, err = svc.CompiledForDevice(context.Background(), testOrg, "laptop-unassigned")
	if err != nil {
		t.Fatalf("CompiledForDevice unassigned: %v", err)
	}
	compiled = decodeCompiledRules(t, bundle)
	if len(compiled.Domains) != 1 || compiled.Domains[0].Domain != "github.com" {
		t.Fatalf("expected the global document, got %+v", compiled.Domains)
	}
}

func TestServiceAssignRejectsEmptyPolicyID(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.AssignPolicy(ctx, testOrg, &db.PolicyAssignment{
		PolicyID: "",
	}); err == nil {
		t.Fatal("expected error for empty policy_id")
	}
}

// storeRules encodes a document into the fake rule-set table for one scope.
func storeRules(t *testing.T, tx *fakeTx, scope string, document *rules.Document) {
	t.Helper()
	applications, err := json.Marshal(document.Applications)
	if err != nil {
		t.Fatalf("encode applications: %v", err)
	}
	externalDevices, err := json.Marshal(document.ExternalDevices)
	if err != nil {
		t.Fatalf("encode external devices: %v", err)
	}
	domains, err := json.Marshal(document.Domains)
	if err != nil {
		t.Fatalf("encode domains: %v", err)
	}
	tx.ruleSets[scope] = &db.PolicyRuleSet{
		OrgID:               testOrg,
		Scope:               scope,
		Revision:            document.Revision,
		DefaultDomainAction: document.DefaultDomainAction,
		Applications:        applications,
		ExternalDevices:     externalDevices,
		Domains:             domains,
		UpdatedAt:           time.Now().UTC(),
	}
}

func decodeCompiledRules(t *testing.T, bundle *Bundle) rules.AgentRules {
	t.Helper()
	var document struct {
		Rules rules.AgentRules `json:"rules"`
	}
	if err := json.Unmarshal(bundle.Payload, &document); err != nil {
		t.Fatalf("decode compiled payload: %v", err)
	}
	return document.Rules
}

func TestCompiledForDevice_AppliesOverridesAndExemption(t *testing.T) {
	svc, store, signer := newTestService(t)
	tx := store.tx

	document := rules.DefaultDocument()
	document.Revision = 3
	storeRules(t, tx, "global", document)
	tx.revision = 3
	tx.devices["laptop-1"] = &db.Device{DeviceID: "laptop-1"}
	tx.devicePolicies["laptop-1"] = &db.DevicePolicyOverride{
		DeviceID:        "laptop-1",
		DomainOverrides: map[string]bool{"whatsapp.com": true},
	}

	bundle, err := svc.CompiledForDevice(context.Background(), testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("CompiledForDevice: %v", err)
	}
	if bundle.PolicyID != CompiledPolicyID || bundle.VersionEpoch != 4 {
		t.Fatalf("unexpected bundle identity: id=%s epoch=%d", bundle.PolicyID, bundle.VersionEpoch)
	}
	if err := signer.VerifyPolicySignature(context.Background(), testOrg, bundle.Payload, bundle.Signature); err != nil {
		t.Fatalf("signature: %v", err)
	}

	compiled := decodeCompiledRules(t, bundle)
	if compiled.Exempt {
		t.Fatal("device should not be exempt")
	}
	var whatsappAllowed, githubAllowed bool
	for _, domain := range compiled.Domains {
		switch domain.Domain {
		case "whatsapp.com":
			whatsappAllowed = domain.Allowed
		case "github.com":
			githubAllowed = domain.Allowed
		}
	}
	if !whatsappAllowed {
		t.Fatal("per-device override must allow whatsapp.com")
	}
	if !githubAllowed {
		t.Fatal("the org allow-list must still reach the device")
	}

	// Exempting the device must blank the rules but keep the flag.
	tx.devicePolicies["laptop-1"].Exempt = true
	bundle, err = svc.CompiledForDevice(context.Background(), testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("CompiledForDevice exempt: %v", err)
	}
	compiled = decodeCompiledRules(t, bundle)
	if !compiled.Exempt {
		t.Fatal("exempt device must receive the exemption flag")
	}
	if len(compiled.Domains) != 0 || len(compiled.Applications) != 0 {
		t.Fatalf("exempt device must receive no rules, got %+v", compiled)
	}
}

func TestCompiledForDevice_UsesGroupScopeWithGlobalInheritance(t *testing.T) {
	svc, store, _ := newTestService(t)
	tx := store.tx

	global := rules.DefaultDocument()
	global.Revision = 2
	storeRules(t, tx, "global", global)

	group := rules.DefaultDocument()
	group.Revision = 7
	group.Domains = []rules.Domain{{Domain: "example.com", Allowed: true, IncludeSubdomains: true}}
	storeRules(t, tx, "engineering", group)

	tx.revision = 7
	tx.devices["laptop-eng"] = &db.Device{
		DeviceID: "laptop-eng",
		Metadata: []byte(`{"group":"engineering"}`),
	}
	tx.devices["laptop-sales"] = &db.Device{DeviceID: "laptop-sales"}

	eng, err := svc.CompiledForDevice(context.Background(), testOrg, "laptop-eng")
	if err != nil {
		t.Fatalf("CompiledForDevice group: %v", err)
	}
	engRules := decodeCompiledRules(t, eng)
	if len(engRules.Domains) != 1 || engRules.Domains[0].Domain != "example.com" {
		t.Fatalf("group scope not applied: %+v", engRules.Domains)
	}

	// A device with no group document inherits the global one.
	sales, err := svc.CompiledForDevice(context.Background(), testOrg, "laptop-sales")
	if err != nil {
		t.Fatalf("CompiledForDevice sales: %v", err)
	}
	salesRules := decodeCompiledRules(t, sales)
	if len(salesRules.Domains) == 0 || salesRules.Domains[0].Domain == "example.com" {
		t.Fatalf("sales should inherit global rules, got %+v", salesRules.Domains)
	}
}

func TestCompiledForDevice_UnknownDevice(t *testing.T) {
	svc, _, _ := newTestService(t)

	if _, err := svc.CompiledForDevice(context.Background(), testOrg, "missing"); err == nil {
		t.Fatal("expected an error for an unknown device")
	}
}
