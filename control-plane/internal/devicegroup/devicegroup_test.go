package devicegroup

import (
	"context"
	"errors"
	"testing"

	"control-plane/internal/db"
)

const org = "org-test-1"

// fakeTx is a minimal in-memory stand-in for the database. It embeds db.Tx so
// only the four device-group methods have to be provided.
//
// Rows are keyed by (org, group) exactly like the real table's unique
// constraint, so two organisations may use the same group identifier and a
// parent lookup never crosses an organisation boundary.
type fakeTx struct {
	db.Tx
	groups map[string]*db.DeviceGroup
}

func groupKey(orgID, groupID string) string {
	return orgID + "\x00" + groupID
}

func newFakeTx() *fakeTx {
	return &fakeTx{groups: map[string]*db.DeviceGroup{}}
}

func (f *fakeTx) CreateDeviceGroup(_ context.Context, group *db.DeviceGroup) error {
	key := groupKey(group.OrgID, group.GroupID)
	if _, exists := f.groups[key]; exists {
		return db.ErrConflict
	}
	if group.ParentGroupID != "" {
		if _, exists := f.groups[groupKey(group.OrgID, group.ParentGroupID)]; !exists {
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
	group, ok := f.groups[groupKey(orgID, groupID)]
	if !ok {
		return nil, db.ErrNotFound
	}
	copied := *group
	return &copied, nil
}

func (f *fakeTx) ListDeviceGroups(_ context.Context, orgID string) ([]*db.DeviceGroup, error) {
	groups := make([]*db.DeviceGroup, 0, len(f.groups))
	for key, group := range f.groups {
		if group.OrgID != orgID {
			continue
		}
		_ = key
		copied := *group
		groups = append(groups, &copied)
	}
	return groups, nil
}

func (f *fakeTx) DeleteDeviceGroup(_ context.Context, orgID, groupID string) error {
	key := groupKey(orgID, groupID)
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

type fakeStore struct {
	tx *fakeTx
}

func (f *fakeStore) WithOrgTx(_ context.Context, _ string, fn func(db.Tx) error) error {
	return fn(f.tx)
}

func newService(t *testing.T) (*Service, *fakeTx) {
	t.Helper()
	tx := newFakeTx()
	return NewService(&fakeStore{tx: tx}), tx
}

func TestCreateAndGet(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "root", "All Devices", ""); err != nil {
		t.Fatalf("create root: %v", err)
	}
	g, err := svc.Get(ctx, org, "root")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if g.Name != "All Devices" || g.ParentID != "" {
		t.Fatalf("unexpected group: %+v", g)
	}
	if g.OrgID != org {
		t.Fatalf("unexpected org: %+v", g)
	}
}

func TestHierarchy_ParentChild(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "root", "All", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "engineering", "Engineering", "root"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "laptops", "Laptops", "engineering"); err != nil {
		t.Fatal(err)
	}

	desc, err := svc.Descendants(ctx, org, "root")
	if err != nil {
		t.Fatalf("descendants: %v", err)
	}
	if len(desc) != 3 {
		t.Fatalf("expected 3 descendants, got %d: %v", len(desc), desc)
	}
}

func TestDescendants_SubtreeOnly(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "root", "All", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "eng", "Engineering", "root"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "sales", "Sales", "root"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "eng-laptops", "Eng Laptops", "eng"); err != nil {
		t.Fatal(err)
	}

	desc, err := svc.Descendants(ctx, org, "eng")
	if err != nil {
		t.Fatalf("descendants: %v", err)
	}
	// Should include eng + eng-laptops, NOT sales or root.
	if len(desc) != 2 {
		t.Fatalf("expected 2, got %d: %v", len(desc), desc)
	}
}

func TestAncestors_PathToRoot(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "root", "All", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "eng", "Engineering", "root"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "laptops", "Laptops", "eng"); err != nil {
		t.Fatal(err)
	}

	path, err := svc.Ancestors(ctx, org, "laptops")
	if err != nil {
		t.Fatalf("ancestors: %v", err)
	}
	if len(path) != 3 || path[0] != "laptops" || path[2] != "root" {
		t.Fatalf("unexpected path: %v", path)
	}
}

func TestCreate_InvalidParent(t *testing.T) {
	svc, _ := newService(t)
	err := svc.Create(context.Background(), org, "child", "Child", "nonexistent")
	if !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound, got %v", err)
	}
}

func TestCreate_Duplicate(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "g1", "Group 1", ""); err != nil {
		t.Fatal(err)
	}
	err := svc.Create(ctx, org, "g1", "Duplicate", "")
	if !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
}

func TestCreate_RequiresIdAndName(t *testing.T) {
	svc, _ := newService(t)
	if err := svc.Create(context.Background(), org, "", "Name", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
	if err := svc.Create(context.Background(), org, "id", "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}

func TestDelete_WithChildren_Fails(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "parent", "Parent", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "child", "Child", "parent"); err != nil {
		t.Fatal(err)
	}

	err := svc.Delete(ctx, org, "parent")
	if !errors.Is(err, ErrHasChildren) {
		t.Fatalf("expected ErrHasChildren, got %v", err)
	}
}

func TestDelete_Leaf_Succeeds(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "leaf", "Leaf", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(ctx, org, "leaf"); err != nil {
		t.Fatalf("delete leaf: %v", err)
	}
	if _, err := svc.Get(ctx, org, "leaf"); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("expected not found after delete, got %v", err)
	}
}

func TestDelete_Unknown(t *testing.T) {
	svc, _ := newService(t)
	if err := svc.Delete(context.Background(), org, "nope"); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound, got %v", err)
	}
}

func TestCrossOrg_Isolated(t *testing.T) {
	svc, tx := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, "org-a", "g1", "Group A", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, "org-b", "g1", "Group B", ""); err != nil {
		t.Fatal(err)
	}

	// Each organisation sees only its own row.
	group, err := tx.GetDeviceGroup(ctx, "org-a", "g1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if group.OrgID != "org-a" || group.Name != "Group A" {
		t.Fatalf("unexpected org: %+v", group)
	}

	groups, err := svc.List(ctx, "org-a")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(groups) != 1 || groups[0].OrgID != "org-a" {
		t.Fatalf("org-a sees %d groups: %+v", len(groups), groups)
	}

	// A parent that exists only in another organisation is refused.
	if err := svc.Create(ctx, "org-a", "parent", "Parent", ""); err != nil {
		t.Fatal(err)
	}
	err = svc.Create(ctx, "org-b", "child", "Child", "parent")
	if !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound for a cross-org parent, got %v", err)
	}
}

func TestList(t *testing.T) {
	svc, _ := newService(t)
	ctx := context.Background()
	if err := svc.Create(ctx, org, "a", "A", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Create(ctx, org, "b", "B", ""); err != nil {
		t.Fatal(err)
	}
	groups, err := svc.List(ctx, org)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(groups) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(groups))
	}
}

func TestDepth_RootIsZero(t *testing.T) {
	groups := []*Group{
		{ID: "root"},
		{ID: "eng", ParentID: "root"},
		{ID: "laptops", ParentID: "eng"},
	}
	if got := Depth(groups, "root"); got != 0 {
		t.Fatalf("root depth = %d, want 0", got)
	}
	if got := Depth(groups, "eng"); got != 1 {
		t.Fatalf("eng depth = %d, want 1", got)
	}
	if got := Depth(groups, "laptops"); got != 2 {
		t.Fatalf("laptops depth = %d, want 2", got)
	}
}

func TestDepth_MissingParentIsTreatedAsRoot(t *testing.T) {
	groups := []*Group{{ID: "orphan", ParentID: "gone"}}
	if got := Depth(groups, "orphan"); got != 0 {
		t.Fatalf("orphan depth = %d, want 0", got)
	}
}

func TestDepth_CycleIsBounded(t *testing.T) {
	// A corrupt hierarchy must not spin forever.
	groups := []*Group{
		{ID: "a", ParentID: "b"},
		{ID: "b", ParentID: "a"},
	}
	if got := Depth(groups, "a"); got < 0 || got > 64 {
		t.Fatalf("unexpected depth %d", got)
	}
}

func TestAncestors_CycleIsDetected(t *testing.T) {
	groups := []*Group{
		{ID: "a", ParentID: "b"},
		{ID: "b", ParentID: "a"},
	}
	if _, err := Ancestors(groups, "a"); !errors.Is(err, ErrCycleDetected) {
		t.Fatalf("expected ErrCycleDetected, got %v", err)
	}
}

func TestDescendants_UnknownGroup(t *testing.T) {
	if _, err := Descendants([]*Group{{ID: "a"}}, "missing"); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound, got %v", err)
	}
}
