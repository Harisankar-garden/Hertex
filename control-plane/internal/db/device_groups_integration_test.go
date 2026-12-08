package db_test

// Integration coverage for the persistent device-group store.
//
// The hierarchy used to live in the control plane's memory, which meant a
// restart dropped every group and every scoped policy silently stopped
// matching. These tests prove the two properties the production path
// depends on:
//
//  1. The hierarchy survives a restart (it comes back from PostgreSQL).
//  2. RLS keeps one organisation's tree invisible to another, including the
//     self-referencing parent foreign key.
//
// The suite is skipped unless TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL
// are set, exactly like the other PostgreSQL integration tests.

import (
	"context"
	"errors"
	"os"
	"testing"

	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
)

func TestIntegrationDeviceGroupsPersistAcrossRestart(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	orgID := env.newOrg(t, "Device Groups Persistence")

	groups := devicegroup.NewService(env.app)
	if err := groups.Create(ctx, orgID, "root", "All Devices", ""); err != nil {
		t.Fatalf("create root: %v", err)
	}
	if err := groups.Create(ctx, orgID, "engineering", "Engineering", "root"); err != nil {
		t.Fatalf("create engineering: %v", err)
	}
	if err := groups.Create(ctx, orgID, "eng-laptops", "Eng Laptops", "engineering"); err != nil {
		t.Fatalf("create eng-laptops: %v", err)
	}

	// A brand-new connection and a brand-new service: anything that comes
	// back was read from PostgreSQL, not from process memory.
	restarted, err := db.OpenDBURL(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("reopen app db: %v", err)
	}
	defer restarted.Close()

	restored := devicegroup.NewService(restarted)
	listed, err := restored.List(ctx, orgID)
	if err != nil {
		t.Fatalf("list after restart: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("expected 3 groups after restart, got %d: %+v", len(listed), listed)
	}

	byID := make(map[string]*devicegroup.Group, len(listed))
	for _, group := range listed {
		byID[group.ID] = group
	}
	if byID["eng-laptops"].ParentID != "engineering" {
		t.Fatalf("parent link lost across restart: %+v", byID["eng-laptops"])
	}
	if byID["root"].ParentID != "" {
		t.Fatalf("root must not have a parent: %+v", byID["root"])
	}

	descendants, err := restored.Descendants(ctx, orgID, "root")
	if err != nil {
		t.Fatalf("descendants after restart: %v", err)
	}
	if len(descendants) != 3 {
		t.Fatalf("expected 3 descendants after restart, got %d: %v", len(descendants), descendants)
	}

	ancestors, err := restored.Ancestors(ctx, orgID, "eng-laptops")
	if err != nil {
		t.Fatalf("ancestors after restart: %v", err)
	}
	if len(ancestors) != 3 || ancestors[0] != "eng-laptops" || ancestors[2] != "root" {
		t.Fatalf("unexpected ancestor path after restart: %v", ancestors)
	}
}

func TestIntegrationDeviceGroupsRLSIsolation(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	orgA := env.newOrg(t, "Device Groups Org A")
	orgB := env.newOrg(t, "Device Groups Org B")

	groups := devicegroup.NewService(env.app)
	if err := groups.Create(ctx, orgA, "a-only", "Org A Group", ""); err != nil {
		t.Fatalf("create org A group: %v", err)
	}
	if err := groups.Create(ctx, orgB, "b-only", "Org B Group", ""); err != nil {
		t.Fatalf("create org B group: %v", err)
	}

	// Each organisation sees only its own tree.
	listed, err := groups.List(ctx, orgB)
	if err != nil {
		t.Fatalf("list org B: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("org B must see exactly 1 group, got %d: %+v", len(listed), listed)
	}
	if listed[0].OrgID != orgB || listed[0].Name != "Org B Group" {
		t.Fatalf("org B saw another tenant's group: %+v", listed[0])
	}

	// A group belonging to another organisation is not found.
	if _, err := groups.Get(ctx, orgB, "a-only"); !errors.Is(err, devicegroup.ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound for a cross-org group, got %v", err)
	}

	// The row is invisible at the SQL level too, even when the query asks
	// for the other organisation's row explicitly.
	err = env.app.WithOrgTx(ctx, orgB, func(tx db.Tx) error {
		group, err := tx.GetDeviceGroup(ctx, orgA, "a-only")
		if err == nil {
			t.Fatalf("cross-org read returned a row: %+v", group)
		}
		if !errors.Is(err, db.ErrNotFound) {
			t.Fatalf("expected db.ErrNotFound, got %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("cross-org read: %v", err)
	}

	// The parent foreign key is scoped to the organisation, so a group can
	// never be attached to another tenant's tree.
	if err := groups.Create(ctx, orgB, "child", "Child", "a-only"); !errors.Is(err, devicegroup.ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound for a cross-org parent, got %v", err)
	}
}

func TestIntegrationDeviceGroupsDeleteSemantics(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	orgID := env.newOrg(t, "Device Groups Delete")

	groups := devicegroup.NewService(env.app)
	if err := groups.Create(ctx, orgID, "parent", "Parent", ""); err != nil {
		t.Fatalf("create parent: %v", err)
	}
	if err := groups.Create(ctx, orgID, "child", "Child", "parent"); err != nil {
		t.Fatalf("create child: %v", err)
	}

	// A group with children cannot be removed: that would orphan the
	// subtree and silently break a policy scoped to the parent.
	if err := groups.Delete(ctx, orgID, "parent"); !errors.Is(err, devicegroup.ErrHasChildren) {
		t.Fatalf("expected ErrHasChildren, got %v", err)
	}

	if err := groups.Delete(ctx, orgID, "child"); err != nil {
		t.Fatalf("delete leaf: %v", err)
	}
	if _, err := groups.Get(ctx, orgID, "child"); !errors.Is(err, devicegroup.ErrGroupNotFound) {
		t.Fatalf("expected ErrGroupNotFound after delete, got %v", err)
	}
	if err := groups.Delete(ctx, orgID, "parent"); err != nil {
		t.Fatalf("delete parent after the leaf is gone: %v", err)
	}
}
