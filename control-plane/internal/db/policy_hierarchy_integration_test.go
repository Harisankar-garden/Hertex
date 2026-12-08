package db_test

// Integration coverage for hierarchical policy targeting.
//
// Device groups form a tree, but a policy scope used to be matched as a raw
// label: a policy assigned to "engineering" did not reach a device in
// "eng-laptops". These tests prove the cascade against a real PostgreSQL
// instance, for both stored-policy assignments and the editable rule set.
//
// The suite is skipped unless TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL
// are set, exactly like the other PostgreSQL integration tests.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
	"control-plane/internal/envelope"
	"control-plane/internal/policy"
	"control-plane/internal/rules"
)

func TestIntegrationPolicyTargetingCascadesThroughGroups(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	orgID := env.newOrg(t, "Hierarchical Targeting Org")

	groups := devicegroup.NewService(env.app)
	for _, group := range []struct {
		id     string
		parent string
	}{
		{"root", ""},
		{"engineering", "root"},
		{"eng-laptops", "engineering"},
		{"sales", "root"},
	} {
		if err := groups.Create(ctx, orgID, group.id, group.id, group.parent); err != nil {
			t.Fatalf("create group %s: %v", group.id, err)
		}
	}

	insertDevice := func(deviceID, group string) {
		t.Helper()
		metadata, err := json.Marshal(map[string]string{"group": group})
		if err != nil {
			t.Fatalf("encode metadata: %v", err)
		}
		if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
			return tx.UpsertDevice(ctx, &db.Device{OrgID: orgID, DeviceID: deviceID, Metadata: metadata})
		}); err != nil {
			t.Fatalf("insert device %s: %v", deviceID, err)
		}
	}
	insertDevice("laptop-eng", "eng-laptops")
	insertDevice("laptop-sales", "sales")
	insertDevice("laptop-ungrouped", "")

	kms, err := envelope.GenerateLocalKMS()
	if err != nil {
		t.Fatalf("generate kms: %v", err)
	}
	svc := policy.NewService(env.app, env.pki, envelope.NewManager(kms, env.app))

	create := func(policyID string) *policy.Bundle {
		t.Helper()
		bundle, err := svc.Create(ctx, orgID, policyID, []byte(`{"usb":"block"}`), time.Hour)
		if err != nil {
			t.Fatalf("create policy %s: %v", policyID, err)
		}
		return bundle
	}
	assign := func(bundle *policy.Bundle, group string) {
		t.Helper()
		var record *db.Policy
		if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
			var err error
			record, err = tx.GetPolicy(ctx, orgID, bundle.PolicyID, bundle.VersionEpoch)
			return err
		}); err != nil {
			t.Fatalf("read policy %s: %v", bundle.PolicyID, err)
		}
		if err := svc.AssignPolicy(ctx, orgID, &db.PolicyAssignment{
			PolicyID:    record.ID,
			DeviceGroup: group,
			Priority:    100,
		}); err != nil {
			t.Fatalf("assign %s to %q: %v", bundle.PolicyID, group, err)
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

	assigned := func(deviceID string) map[string]bool {
		t.Helper()
		bundles, err := svc.GetAssigned(ctx, orgID, deviceID, "", 0)
		if err != nil {
			t.Fatalf("GetAssigned %s: %v", deviceID, err)
		}
		got := make(map[string]bool, len(bundles))
		for _, bundle := range bundles {
			got[bundle.PolicyID] = true
		}
		return got
	}

	// The leaf inherits engineering and root, but not the sibling's policy.
	eng := assigned("laptop-eng")
	for _, want := range []string{"global-policy", "root-policy", "engineering-policy"} {
		if !eng[want] {
			t.Errorf("expected %s to cascade to laptop-eng, got %v", want, eng)
		}
	}
	if eng["sales-policy"] {
		t.Errorf("sales-policy must not reach laptop-eng: %v", eng)
	}

	salesSet := assigned("laptop-sales")
	for _, want := range []string{"global-policy", "root-policy", "sales-policy"} {
		if !salesSet[want] {
			t.Errorf("expected %s for laptop-sales, got %v", want, salesSet)
		}
	}
	if salesSet["engineering-policy"] {
		t.Errorf("engineering-policy must not reach laptop-sales: %v", salesSet)
	}

	// An ungrouped device matches only the org-wide assignment: an empty group
	// must not be treated as a wildcard.
	ungrouped := assigned("laptop-ungrouped")
	if len(ungrouped) != 1 || !ungrouped["global-policy"] {
		t.Fatalf("an ungrouped device must only receive global-policy, got %v", ungrouped)
	}
}

func TestIntegrationCompiledPolicyInheritsAncestorRuleSet(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	orgID := env.newOrg(t, "Hierarchical Rule Set Org")

	groups := devicegroup.NewService(env.app)
	for _, group := range []struct {
		id     string
		parent string
	}{
		{"root", ""},
		{"engineering", "root"},
		{"eng-laptops", "engineering"},
	} {
		if err := groups.Create(ctx, orgID, group.id, group.id, group.parent); err != nil {
			t.Fatalf("create group %s: %v", group.id, err)
		}
	}

	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.UpsertDevice(ctx, &db.Device{
			OrgID:    orgID,
			DeviceID: "laptop-eng",
			Metadata: []byte(`{"group":"eng-laptops"}`),
		})
	}); err != nil {
		t.Fatalf("insert device: %v", err)
	}

	for _, ruleSet := range []*db.PolicyRuleSet{
		{
			OrgID:               orgID,
			Scope:               "global",
			DefaultDomainAction: "block",
			Applications:        []byte("[]"),
			ExternalDevices:     []byte("[]"),
			Domains:             []byte(`[{"domain":"github.com","allowed":true,"include_subdomains":true}]`),
		},
		{
			OrgID:               orgID,
			Scope:               "engineering",
			DefaultDomainAction: "block",
			Applications:        []byte("[]"),
			ExternalDevices:     []byte("[]"),
			Domains:             []byte(`[{"domain":"example.com","allowed":true,"include_subdomains":true}]`),
		},
	} {
		if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
			_, err := tx.UpsertPolicyRuleSet(ctx, ruleSet)
			return err
		}); err != nil {
			t.Fatalf("upsert %s rule set: %v", ruleSet.Scope, err)
		}
	}

	kms, err := envelope.GenerateLocalKMS()
	if err != nil {
		t.Fatalf("generate kms: %v", err)
	}
	svc := policy.NewService(env.app, env.pki, envelope.NewManager(kms, env.app))

	bundle, err := svc.CompiledForDevice(ctx, orgID, "laptop-eng")
	if err != nil {
		t.Fatalf("CompiledForDevice: %v", err)
	}

	var compiled struct {
		Rules rules.AgentRules `json:"rules"`
	}
	if err := json.Unmarshal(bundle.Payload, &compiled); err != nil {
		t.Fatalf("decode compiled payload: %v", err)
	}
	if len(compiled.Rules.Domains) != 1 || compiled.Rules.Domains[0].Domain != "example.com" {
		t.Fatalf("eng-laptops must inherit the engineering rule set, got %+v", compiled.Rules.Domains)
	}
}
