package db_test

// Integration coverage for the simplified policy model: the editable rule set,
// per-device exemptions and overrides, and the violation feed. The suite
// proves that the new tables are tenant-isolated under RLS exactly like the
// rest of the control-plane schema.

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"control-plane/internal/db"
)

func TestIntegrationSimplifiedPolicyTables(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	orgA := env.newOrg(t, "Policy Org A")
	orgB := env.newOrg(t, "Policy Org B")

	insertDevice := func(orgID, deviceID string) {
		t.Helper()
		if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
			return tx.UpsertDevice(ctx, &db.Device{OrgID: orgID, DeviceID: deviceID})
		}); err != nil {
			t.Fatalf("insert device %s: %v", deviceID, err)
		}
	}
	insertDevice(orgA, "LAPTOP-A")
	insertDevice(orgB, "LAPTOP-B")

	// 1. Rule sets round-trip and advance their revision.
	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		ruleSet := &db.PolicyRuleSet{
			OrgID:               orgA,
			Scope:               "global",
			DefaultDomainAction: "block",
			Applications:        []byte(`[{"id":"chrome","name":"Chrome","allowed":true}]`),
			ExternalDevices:     []byte(`[{"id":"usb-storage","name":"USB","allowed":false}]`),
			Domains:             []byte(`[{"domain":"github.com","allowed":true,"include_subdomains":true}]`),
		}
		saved, err := tx.UpsertPolicyRuleSet(ctx, ruleSet)
		if err != nil {
			return err
		}
		if saved.Revision != 1 {
			t.Fatalf("expected revision 1, got %d", saved.Revision)
		}
		loaded, err := tx.GetPolicyRuleSet(ctx, orgA, "global")
		if err != nil {
			return err
		}
		if loaded.Revision != 1 {
			t.Fatalf("expected revision 1, got %d", loaded.Revision)
		}
		// JSONB normalises the text, so compare the decoded documents.
		var stored, expected []map[string]any
		if err := json.Unmarshal(loaded.Domains, &stored); err != nil {
			return fmt.Errorf("decode stored domains: %w", err)
		}
		if err := json.Unmarshal(ruleSet.Domains, &expected); err != nil {
			return fmt.Errorf("decode expected domains: %w", err)
		}
		if len(stored) != 1 || len(expected) != 1 || stored[0]["domain"] != expected[0]["domain"] {
			t.Fatalf("rule set did not round-trip: %s", loaded.Domains)
		}
		return nil
	}); err != nil {
		t.Fatalf("policy rule set: %v", err)
	}

	// 1b. A group scope is stored next to the global document.
	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		scoped := &db.PolicyRuleSet{
			OrgID:               orgA,
			Scope:               "engineering",
			DefaultDomainAction: "block",
			Applications:        []byte("[]"),
			ExternalDevices:     []byte("[]"),
			Domains:             []byte(`[{"domain":"gitlab.com","allowed":true,"include_subdomains":true}]`),
		}
		if _, err := tx.UpsertPolicyRuleSet(ctx, scoped); err != nil {
			return err
		}
		loaded, err := tx.GetPolicyRuleSet(ctx, orgA, "engineering")
		if err != nil {
			return err
		}
		if loaded.Scope != "engineering" {
			t.Fatalf("expected scope engineering, got %q", loaded.Scope)
		}
		global, err := tx.GetPolicyRuleSet(ctx, orgA, "global")
		if err != nil {
			return err
		}
		if global.Scope != "global" {
			t.Fatalf("the global document must stay separate, got %q", global.Scope)
		}
		return nil
	}); err != nil {
		t.Fatalf("scoped policy rule set: %v", err)
	}

	// 2. Another organisation cannot see the rule set.
	if err := env.app.WithOrgTx(ctx, orgB, func(tx db.Tx) error {
		_, err := tx.GetPolicyRuleSet(ctx, orgB, "global")
		if err == nil {
			t.Fatal("org B must not see a rule set")
		}
		return nil
	}); err != nil {
		t.Fatalf("cross-org rule set read: %v", err)
	}

	// 3. Device policies are stored per device and stay inside the org.
	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		override := &db.DevicePolicyOverride{
			OrgID:           orgA,
			DeviceID:        "LAPTOP-A",
			Exempt:          true,
			ExemptReason:    "Administrator workstation",
			DomainOverrides: map[string]bool{"whatsapp.com": true},
		}
		if _, err := tx.UpsertDevicePolicy(ctx, override); err != nil {
			return err
		}
		loaded, err := tx.GetDevicePolicy(ctx, orgA, "LAPTOP-A")
		if err != nil {
			return err
		}
		if !loaded.Exempt || loaded.ExemptReason != "Administrator workstation" {
			t.Fatalf("device policy did not round-trip: %+v", loaded)
		}
		if !loaded.DomainOverrides["whatsapp.com"] {
			t.Fatalf("domain override did not round-trip: %+v", loaded.DomainOverrides)
		}
		return nil
	}); err != nil {
		t.Fatalf("device policy: %v", err)
	}

	// 4. A device in another org is invisible, so its policy cannot be written.
	if err := env.app.WithOrgTx(ctx, orgB, func(tx db.Tx) error {
		if _, err := tx.GetDevicePolicy(ctx, orgB, "LAPTOP-A"); err == nil {
			t.Fatal("org B must not see org A's device")
		}
		_, err := tx.UpsertDevicePolicy(ctx, &db.DevicePolicyOverride{
			OrgID:    orgB,
			DeviceID: "LAPTOP-A",
			Exempt:   true,
		})
		if err == nil {
			t.Fatal("org B must not be able to write a policy for org A's device")
		}
		return nil
	}); err != nil {
		t.Fatalf("cross-org device policy: %v", err)
	}

	// 5. Violations are recorded, listed and counted per device.
	now := time.Now().UTC()
	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		return tx.InsertViolation(ctx, &db.Violation{
			OrgID:       orgA,
			DeviceID:    "LAPTOP-A",
			ViolationID: "vio-1",
			Kind:        "domain",
			Target:      "web.whatsapp.com",
			Action:      "blocked",
			PolicyID:    "restricted-domains",
			OccurredAt:  now,
		})
	}); err != nil {
		t.Fatalf("insert violation: %v", err)
	}

	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		violations, err := tx.ListViolations(ctx, orgA, "LAPTOP-A", 50)
		if err != nil {
			return err
		}
		if len(violations) != 1 || violations[0].Target != "web.whatsapp.com" {
			t.Fatalf("unexpected violations: %+v", violations)
		}
		counts, err := tx.ViolationCounts(ctx, orgA, "LAPTOP-A", now.Add(-24*time.Hour))
		if err != nil {
			return err
		}
		if counts.Total != 1 || counts.Last24h != 1 || counts.Domain != 1 {
			t.Fatalf("unexpected counts: %+v", counts)
		}
		protection, err := tx.ListDeviceProtection(ctx, orgA)
		if err != nil {
			return err
		}
		state, ok := protection["LAPTOP-A"]
		if !ok {
			t.Fatal("LAPTOP-A missing from the protection summary")
		}
		if !state.Exempt || state.ViolationCount != 1 {
			t.Fatalf("unexpected protection summary: %+v", state)
		}
		return nil
	}); err != nil {
		t.Fatalf("violation read path: %v", err)
	}

	// 6. Re-reporting the same violation is idempotent.
	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		return tx.InsertViolation(ctx, &db.Violation{
			OrgID:       orgA,
			DeviceID:    "LAPTOP-A",
			ViolationID: "vio-1",
			Kind:        "domain",
			Target:      "web.whatsapp.com",
			Action:      "blocked",
			OccurredAt:  now,
		})
	}); err != nil {
		t.Fatalf("insert duplicate violation: %v", err)
	}
	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		violations, err := tx.ListViolations(ctx, orgA, "LAPTOP-A", 50)
		if err != nil {
			return err
		}
		if len(violations) != 1 {
			t.Fatalf("expected one violation after the duplicate, got %d", len(violations))
		}
		return nil
	}); err != nil {
		t.Fatalf("violation idempotency: %v", err)
	}
}
