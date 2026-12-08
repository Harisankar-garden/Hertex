package inventory

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/rules"
)

// fakeOf returns the fake transaction behind a service so a test can seed it.
func fakeOf(t *testing.T, svc *Service) *fakeTx {
	t.Helper()
	store, ok := svc.store.(*fakeStore)
	if !ok {
		t.Fatal("service is not backed by the fake store")
	}
	return store.tx
}

func TestPolicyRules_FallsBackToStarterDocument(t *testing.T) {
	svc, _ := newService(t, nil, nil)

	document, err := svc.PolicyRules(context.Background(), "org-1", ScopeGlobal)
	if err != nil {
		t.Fatalf("policy rules: %v", err)
	}
	if document.DefaultDomainAction != rules.DefaultDomainActionBlock {
		t.Fatalf("expected default-deny, got %q", document.DefaultDomainAction)
	}
	if len(document.Domains) == 0 || len(document.Applications) == 0 {
		t.Fatal("the starter document must contain the bundled baseline")
	}
	if document.Inherited {
		t.Fatal("the global scope never inherits")
	}
}

func TestPolicyRules_GroupScopeInheritsGlobal(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	fake := fakeOf(t, svc)
	fake.ruleSet = &db.PolicyRuleSet{
		OrgID:               "org-1",
		Scope:               ScopeGlobal,
		Revision:            4,
		DefaultDomainAction: rules.DefaultDomainActionBlock,
		Applications:        []byte("[]"),
		ExternalDevices:     []byte("[]"),
		Domains:             []byte(`[{"domain":"github.com","allowed":true,"include_subdomains":true}]`),
	}

	view, err := svc.PolicyRules(context.Background(), "org-1", "engineering")
	if err != nil {
		t.Fatalf("policy rules: %v", err)
	}
	if !view.Inherited {
		t.Fatal("a group without its own document must inherit the global one")
	}
	if view.Scope != "engineering" {
		t.Fatalf("expected scope engineering, got %q", view.Scope)
	}
	if len(view.Domains) != 1 {
		t.Fatalf("the inherited document must carry the global domains, got %d", len(view.Domains))
	}
}

func TestSavePolicyRules_StoresAndAdvancesRevision(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	fake := fakeOf(t, svc)

	document := rules.DefaultDocument()
	if err := document.SetDomain("whatsapp.com", true); err != nil {
		t.Fatalf("set domain: %v", err)
	}

	saved, err := svc.SavePolicyRules(context.Background(), "org-1", ScopeGlobal, document, "admin@acme.example")
	if err != nil {
		t.Fatalf("save policy rules: %v", err)
	}
	if saved.Revision != 1 {
		t.Fatalf("expected revision 1, got %d", saved.Revision)
	}
	if fake.ruleSet == nil {
		t.Fatal("the rule set must be persisted")
	}

	var stored []rules.Domain
	if err := json.Unmarshal(fake.ruleSet.Domains, &stored); err != nil {
		t.Fatalf("decode stored domains: %v", err)
	}
	found := false
	for _, entry := range stored {
		if entry.Domain == "whatsapp.com" && entry.Allowed {
			found = true
		}
	}
	if !found {
		t.Fatal("whatsapp.com must be stored as allowed")
	}

	again, err := svc.SavePolicyRules(context.Background(), "org-1", ScopeGlobal, document, "admin@acme.example")
	if err != nil {
		t.Fatalf("save policy rules again: %v", err)
	}
	if again.Revision != 2 {
		t.Fatalf("expected revision 2, got %d", again.Revision)
	}
}

func TestSavePolicyRules_KeepsScopesSeparate(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	fake := fakeOf(t, svc)

	global := rules.DefaultDocument()
	if err := global.SetDomain("google.com", true); err != nil {
		t.Fatalf("set domain: %v", err)
	}
	if _, err := svc.SavePolicyRules(context.Background(), "org-1", ScopeGlobal, global, "admin@acme.example"); err != nil {
		t.Fatalf("save global rules: %v", err)
	}

	group := rules.DefaultDocument()
	if err := group.SetDomain("github.com", true); err != nil {
		t.Fatalf("set domain: %v", err)
	}
	saved, err := svc.SavePolicyRules(context.Background(), "org-1", "engineering", group, "admin@acme.example")
	if err != nil {
		t.Fatalf("save group rules: %v", err)
	}
	if saved.Inherited {
		t.Fatal("a saved group document no longer inherits")
	}
	if fake.ruleSet == nil || fake.scopedRules["engineering"] == nil {
		t.Fatal("the global and group documents must be stored separately")
	}
}

func TestSavePolicyRules_RejectsInvalidDomain(t *testing.T) {
	svc, _ := newService(t, nil, nil)

	document := rules.DefaultDocument()
	document.Domains = append(document.Domains, rules.Domain{Domain: "not a domain", Allowed: true})

	if _, err := svc.SavePolicyRules(context.Background(), "org-1", ScopeGlobal, document, "admin@acme.example"); err == nil {
		t.Fatal("an invalid domain must be rejected")
	}
}

func TestDeviceReport_DescribesEnforcedDevice(t *testing.T) {
	svc, _ := newService(t, nil, []*db.Device{
		{DeviceID: "LAPTOP-DEV-042", Status: "enrolled", LastSeenAt: time.Now().UTC()},
	})
	fake := fakeOf(t, svc)
	fake.deviceRules = map[string]*db.DevicePolicyOverride{
		"LAPTOP-DEV-042": {
			OrgID:           "org-1",
			DeviceID:        "LAPTOP-DEV-042",
			DomainOverrides: map[string]bool{"whatsapp.com": true},
		},
	}
	fake.counts = &db.ViolationCounts{Total: 2, Last24h: 1, Domain: 1}

	report, err := svc.DeviceReport(context.Background(), "org-1", "LAPTOP-DEV-042")
	if err != nil {
		t.Fatalf("device report: %v", err)
	}
	if report.Policy.Exempt {
		t.Fatal("the device must not be exempt")
	}
	found := false
	for _, domain := range report.AllowedDomains {
		if domain == "whatsapp.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the per-device override must be applied, got %v", report.AllowedDomains)
	}
	if report.Counts.Last24h != 1 {
		t.Fatalf("expected one violation in 24h, got %d", report.Counts.Last24h)
	}
	if report.Summary == "" {
		t.Fatal("the report must contain a human-readable summary")
	}
}

func TestDeviceReport_ExemptDeviceHasNoRules(t *testing.T) {
	svc, _ := newService(t, nil, []*db.Device{
		{DeviceID: "SERVER-PROD-003", Status: "enrolled", LastSeenAt: time.Now().UTC()},
	})
	fake := fakeOf(t, svc)
	fake.deviceRules = map[string]*db.DevicePolicyOverride{
		"SERVER-PROD-003": {
			OrgID:        "org-1",
			DeviceID:     "SERVER-PROD-003",
			Exempt:       true,
			ExemptReason: "Administrator workstation",
		},
	}

	report, err := svc.DeviceReport(context.Background(), "org-1", "SERVER-PROD-003")
	if err != nil {
		t.Fatalf("device report: %v", err)
	}
	if !report.Policy.Exempt {
		t.Fatal("the device must be exempt")
	}
	if len(report.AllowedDomains) != 0 {
		t.Fatalf("an exempt device must have no effective domains, got %v", report.AllowedDomains)
	}
}

func TestSaveDevicePolicy_NormalisesOverrides(t *testing.T) {
	svc, _ := newService(t, nil, []*db.Device{
		{DeviceID: "DESKTOP-FIN-019", Status: "enrolled"},
	})
	fake := fakeOf(t, svc)
	fake.deviceRules = map[string]*db.DevicePolicyOverride{}

	policy, err := svc.SaveDevicePolicy(
		context.Background(), "org-1", "DESKTOP-FIN-019",
		false, "", map[string]bool{"https://www.Notion.so/page": true},
	)
	if err != nil {
		t.Fatalf("save device policy: %v", err)
	}
	if _, ok := policy.DomainOverrides["notion.so"]; !ok {
		t.Fatalf("the override must be normalised, got %v", policy.DomainOverrides)
	}
}

func TestDomainCatalog_ResolvesAgainstCurrentRules(t *testing.T) {
	svc, _ := newService(t, nil, nil)
	fake := fakeOf(t, svc)
	fake.ruleSet = &db.PolicyRuleSet{
		OrgID:               "org-1",
		Revision:            3,
		DefaultDomainAction: rules.DefaultDomainActionBlock,
		Applications:        []byte("[]"),
		ExternalDevices:     []byte("[]"),
		Domains:             []byte(`[{"domain":"whatsapp.com","allowed":true,"include_subdomains":true}]`),
	}

	services, err := svc.DomainCatalog(context.Background(), "org-1", ScopeGlobal, "whatsapp")
	if err != nil {
		t.Fatalf("domain catalog: %v", err)
	}
	if len(services) != 1 {
		t.Fatalf("expected one service, got %d", len(services))
	}
	allowed := false
	for _, entry := range services[0].Domains {
		if entry.Domain == "whatsapp.com" {
			allowed = entry.Allowed
		}
	}
	if !allowed {
		t.Fatal("whatsapp.com must resolve as allowed")
	}
}
