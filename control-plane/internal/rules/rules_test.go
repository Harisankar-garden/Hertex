package rules

import "testing"

func TestNormaliseDomain_StripsSchemeAndWWW(t *testing.T) {
	cases := map[string]string{
		"https://www.WhatsApp.com/path": "whatsapp.com",
		"web.whatsapp.com":              "web.whatsapp.com",
		"EXAMPLE.ORG.":                  "example.org",
	}
	for input, expected := range cases {
		got, err := NormaliseDomain(input)
		if err != nil {
			t.Fatalf("normalise %q: %v", input, err)
		}
		if got != expected {
			t.Fatalf("normalise %q = %q, want %q", input, got, expected)
		}
	}
}

func TestNormaliseDomain_RejectsInvalid(t *testing.T) {
	for _, input := range []string{"", "localhost", "has space.com", ".."} {
		if _, err := NormaliseDomain(input); err == nil {
			t.Fatalf("expected %q to be rejected", input)
		}
	}
}

func TestDocument_AllowedIsDefaultDeny(t *testing.T) {
	document := &Document{
		DefaultDomainAction: DefaultDomainActionBlock,
		Domains: []Domain{
			{Domain: "whatsapp.com", Allowed: false, IncludeSubdomains: true},
			{Domain: "github.com", Allowed: true, IncludeSubdomains: true},
		},
	}
	if document.Allowed("example.com") {
		t.Fatal("unknown domains must be blocked by default")
	}
	if !document.Allowed("github.com") {
		t.Fatal("github.com must be allowed")
	}
	if !document.Allowed("api.github.com") {
		t.Fatal("api.github.com must be allowed through the parent rule")
	}
	if document.Allowed("web.whatsapp.com") {
		t.Fatal("web.whatsapp.com must inherit the blocked parent rule")
	}
}

func TestDocument_ValidateMergesDuplicates(t *testing.T) {
	document := &Document{
		DefaultDomainAction: DefaultDomainActionBlock,
		Domains: []Domain{
			{Domain: "example.com", Allowed: false},
			{Domain: "www.example.com", Allowed: true},
		},
	}
	if err := document.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(document.Domains) != 1 {
		t.Fatalf("expected duplicate domains to merge, got %d", len(document.Domains))
	}
	if !document.Domains[0].Allowed {
		t.Fatal("the last duplicate rule must win")
	}
}

func TestSearchCatalogue_FindsRelatedDomains(t *testing.T) {
	document := DefaultDocument()
	services := SearchCatalogue(document, "whatsapp")
	if len(services) != 1 {
		t.Fatalf("expected one whatsapp service, got %d", len(services))
	}
	domains := services[0].Domains
	if len(domains) < 2 {
		t.Fatalf("expected several related domains, got %d", len(domains))
	}
	for _, entry := range domains {
		if entry.Domain == "web.whatsapp.com" && entry.Overridden != true {
			t.Fatal("web.whatsapp.com should be reported as overridden by the parent rule")
		}
	}
}

func TestCompileForDevice_ExemptDeviceGetsNoRules(t *testing.T) {
	document := DefaultDocument()

	compiled := document.CompileForDevice(true, map[string]bool{"whatsapp.com": true})
	if !compiled.Exempt {
		t.Fatal("the compiled rules must mark the device as exempt")
	}
	if len(compiled.Domains) != 0 {
		t.Fatalf("an exempt device must receive no domain rules, got %+v", compiled)
	}
}

func TestCompileForDevice_AppliesOverrides(t *testing.T) {
	document := DefaultDocument()

	compiled := document.CompileForDevice(false, map[string]bool{"whatsapp.com": true})
	allowed := false
	blocked := 0
	for _, domain := range compiled.Domains {
		if domain.Domain == "whatsapp.com" {
			allowed = domain.Allowed
		}
		if !domain.Allowed {
			blocked++
		}
	}
	if !allowed {
		t.Fatalf("the override must be compiled into the bundle, got %+v", compiled.Domains)
	}
	if blocked == 0 {
		t.Fatal("blocked rules must be compiled into the bundle")
	}
	if compiled.DefaultDomainAction != DefaultDomainActionBlock {
		t.Fatalf("default action = %q, want block", compiled.DefaultDomainAction)
	}
}

func TestCompileForDevice_AddsOverrideForUnlistedDomain(t *testing.T) {
	document := DefaultDocument()

	compiled := document.CompileForDevice(false, map[string]bool{"new.example.com": true})

	for _, domain := range compiled.Domains {
		if domain.Domain == "new.example.com" {
			if !domain.Allowed || !domain.IncludeSubdomains {
				t.Fatalf("override rule = %+v, want allowed with subdomains", domain)
			}
			return
		}
	}
	t.Fatal("an override for an unlisted domain must be added")
}

func TestEffectiveDomains_AppliesOverridesAndExemption(t *testing.T) {
	document := DefaultDocument()

	allowed := EffectiveDomains(document, false, map[string]bool{"whatsapp.com": true})
	found := false
	for _, domain := range allowed {
		if domain == "whatsapp.com" {
			found = true
		}
	}
	if !found {
		t.Fatal("the per-device override must allow whatsapp.com")
	}

	blocked := EffectiveDomains(document, false, map[string]bool{"github.com": false})
	for _, domain := range blocked {
		if domain == "github.com" {
			t.Fatal("the per-device override must block github.com")
		}
	}

	if domains := EffectiveDomains(document, true, map[string]bool{"whatsapp.com": true}); len(domains) != 0 {
		t.Fatalf("an exempt device must have no effective domains, got %v", domains)
	}
}
