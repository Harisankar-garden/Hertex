package rules

import (
	"strings"
	"testing"
	"time"
)

func TestValidate_NormalisesApplicationSigning(t *testing.T) {
	document := &Document{
		DefaultDomainAction: DefaultDomainActionBlock,
		Applications: []Application{{
			ID:        "word",
			Allowed:   true,
			Publisher: "  Contoso Ltd  ",
			Product:   " Office ",
			FileName:  " WINWORD.EXE ",
			Hash:      " 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF ",
		}},
	}
	if err := document.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	application := document.Applications[0]
	if application.Publisher != "Contoso Ltd" {
		t.Fatalf("publisher = %q, want %q", application.Publisher, "Contoso Ltd")
	}
	if application.Product != "Office" {
		t.Fatalf("product = %q, want %q", application.Product, "Office")
	}
	if application.FileName != "WINWORD.EXE" {
		t.Fatalf("file name = %q, want %q", application.FileName, "WINWORD.EXE")
	}
	if application.Hash != strings.ToLower(application.Hash) {
		t.Fatalf("hash = %q, want lower-case hex", application.Hash)
	}
}

func TestValidate_RejectsInvalidHash(t *testing.T) {
	for _, hash := range []string{"abc", strings.Repeat("z", 64), strings.Repeat("a", 63)} {
		document := &Document{
			DefaultDomainAction: DefaultDomainActionBlock,
			Applications: []Application{{
				ID:      "app",
				Allowed: true,
				Hash:    hash,
			}},
		}
		if err := document.Validate(); err == nil {
			t.Fatalf("expected hash %q to be rejected", hash)
		}
	}
}

func TestValidate_RejectsSigningOnBlockedRule(t *testing.T) {
	// WDAC enforces an allow-list, so a blocked rule cannot carry a publisher
	// or a hash. Accepting one would create a rule the endpoint can never
	// enforce.
	document := &Document{
		DefaultDomainAction: DefaultDomainActionBlock,
		Applications: []Application{{
			ID:        "app",
			Allowed:   false,
			Publisher: "Contoso Ltd",
		}},
	}
	err := document.Validate()
	if err == nil {
		t.Fatal("expected a publisher on a blocked rule to be rejected")
	}
	if !strings.Contains(err.Error(), "app") {
		t.Fatalf("error %q should name the offending rule", err)
	}
}

func TestValidate_RejectsProductOrFileWithoutPublisher(t *testing.T) {
	for name, application := range map[string]Application{
		"product": {ID: "app", Allowed: true, Product: "Office"},
		"file":    {ID: "app", Allowed: true, FileName: "app.exe"},
	} {
		document := &Document{
			DefaultDomainAction: DefaultDomainActionBlock,
			Applications:        []Application{application},
		}
		if err := document.Validate(); err == nil {
			t.Fatalf("expected %s without a publisher to be rejected", name)
		}
	}
}

func TestCompileForDevice_CarriesSigningAttributesAndAuditMode(t *testing.T) {
	document := &Document{
		Revision:            4,
		DefaultDomainAction: DefaultDomainActionBlock,
		AuditOnly:           true,
		Applications: []Application{{
			ID:        "word",
			Allowed:   true,
			Publisher: "Contoso Ltd",
			Hash:      strings.Repeat("a", 64),
		}},
	}
	compiled := document.CompileForDevice(false, nil)
	if !compiled.AuditOnly {
		t.Fatal("audit mode must reach the agent")
	}
	if len(compiled.Applications) != 1 {
		t.Fatalf("expected one application rule, got %d", len(compiled.Applications))
	}
	application := compiled.Applications[0]
	if application.Publisher != "Contoso Ltd" {
		t.Fatalf("publisher = %q, want %q", application.Publisher, "Contoso Ltd")
	}
	if application.Hash != strings.Repeat("a", 64) {
		t.Fatalf("hash = %q, want the rule hash", application.Hash)
	}
}

func TestFromStored_RestoresAuditMode(t *testing.T) {
	document, err := FromStored(2, time.Time{}, DefaultDomainActionBlock, true, nil, nil, nil)
	if err != nil {
		t.Fatalf("from stored: %v", err)
	}
	if !document.AuditOnly {
		t.Fatal("audit mode must be restored from storage")
	}
}
