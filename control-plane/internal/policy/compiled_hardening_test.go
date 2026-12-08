package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"control-plane/internal/db"
	"control-plane/internal/rules"
)

// These tests pin the delivery contract for the compiled editable-rules bundle
// (Phase 6.2): the same inputs must produce byte-identical payloads, the epoch
// must track the monotonic rule revision, and per-device overrides must be the
// only difference between two endpoints in the same org.

func compiledFixture(t *testing.T) (*Service, *fakeStore, *fakeSigner) {
	t.Helper()
	svc, store, signer := newTestService(t)
	document := rules.DefaultDocument()
	document.Revision = 3
	storeRules(t, store.tx, "global", document)
	store.tx.revision = 3
	store.tx.devices["laptop-1"] = &db.Device{DeviceID: "laptop-1"}
	store.tx.devices["laptop-2"] = &db.Device{DeviceID: "laptop-2"}
	store.tx.devicePolicies["laptop-1"] = &db.DevicePolicyOverride{
		DeviceID:        "laptop-1",
		DomainOverrides: map[string]bool{"whatsapp.com": true},
	}
	return svc, store, signer
}

func TestCompiledForDevice_IsDeterministic(t *testing.T) {
	svc, _, signer := compiledFixture(t)
	ctx := context.Background()

	first, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("first compile: %v", err)
	}
	second, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("second compile: %v", err)
	}

	if !bytes.Equal(first.Payload, second.Payload) {
		t.Fatal("compiled payloads differ for identical inputs")
	}
	if !bytes.Equal(first.Signature, second.Signature) {
		t.Fatal("signatures differ for identical inputs (Ed25519 must be deterministic)")
	}
	if first.VersionEpoch != second.VersionEpoch {
		t.Fatalf("epoch drifted: %d != %d", first.VersionEpoch, second.VersionEpoch)
	}
	if err := signer.VerifyPolicySignature(ctx, testOrg, first.Payload, first.Signature); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestCompiledForDevice_EpochTracksRevision(t *testing.T) {
	svc, store, signer := compiledFixture(t)
	ctx := context.Background()

	cases := []struct {
		revision uint64
		epoch    uint64
	}{
		{revision: 0, epoch: 1}, // nothing edited yet still delivers a starter document
		{revision: 3, epoch: 4},
		{revision: 9, epoch: 10},
	}
	for _, test := range cases {
		store.tx.revision = test.revision
		bundle, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
		if err != nil {
			t.Fatalf("revision %d: %v", test.revision, err)
		}
		if bundle.VersionEpoch != test.epoch {
			t.Fatalf("revision %d: epoch = %d, want %d", test.revision, bundle.VersionEpoch, test.epoch)
		}
		if err := signer.VerifyPolicySignature(ctx, testOrg, bundle.Payload, bundle.Signature); err != nil {
			t.Fatalf("revision %d: signature: %v", test.revision, err)
		}
	}
}

func TestCompiledForDevice_RevisionBumpReDelivers(t *testing.T) {
	svc, store, _ := compiledFixture(t)
	ctx := context.Background()

	before, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("before: %v", err)
	}

	// Simulate an admin editing the rule set: the stored document revision and
	// the org's monotonic revision both advance.
	document := rules.DefaultDocument()
	document.Revision = 4
	storeRules(t, store.tx, "global", document)
	store.tx.revision = 4

	after, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("after: %v", err)
	}

	if after.VersionEpoch != before.VersionEpoch+1 {
		t.Fatalf("epoch did not advance: %d -> %d", before.VersionEpoch, after.VersionEpoch)
	}
	if bytes.Equal(before.Payload, after.Payload) {
		t.Fatal("a revision bump must produce a new payload so agents re-apply")
	}
}

func TestCompiledForDevice_SignatureRejectsTampering(t *testing.T) {
	svc, _, signer := compiledFixture(t)
	ctx := context.Background()

	bundle, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	tampered := append([]byte(nil), bundle.Payload...)
	// Flip a byte in the signed document; the signature must no longer verify.
	tampered[len(tampered)/2] ^= 0x01
	if err := signer.VerifyPolicySignature(ctx, testOrg, tampered, bundle.Signature); err == nil {
		t.Fatal("tampered payload verified against the original signature")
	}

	// A signature from one device must not verify another device's payload.
	other, err := svc.CompiledForDevice(ctx, testOrg, "laptop-2")
	if err != nil {
		t.Fatalf("compile laptop-2: %v", err)
	}
	if bytes.Equal(other.Payload, bundle.Payload) {
		t.Fatal("per-device overrides must change the compiled payload")
	}
	if err := signer.VerifyPolicySignature(ctx, testOrg, other.Payload, bundle.Signature); err == nil {
		t.Fatal("one device's signature verified another device's payload")
	}
}

func TestCompiledForDevice_DefaultsWhenNoRuleSetStored(t *testing.T) {
	svc, store, signer := newTestService(t)
	ctx := context.Background()
	store.tx.devices["laptop-1"] = &db.Device{DeviceID: "laptop-1"}

	bundle, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("CompiledForDevice: %v", err)
	}
	if bundle.VersionEpoch != 1 {
		t.Fatalf("epoch = %d, want 1 for an unedited org", bundle.VersionEpoch)
	}
	if err := signer.VerifyPolicySignature(ctx, testOrg, bundle.Payload, bundle.Signature); err != nil {
		t.Fatalf("signature: %v", err)
	}

	compiled := decodeCompiledRules(t, bundle)
	if compiled.DefaultDomainAction != rules.DefaultDomainActionBlock {
		t.Fatalf("default action = %q, want block", compiled.DefaultDomainAction)
	}
	if len(compiled.Domains) == 0 {
		t.Fatal("the starter document must reach a device before any edits")
	}
	if len(compiled.Applications) == 0 || len(compiled.ExternalDevices) == 0 {
		t.Fatal("the starter document must include application and device rules")
	}
}

func TestCompiledForDevice_OverrideValuesAreBounded(t *testing.T) {
	svc, store, _ := compiledFixture(t)
	ctx := context.Background()

	// An override with an invalid domain is ignored, not fatal, and does not
	// leak into the signed bundle.
	store.tx.devicePolicies["laptop-1"].DomainOverrides = map[string]bool{
		"not a domain": true,
	}

	bundle, err := svc.CompiledForDevice(ctx, testOrg, "laptop-1")
	if err != nil {
		t.Fatalf("CompiledForDevice: %v", err)
	}
	compiled := decodeCompiledRules(t, bundle)
	for _, domain := range compiled.Domains {
		if domain.Domain == "not a domain" {
			t.Fatalf("invalid override reached the bundle: %+v", domain)
		}
	}
}

func TestCompileForDevice_DeterministicAcrossOverrideOrder(t *testing.T) {
	document := rules.DefaultDocument()
	document.Revision = 5

	overrides := map[string]bool{
		"whatsapp.com":    true,
		"github.com":      false,
		"example.com":     true,
		"another.test":    false,
		"sub.example.com": true,
	}

	first := document.CompileForDevice(false, overrides)
	second := document.CompileForDevice(false, overrides)

	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal first: %v", err)
	}
	secondJSON, err := json.Marshal(second)
	if err != nil {
		t.Fatalf("marshal second: %v", err)
	}
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("override iteration order leaked into the compiled rules")
	}

	// Domains are sorted so the agent sees a stable document.
	for index := 1; index < len(first.Domains); index++ {
		if first.Domains[index-1].Domain > first.Domains[index].Domain {
			t.Fatalf("domains not sorted at %d: %q > %q",
				index, first.Domains[index-1].Domain, first.Domains[index].Domain)
		}
	}
}
