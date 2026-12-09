package pki

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreatePolicySigningKeyIsStable(t *testing.T) {
	dir := t.TempDir()
	const orgID = "11111111-1111-4111-8111-111111111111"

	first, err := LoadOrCreatePolicySigningKey(dir, orgID)
	if err != nil {
		t.Fatalf("create policy key: %v", err)
	}
	second, err := LoadOrCreatePolicySigningKey(dir, orgID)
	if err != nil {
		t.Fatalf("reload policy key: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("a second load returned a different key; the policy key must survive a restart")
	}

	path := filepath.Join(dir, "policy-"+orgID+".key")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key file mode = %o, want 0600", info.Mode().Perm())
	}

	// A fresh read (as another process would do) must parse to the same key.
	loaded, err := readPolicySigningKey(path)
	if err != nil {
		t.Fatalf("read key file: %v", err)
	}
	if !bytes.Equal(loaded, first) {
		t.Fatal("the persisted key does not match the returned key")
	}
}

func TestLoadOrCreatePolicySigningKeySeparatesOrganisations(t *testing.T) {
	dir := t.TempDir()

	a, err := LoadOrCreatePolicySigningKey(dir, "org-a")
	if err != nil {
		t.Fatalf("create key for org-a: %v", err)
	}
	b, err := LoadOrCreatePolicySigningKey(dir, "org-b")
	if err != nil {
		t.Fatalf("create key for org-b: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two organisations must not share a policy signing key")
	}
}

func TestLoadOrCreatePolicySigningKeyRejectsUnsafeOrgID(t *testing.T) {
	dir := t.TempDir()
	for _, orgID := range []string{"", "../escape", "a/b", `a\b`, "org with space"} {
		if _, err := LoadOrCreatePolicySigningKey(dir, orgID); err == nil {
			t.Fatalf("org id %q was accepted", orgID)
		}
	}
}

func TestLoadOrCreatePolicySigningKeyRequiresDirectory(t *testing.T) {
	if _, err := LoadOrCreatePolicySigningKey("", "org-a"); err == nil {
		t.Fatal("an empty key directory must be rejected")
	}
}

func TestPolicySigningPublicKeyPEMRoundTrips(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadOrCreatePolicySigningKey(dir, "org-a")
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	pubPEM, err := PolicySigningPublicKeyPEM(key)
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}

	block, _ := pem.Decode(pubPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("public key is not a PEM PUBLIC KEY block: %q", string(pubPEM))
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatal("public key is not Ed25519")
	}
	if !pub.Equal(key.Public()) {
		t.Fatal("the PEM public key does not match the private key")
	}
}
