package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validManifest() *Manifest {
	return &Manifest{
		Version:        "1.4.2",
		DownloadURL:    "https://releases.example.test/agent-1.4.2.exe",
		SHA256:         strings.Repeat("a", 64),
		SizeBytes:      1024,
		ReleasedAtUnix: uint64(time.Now().Unix()),
		Mandatory:      false,
		Notes:          "Security fixes.",
	}
}

func TestLoadFileValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.json")
	body, err := json.Marshal(validManifest())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	manifest, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if manifest.Version != "1.4.2" || manifest.SizeBytes != 1024 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
}

func TestLoadFileMissing(t *testing.T) {
	_, err := LoadFile(filepath.Join(t.TempDir(), "missing.json"))
	if !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("error = %v, want ErrInvalidManifest", err)
	}
}

func TestManifestValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"bad version", func(m *Manifest) { m.Version = "1.2" }},
		{"empty version", func(m *Manifest) { m.Version = "" }},
		{"plain http public", func(m *Manifest) { m.DownloadURL = "http://releases.example.test/a.exe" }},
		{"unsupported scheme", func(m *Manifest) { m.DownloadURL = "ftp://releases.example.test/a.exe" }},
		{"credentials in url", func(m *Manifest) { m.DownloadURL = "https://user:pass@releases.example.test/a.exe" }},
		{"short sha", func(m *Manifest) { m.SHA256 = "abc" }},
		{"non-hex sha", func(m *Manifest) { m.SHA256 = strings.Repeat("z", 64) }},
		{"zero size", func(m *Manifest) { m.SizeBytes = 0 }},
		{"oversize", func(m *Manifest) { m.SizeBytes = maxDownloadSize + 1 }},
		{"missing release time", func(m *Manifest) { m.ReleasedAtUnix = 0 }},
		{"oversize notes", func(m *Manifest) { m.Notes = strings.Repeat("x", maxNotesBytes+1) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := validManifest()
			test.mutate(manifest)
			if err := manifest.Validate(); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("error = %v, want ErrInvalidManifest", err)
			}
		})
	}

	// Loopback HTTP and uppercase hashes are accepted; the hash is normalised.
	loopback := validManifest()
	loopback.DownloadURL = "http://127.0.0.1:8080/agent.exe"
	loopback.SHA256 = strings.Repeat("A", 64)
	if err := loopback.Validate(); err != nil {
		t.Fatalf("loopback manifest: %v", err)
	}
	if loopback.SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("sha256 = %q, want lowercase", loopback.SHA256)
	}
}

type fakeSigner struct {
	org     string
	payload []byte
	sign    func([]byte) []byte
	err     error
}

func (f *fakeSigner) SignPolicy(_ context.Context, orgID string, payload []byte) ([]byte, error) {
	f.org, f.payload = orgID, append([]byte(nil), payload...)
	if f.err != nil {
		return nil, f.err
	}
	return f.sign(payload), nil
}

func TestSignedManifestSignsCanonicalDocument(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer := &fakeSigner{sign: func(payload []byte) []byte {
		return ed25519.Sign(privateKey, payload)
	}}
	service := NewService(signer, validManifest())

	signed, err := service.SignedManifest(context.Background(), "11111111-1111-1111-1111-111111111111")
	if err != nil {
		t.Fatalf("SignedManifest: %v", err)
	}
	if signer.org != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("signer org = %q", signer.org)
	}
	if !ed25519.Verify(publicKey, signed.Payload, signed.Signature) {
		t.Fatal("signature does not verify over the payload")
	}
	if signed.SigningKeyID != "policy-signing-11111111-1111-1111-1111-111111111111" {
		t.Fatalf("signing key id = %q", signed.SigningKeyID)
	}

	var document Document
	if err := json.Unmarshal(signed.Payload, &document); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if document.OrgID != signer.org || document.Version != "1.4.2" ||
		document.DownloadURL != validManifest().DownloadURL ||
		document.SHA256 != validManifest().SHA256 {
		t.Fatalf("unexpected document: %+v", document)
	}
}

func TestSignedManifestDeterministic(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	signer := &fakeSigner{sign: func(payload []byte) []byte {
		return ed25519.Sign(privateKey, payload)
	}}
	service := NewService(signer, validManifest())
	ctx := context.Background()

	first, err := service.SignedManifest(ctx, "org-1")
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	second, err := service.SignedManifest(ctx, "org-1")
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if string(first.Payload) != string(second.Payload) {
		t.Fatal("manifest payload is not deterministic")
	}
	if string(first.Signature) != string(second.Signature) {
		t.Fatal("manifest signature is not deterministic")
	}
}

func TestSignedManifestDisabled(t *testing.T) {
	service := NewService(&fakeSigner{sign: func([]byte) []byte { return make([]byte, ed25519.SignatureSize) }}, nil)
	if _, err := service.SignedManifest(context.Background(), "org-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}

	var nilService *Service
	if _, err := nilService.SignedManifest(context.Background(), "org-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nil service error = %v, want ErrNotFound", err)
	}
}

func TestSignedManifestMissingOrgOrSigner(t *testing.T) {
	service := NewService(&fakeSigner{sign: func([]byte) []byte { return nil }}, validManifest())
	if _, err := service.SignedManifest(context.Background(), " "); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("missing org error = %v, want ErrInvalidManifest", err)
	}

	service = NewService(nil, validManifest())
	if _, err := service.SignedManifest(context.Background(), "org-1"); err == nil {
		t.Fatal("expected an error without a signer")
	}
}

func TestSignedManifestPropagatesSignerFailure(t *testing.T) {
	signer := &fakeSigner{err: errors.New("hsm unavailable")}
	service := NewService(signer, validManifest())
	if _, err := service.SignedManifest(context.Background(), "org-1"); err == nil ||
		!strings.Contains(err.Error(), "hsm unavailable") {
		t.Fatalf("error = %v, want signer failure", err)
	}
}
