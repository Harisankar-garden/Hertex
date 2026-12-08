package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssertionRoundTrip(t *testing.T) {
	signer := newTestSigner(t)
	token, err := signer.Sign(Assertion{
		OrgID:      testOrg,
		DeviceID:   testDevice,
		CertSerial: "ab12",
		CellID:     testCell,
		Route:      RouteDevice,
	})
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	verifier := newTestVerifier(t, signer)
	assertion, err := verifier.Verify(token)
	if err != nil {
		t.Fatalf("verify assertion: %v", err)
	}

	if assertion.OrgID != testOrg {
		t.Errorf("org_id = %q, want %q", assertion.OrgID, testOrg)
	}
	if assertion.DeviceID != testDevice {
		t.Errorf("device_id = %q, want %q", assertion.DeviceID, testDevice)
	}
	if assertion.CertSerial != "ab12" {
		t.Errorf("cert_serial = %q, want ab12", assertion.CertSerial)
	}
	if assertion.CellID != testCell {
		t.Errorf("cell_id = %q, want %q", assertion.CellID, testCell)
	}
	if assertion.Route != RouteDevice {
		t.Errorf("route = %q, want %q", assertion.Route, RouteDevice)
	}
	if assertion.Subject != "device:"+testDevice {
		t.Errorf("subject = %q, want device:%s", assertion.Subject, testDevice)
	}
	if assertion.Issuer != testAssertIssuer {
		t.Errorf("issuer = %q, want %q", assertion.Issuer, testAssertIssuer)
	}
	if assertion.Audience != testAssertAud {
		t.Errorf("audience = %q, want %q", assertion.Audience, testAssertAud)
	}
	if assertion.ExpiresAt != testNow.Add(time.Minute).Unix() {
		t.Errorf("exp = %d, want %d", assertion.ExpiresAt, testNow.Add(time.Minute).Unix())
	}
}

func TestAssertionRejectsTampering(t *testing.T) {
	signer := newTestSigner(t)
	token, err := signer.Sign(Assertion{OrgID: testOrg, DeviceID: testDevice, Route: RouteDevice})
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	claims["org_id"] = "99999999-9999-4999-8999-999999999999"
	tamperedPayload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal tampered payload: %v", err)
	}
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedPayload) + "." + parts[2]

	if _, err := newTestVerifier(t, signer).Verify(tampered); !errors.Is(err, ErrAssertionInvalid) {
		t.Fatalf("tampered assertion error = %v, want ErrAssertionInvalid", err)
	}
}

func TestAssertionRejectsExpired(t *testing.T) {
	signer := newTestSigner(t)
	token, err := signer.Sign(Assertion{
		OrgID:     testOrg,
		DeviceID:  testDevice,
		Route:     RouteDevice,
		ExpiresAt: testNow.Add(-time.Second).Unix(),
	})
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	if _, err := newTestVerifier(t, signer).Verify(token); !errors.Is(err, ErrAssertionExpired) {
		t.Fatalf("expired assertion error = %v, want ErrAssertionExpired", err)
	}
}

func TestAssertionRejectsAudienceAndIssuerMismatch(t *testing.T) {
	signer := newTestSigner(t)
	token, err := signer.Sign(Assertion{OrgID: testOrg, DeviceID: testDevice, Route: RouteDevice})
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	wrongAudience, err := NewVerifier(signer.PublicKey(), VerifierOptions{
		Issuer:   testAssertIssuer,
		Audience: "other-audience",
		Clock:    func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	if _, err := wrongAudience.Verify(token); !errors.Is(err, ErrAssertionAudience) {
		t.Fatalf("wrong audience error = %v, want ErrAssertionAudience", err)
	}

	wrongIssuer, err := NewVerifier(signer.PublicKey(), VerifierOptions{
		Issuer:   "other-issuer",
		Audience: testAssertAud,
		Clock:    func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	if _, err := wrongIssuer.Verify(token); !errors.Is(err, ErrAssertionIssuer) {
		t.Fatalf("wrong issuer error = %v, want ErrAssertionIssuer", err)
	}
}

func TestAssertionRejectsUnsupportedAlgorithm(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"org_id":"` + testOrg + `","route":"device","exp":` + "9999999999" + `}`))
	token := header + "." + payload + "."

	signer := newTestSigner(t)
	if _, err := newTestVerifier(t, signer).Verify(token); !errors.Is(err, ErrAssertionInvalid) {
		t.Fatalf("alg=none error = %v, want ErrAssertionInvalid", err)
	}
}

func TestSignerRequiresOrgAndRoute(t *testing.T) {
	signer := newTestSigner(t)
	if _, err := signer.Sign(Assertion{DeviceID: testDevice, Route: RouteDevice}); !errors.Is(err, ErrAssertionInvalid) {
		t.Fatalf("missing org error = %v, want ErrAssertionInvalid", err)
	}
	if _, err := signer.Sign(Assertion{OrgID: testOrg, DeviceID: testDevice}); !errors.Is(err, ErrAssertionInvalid) {
		t.Fatalf("missing route error = %v, want ErrAssertionInvalid", err)
	}
	if _, err := signer.Sign(Assertion{OrgID: testOrg, Route: RouteDevice}); !errors.Is(err, ErrAssertionInvalid) {
		t.Fatalf("missing device error = %v, want ErrAssertionInvalid", err)
	}
}

func TestSignerLoadOrCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "assertion.key")
	opts := SignerOptions{
		Issuer:   testAssertIssuer,
		Audience: testAssertAud,
		Clock:    func() time.Time { return testNow },
	}

	first, err := LoadOrCreateSigner(path, opts)
	if err != nil {
		t.Fatalf("load or create signer: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("key permissions = %o, want 600", got)
	}

	second, err := LoadOrCreateSigner(path, opts)
	if err != nil {
		t.Fatalf("reload signer: %v", err)
	}
	if !bytes.Equal(first.PublicKey(), second.PublicKey()) {
		t.Fatal("reloaded key differs from the generated key")
	}
}

func TestPublicKeyPEMRoundTrip(t *testing.T) {
	signer := newTestSigner(t)
	pemBytes, err := EncodePublicKeyPEM(signer.PublicKey())
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	publicKey, err := ParsePublicKeyPEM(pemBytes)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	if !bytes.Equal(publicKey, signer.PublicKey()) {
		t.Fatal("public key changed across PEM round-trip")
	}
}

func TestAssertionPrivateKeyPEMRoundTrip(t *testing.T) {
	signer := newTestSigner(t)
	pemBytes, err := EncodePrivateKeyPEM(signer.privateKey)
	if err != nil {
		t.Fatalf("encode private key: %v", err)
	}
	privateKey, err := ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	if !bytes.Equal(privateKey, signer.privateKey) {
		t.Fatal("private key changed across PEM round-trip")
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		t.Fatalf("private key length = %d", len(privateKey))
	}
}
