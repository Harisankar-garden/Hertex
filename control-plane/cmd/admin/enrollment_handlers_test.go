package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"control-plane/internal/gateway"
)

func adminRequest(method, target string) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	assertion := &gateway.Assertion{
		OrgID:   adminTestOrg,
		Role:    string(gateway.RoleAdmin),
		Subject: "admin",
	}
	return request.WithContext(context.WithValue(request.Context(), assertionContextKey{}, assertion))
}

func decodeBody(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v (%s)", err, response.Body.String())
	}
	return body
}

func TestEnrollmentConfigReturnsPolicyKeyAndCA(t *testing.T) {
	keyDir := t.TempDir()
	caPath := filepath.Join(t.TempDir(), "control-plane-ca.pem")
	caPEM := selfSignedCertificatePEM(t)
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatalf("write CA: %v", err)
	}

	handler := enrollmentConfigHandler(handlerConfig{
		PolicyKeyDir:       keyDir,
		ControlPlaneCAFile: caPath,
	})

	first := httptest.NewRecorder()
	handler(first, adminRequest(http.MethodGet, "/v1/admin/enrollment-config"))
	if first.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", first.Code, first.Body.String())
	}
	body := decodeBody(t, first)
	publicKey, _ := body["policy_public_key"].(string)
	if !strings.Contains(publicKey, "BEGIN PUBLIC KEY") {
		t.Fatalf("policy_public_key is not a PEM public key: %q", publicKey)
	}
	if body["server_ca_pem"] != string(caPEM) {
		t.Fatal("server_ca_pem does not match the configured CA")
	}
	fingerprint, _ := body["server_ca_fingerprint"].(string)
	if len(fingerprint) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex characters", fingerprint)
	}

	// A second call must return the same key: the key is persisted, not
	// regenerated per request.
	second := httptest.NewRecorder()
	handler(second, adminRequest(http.MethodGet, "/v1/admin/enrollment-config"))
	if got := decodeBody(t, second)["policy_public_key"]; got != publicKey {
		t.Fatal("the policy public key changed between requests")
	}
}

func TestEnrollmentConfigWarnsWhenUnconfigured(t *testing.T) {
	handler := enrollmentConfigHandler(handlerConfig{})
	response := httptest.NewRecorder()
	handler(response, adminRequest(http.MethodGet, "/v1/admin/enrollment-config"))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}

	body := decodeBody(t, response)
	if body["policy_public_key"] != "" || body["server_ca_pem"] != "" {
		t.Fatal("unconfigured handler must not return key material")
	}
	warnings, _ := body["warnings"].([]any)
	if len(warnings) != 2 {
		t.Fatalf("warnings = %v, want two actionable warnings", warnings)
	}
}

func TestDownloadsHandlerServesNewestVersionedInstaller(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("installer-bytes")
	if err := os.WriteFile(filepath.Join(dir, "HertexAgentSetup-0.1.0-win-x64.exe"), payload, 0600); err != nil {
		t.Fatalf("write installer: %v", err)
	}

	handler := downloadsHandler(dir)
	response := httptest.NewRecorder()
	handler(response, httptest.NewRequest(http.MethodGet, "/downloads/HertexAgentSetup.exe", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	if response.Body.String() != string(payload) {
		t.Fatalf("body = %q", response.Body.String())
	}
	if got := response.Header().Get("Content-Disposition"); !strings.Contains(got, "HertexAgentSetup-0.1.0-win-x64.exe") {
		t.Fatalf("Content-Disposition = %q", got)
	}
}

func TestDownloadsHandlerRejectsUnknownAndMissingFiles(t *testing.T) {
	dir := t.TempDir()
	handler := downloadsHandler(dir)

	for _, target := range []string{
		"/downloads/HertexAgentSetup.exe", // exists nowhere
		"/downloads/secret.txt",
		"/downloads/../secret.exe",
	} {
		response := httptest.NewRecorder()
		handler(response, httptest.NewRequest(http.MethodGet, target, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", target, response.Code)
		}
	}

	if response := httptest.NewRecorder(); handler != nil {
		handler(response, httptest.NewRequest(http.MethodPost, "/downloads/HertexAgentSetup.exe", nil))
		if response.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST status = %d, want 405", response.Code)
		}
	}
}

func TestDownloadsHandlerDisabledWithoutDirectory(t *testing.T) {
	handler := downloadsHandler("")
	response := httptest.NewRecorder()
	handler(response, httptest.NewRequest(http.MethodGet, "/downloads/HertexAgentSetup.exe", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", response.Code)
	}
}

func TestFirstCertificateFingerprint(t *testing.T) {
	certPEM := selfSignedCertificatePEM(t)
	fingerprint, err := firstCertificateFingerprint(certPEM)
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	sum := sha256.Sum256(block.Bytes)
	if fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatal("fingerprint does not match the certificate DER")
	}

	if _, err := firstCertificateFingerprint([]byte("not a certificate")); err == nil {
		t.Fatal("a non-PEM bundle must be rejected")
	}
}

func selfSignedCertificatePEM(t *testing.T) []byte {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Hertex Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
