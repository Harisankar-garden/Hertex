// Package pki provides unit tests for the PKI interface using the mock software HSM.
package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMockSoftwareHSM_Initialize(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
		PolicySigning: &PolicySigningConfig{
			KeyIDTemplate: "policy-signing-{org_id}",
		},
	}

	ctx := context.Background()
	err := hsm.Initialize(ctx, config)
	if err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	if !hsm.initialized {
		t.Error("HSM not marked as initialized")
	}

	// Check root CA files exist
	rootCertPath := filepath.Join(tmpDir, "root-ca.crt")
	rootKeyPath := filepath.Join(tmpDir, "root-ca.key")
	if _, err := os.Stat(rootCertPath); os.IsNotExist(err) {
		t.Error("Root CA certificate not created")
	}
	if _, err := os.Stat(rootKeyPath); os.IsNotExist(err) {
		t.Error("Root CA key not created")
	}
}

func TestMockSoftwareHSM_IssueDeviceCertificate(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
	}

	ctx := context.Background()
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	// Generate a CSR for a device
	devicePriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Generate device key failed: %v", err)
	}

	csrTemplate := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "device-123",
		},
		DNSNames: []string{"device-123.example.com"},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, devicePriv)
	if err != nil {
		t.Fatalf("Create CSR failed: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("Parse CSR failed: %v", err)
	}

	req := &CertificateRequest{
		Profile:        ProfileDeviceMTLS,
		OrganisationID: "org-001",
		DeviceID:       "device-123",
		CSR:            csr,
		KeyAlgorithm:   KeyAlgorithmECDSAP256,
		TTL:            7 * 24 * time.Hour,
	}

	cert, err := hsm.IssueCertificate(ctx, req)
	if err != nil {
		t.Fatalf("IssueCertificate failed: %v", err)
	}

	if cert == nil {
		t.Fatal("Certificate is nil")
	}
	if cert.Certificate == nil {
		t.Fatal("Certificate.Certificate is nil")
	}
	if cert.Profile != ProfileDeviceMTLS {
		t.Errorf("Expected profile %s, got %s", ProfileDeviceMTLS, cert.Profile)
	}
	if cert.Certificate.Subject.CommonName != "device-123" {
		t.Errorf("Expected CN=device-123, got %s", cert.Certificate.Subject.CommonName)
	}
	if cert.PrivateKeyPEM != nil {
		t.Error("Device private key should not be returned (TPM-bound)")
	}

	// Verify certificate chain
	intermediate, err := hsm.GetCACertificate(ctx, ProfileOrgIntermediateCA)
	if err != nil {
		t.Fatalf("Get intermediate CA failed: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(intermediate)
	opts := x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Certificate.Verify(opts); err != nil {
		t.Errorf("Certificate chain verification failed: %v", err)
	}
}

func TestMockSoftwareHSM_PolicySigning(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		PolicySigning: &PolicySigningConfig{
			KeyIDTemplate: "policy-signing-{org_id}",
		},
	}

	ctx := context.Background()
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	orgID := "org-001"
	payload := []byte("test policy payload v1")

	// Sign policy
	sig, err := hsm.SignPolicy(ctx, orgID, payload)
	if err != nil {
		t.Fatalf("SignPolicy failed: %v", err)
	}
	if len(sig) != 64 {
		t.Errorf("Expected Ed25519 signature length 64, got %d", len(sig))
	}

	// Verify signature
	err = hsm.VerifyPolicySignature(ctx, orgID, payload, sig)
	if err != nil {
		t.Fatalf("VerifyPolicySignature failed: %v", err)
	}

	// Verify wrong payload fails
	wrongPayload := []byte("different payload")
	err = hsm.VerifyPolicySignature(ctx, orgID, wrongPayload, sig)
	if err == nil {
		t.Error("VerifyPolicySignature should fail for wrong payload")
	}

	// Get public key
	pubKey, err := hsm.GetPolicySigningPublicKey(ctx, orgID)
	if err != nil {
		t.Fatalf("GetPolicySigningPublicKey failed: %v", err)
	}
	if len(pubKey) != 32 {
		t.Errorf("Expected Ed25519 public key length 32, got %d", len(pubKey))
	}
}

func TestMockSoftwareHSM_CertificateRevocation(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
	}

	ctx := context.Background()
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	// Issue a certificate
	req := &CertificateRequest{
		Profile:        ProfileDeviceMTLS,
		Subject:        "device-456",
		OrganisationID: "org-001",
		DeviceID:       "device-456",
		KeyAlgorithm:   KeyAlgorithmECDSAP256,
		TTL:            7 * 24 * time.Hour,
	}

	cert, err := hsm.IssueCertificate(ctx, req)
	if err != nil {
		t.Fatalf("IssueCertificate failed: %v", err)
	}

	// Revoke it
	err = hsm.RevokeCertificate(ctx, cert.SerialNumber, RevocationReasonKeyCompromise)
	if err != nil {
		t.Fatalf("RevokeCertificate failed: %v", err)
	}

	// Generate CRL
	crlDER, err := hsm.GenerateCRL(ctx, ProfileOrgIntermediateCA)
	if err != nil {
		t.Fatalf("GenerateCRL failed: %v", err)
	}

	crl, err := x509.ParseCRL(crlDER)
	if err != nil {
		t.Fatalf("ParseCRL failed: %v", err)
	}

	// Check revoked cert is in CRL
	found := false
	for _, rc := range crl.TBSCertList.RevokedCertificates {
		if rc.SerialNumber.Cmp(cert.Certificate.SerialNumber) == 0 {
			found = true
			break
		}
	}
	if !found {
		t.Error("Revoked certificate not found in CRL")
	}
}

func TestMockSoftwareHSM_RenewCertificate(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
	}

	ctx := context.Background()
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	// Issue initial cert
	req := &CertificateRequest{
		Profile:        ProfileDeviceMTLS,
		Subject:        "device-789",
		OrganisationID: "org-001",
		DeviceID:       "device-789",
		KeyAlgorithm:   KeyAlgorithmECDSAP256,
		TTL:            24 * time.Hour,
	}

	cert, err := hsm.IssueCertificate(ctx, req)
	if err != nil {
		t.Fatalf("IssueCertificate failed: %v", err)
	}

	originalExpiry := cert.ExpiresAt

	// Renew for 7 days
	renewed, err := hsm.RenewCertificate(ctx, cert.SerialNumber, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("RenewCertificate failed: %v", err)
	}

	if renewed.ExpiresAt.Before(originalExpiry) {
		t.Error("Renewed certificate should have later expiry")
	}
	if renewed.SerialNumber == cert.SerialNumber {
		t.Error("Renewed certificate should have new serial number")
	}
	if renewed.Certificate.Subject.CommonName != cert.Certificate.Subject.CommonName {
		t.Error("Renewed certificate should preserve subject")
	}
}

func TestMockSoftwareHSM_HealthCheck(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
	}

	ctx := context.Background()

	// Before initialization
	err := hsm.HealthCheck(ctx)
	if err == nil {
		t.Error("HealthCheck should fail before initialization")
	}

	// After initialization
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	err = hsm.HealthCheck(ctx)
	if err != nil {
		t.Errorf("HealthCheck failed after initialization: %v", err)
	}
}

func TestMockSoftwareHSM_GetCertificate(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
	}

	ctx := context.Background()
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	req := &CertificateRequest{
		Profile:        ProfileDeviceMTLS,
		Subject:        "device-test",
		OrganisationID: "org-001",
		DeviceID:       "device-test",
		KeyAlgorithm:   KeyAlgorithmECDSAP256,
		TTL:            24 * time.Hour,
	}

	cert, err := hsm.IssueCertificate(ctx, req)
	if err != nil {
		t.Fatalf("IssueCertificate failed: %v", err)
	}

	// Retrieve by serial
	retrieved, err := hsm.GetCertificate(ctx, cert.SerialNumber)
	if err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}

	if retrieved.SerialNumber.Cmp(cert.Certificate.SerialNumber) != 0 {
		t.Error("Retrieved certificate serial number mismatch")
	}
	if retrieved.Subject.CommonName != cert.Certificate.Subject.CommonName {
		t.Error("Retrieved certificate subject mismatch")
	}

	// Non-existent serial
	_, err = hsm.GetCertificate(ctx, "999999")
	if err == nil {
		t.Error("GetCertificate should fail for non-existent serial")
	}
}

// Test certificate profile constants
func TestCertificateProfileConstants(t *testing.T) {
	if ProfileRootCA != "root-ca" {
		t.Errorf("ProfileRootCA = %q, want %q", ProfileRootCA, "root-ca")
	}
	if ProfileOrgIntermediateCA != "org-intermediate-ca" {
		t.Errorf("ProfileOrgIntermediateCA = %q, want %q", ProfileOrgIntermediateCA, "org-intermediate-ca")
	}
	if ProfileDeviceMTLS != "device-mtls" {
		t.Errorf("ProfileDeviceMTLS = %q, want %q", ProfileDeviceMTLS, "device-mtls")
	}
	if ProfilePolicySigning != "policy-signing" {
		t.Errorf("ProfilePolicySigning = %q, want %q", ProfilePolicySigning, "policy-signing")
	}
}

// Test PEM encoding/decoding roundtrip
func TestPEMRoundtrip(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)

	config := &PKIConfig{
		Backend: "software",
		SoftwareHSM: &SoftwareHSMConfig{
			KeyDir: tmpDir,
		},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
	}

	ctx := context.Background()
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	// Get root CA cert PEM
	rootCert := hsm.rootCA.CertificatePEM
	block, _ := pem.Decode(rootCert)
	if block == nil {
		t.Fatal("Failed to decode root CA PEM")
	}
	if block.Type != "CERTIFICATE" {
		t.Errorf("Expected CERTIFICATE block, got %s", block.Type)
	}

	// Verify we can parse it back
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}
	if parsed.Subject.CommonName != "Test Root CA" {
		t.Errorf("Subject mismatch: %s", parsed.Subject.CommonName)
	}
}

func TestMockSoftwareHSM_DeviceCertificateIdentityIsServerControlled(t *testing.T) {
	tmpDir := t.TempDir()
	hsm := NewMockSoftwareHSM(tmpDir)
	config := &PKIConfig{
		Backend:     "software",
		SoftwareHSM: &SoftwareHSMConfig{KeyDir: tmpDir},
		RootCA: &RootCAConfig{
			Subject:       "Test Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
	}
	ctx := context.Background()
	if err := hsm.Initialize(ctx, config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   "device-attacker",
			Organization: []string{"evil-org"},
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest failed: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("ParseCertificateRequest failed: %v", err)
	}

	const orgID = "11111111-1111-1111-1111-111111111111"
	const deviceID = "laptop-1"
	issued, err := hsm.IssueCertificate(ctx, &CertificateRequest{
		Profile:        ProfileDeviceMTLS,
		OrganisationID: orgID,
		DeviceID:       deviceID,
		Subject:        "device-" + deviceID,
		CSR:            csr,
		TTL:            time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueCertificate failed: %v", err)
	}

	cert := issued.Certificate
	if cert.Subject.CommonName != "device-laptop-1" {
		t.Errorf("server must override CSR CN, got %q", cert.Subject.CommonName)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != orgID {
		t.Errorf("server must override CSR Organization, got %v", cert.Subject.Organization)
	}

	var sawOrg, sawDevice bool
	for _, uri := range cert.URIs {
		switch uri.Scheme {
		case "org":
			sawOrg = uri.Opaque == orgID
		case "device":
			sawDevice = uri.Opaque == deviceID
		}
	}
	if !sawOrg || !sawDevice {
		t.Errorf("expected org:/device: URI SANs, got %v", cert.URIs)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("device certificate must be client-auth only, got %v", cert.ExtKeyUsage)
	}
}

// ---------------------------------------------------------------------------
// CHUNK-0.3 certification-profile audit tests
// ---------------------------------------------------------------------------

const (
	testOrgA = "11111111-1111-1111-1111-111111111111"
	testOrgB = "22222222-2222-2222-2222-222222222222"
)

func defaultTestPKIConfig(keyDir string) *PKIConfig {
	return &PKIConfig{
		Backend:     "software",
		SoftwareHSM: &SoftwareHSMConfig{KeyDir: keyDir},
		RootCA: &RootCAConfig{
			Subject:       "Platform Offline Root CA",
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
		PolicySigning: &PolicySigningConfig{
			KeyIDTemplate: "policy-signing-{org_id}",
		},
	}
}

func newInitializedTestHSM(t *testing.T, config *PKIConfig) *MockSoftwareHSM {
	t.Helper()
	if config.SoftwareHSM == nil {
		config.SoftwareHSM = &SoftwareHSMConfig{KeyDir: t.TempDir()}
	}
	hsm := NewMockSoftwareHSM(config.SoftwareHSM.KeyDir)
	if err := hsm.Initialize(context.Background(), config); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	return hsm
}

func newDefaultTestHSM(t *testing.T) *MockSoftwareHSM {
	t.Helper()
	return newInitializedTestHSM(t, defaultTestPKIConfig(t.TempDir()))
}

func mustIssueDeviceCertificate(t *testing.T, hsm *MockSoftwareHSM, req *CertificateRequest) *IssuedCertificate {
	t.Helper()
	if req.Profile == "" {
		req.Profile = ProfileDeviceMTLS
	}
	if req.KeyAlgorithm == "" {
		req.KeyAlgorithm = KeyAlgorithmECDSAP256
	}
	issued, err := hsm.IssueCertificate(context.Background(), req)
	if err != nil {
		t.Fatalf("IssueCertificate failed: %v", err)
	}
	if issued == nil || issued.Certificate == nil {
		t.Fatal("IssueCertificate returned an incomplete certificate")
	}
	return issued
}

func mustIssueSimpleDeviceCertificate(t *testing.T, hsm *MockSoftwareHSM, orgID, deviceID string, ttl time.Duration) *IssuedCertificate {
	t.Helper()
	return mustIssueDeviceCertificate(t, hsm, &CertificateRequest{
		Profile:        ProfileDeviceMTLS,
		Subject:        "device-" + deviceID,
		OrganisationID: orgID,
		DeviceID:       deviceID,
		KeyAlgorithm:   KeyAlgorithmECDSAP256,
		TTL:            ttl,
	})
}

func newTestSigner(t *testing.T, alg KeyAlgorithm) crypto.Signer {
	t.Helper()
	switch alg {
	case KeyAlgorithmECDSAP256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(%s) failed: %v", alg, err)
		}
		return key
	case KeyAlgorithmECDSAP384:
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(%s) failed: %v", alg, err)
		}
		return key
	case KeyAlgorithmEd25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(%s) failed: %v", alg, err)
		}
		return key
	default:
		t.Fatalf("unsupported test key algorithm %s", alg)
		return nil
	}
}

func mustCreateCSR(t *testing.T, key crypto.Signer, template *x509.CertificateRequest) *x509.CertificateRequest {
	t.Helper()
	if template == nil {
		template = &x509.CertificateRequest{}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest failed: %v", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("ParseCertificateRequest failed: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR self-signature invalid: %v", err)
	}
	return csr
}

func certificatePool(certs ...*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool
}

func assertPublicKeyMatches(t *testing.T, want, got interface{}) {
	t.Helper()
	wantDER, err := x509.MarshalPKIXPublicKey(want)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey(want) failed: %v", err)
	}
	gotDER, err := x509.MarshalPKIXPublicKey(got)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey(got) failed: %v", err)
	}
	if !bytes.Equal(wantDER, gotDER) {
		t.Error("certificate public key does not match the expected key")
	}
}

func assertValidityAround(t *testing.T, cert *x509.Certificate, want, tolerance time.Duration) {
	t.Helper()
	got := cert.NotAfter.Sub(cert.NotBefore)
	if diff := got - want; diff < -tolerance || diff > tolerance {
		t.Errorf("certificate validity = %s, want %s (±%s)", got, want, tolerance)
	}
	if !cert.NotAfter.After(time.Now()) {
		t.Errorf("certificate already expired: NotAfter = %s", cert.NotAfter)
	}
	if cert.NotBefore.After(time.Now().Add(time.Second)) {
		t.Errorf("certificate NotBefore = %s is in the future", cert.NotBefore)
	}
}

func assertValidityYears(t *testing.T, cert *x509.Certificate, years int) {
	t.Helper()
	min := time.Duration(years) * 365 * 24 * time.Hour
	max := min + 4*24*time.Hour
	got := cert.NotAfter.Sub(cert.NotBefore)
	if got < min || got > max {
		t.Errorf("certificate validity = %s, want ~%d years ([%s, %s])", got, years, min, max)
	}
}

func uriSANValues(cert *x509.Certificate, scheme string) []string {
	var values []string
	for _, uri := range cert.URIs {
		if uri.Scheme != scheme {
			continue
		}
		value := uri.Opaque
		if value == "" {
			value = uri.Host
		}
		values = append(values, value)
	}
	return values
}

// assertSingleURISAN verifies the server-controlled identity SAN is present
// exactly once. Duplicates would let a CSR-supplied value shadow the
// server-assigned identity in mTLS identity extraction.
func assertSingleURISAN(t *testing.T, cert *x509.Certificate, scheme, want string) {
	t.Helper()
	values := uriSANValues(cert, scheme)
	if len(values) != 1 || values[0] != want {
		t.Errorf("%s URI SANs = %v, want exactly [%s]", scheme, values, want)
	}
}

func TestRootCAProfile(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		alg  KeyAlgorithm
	}{
		{"ecdsa-p256", KeyAlgorithmECDSAP256},
		{"ecdsa-p384", KeyAlgorithmECDSAP384},
		{"rsa-2048", KeyAlgorithmRSA2048},
		{"rsa-3072", KeyAlgorithmRSA3072},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			hsm := newInitializedTestHSM(t, &PKIConfig{
				Backend:     "software",
				SoftwareHSM: &SoftwareHSMConfig{KeyDir: dir},
				RootCA: &RootCAConfig{
					Subject:       "Platform Offline Root CA",
					KeyAlgorithm:  tc.alg,
					ValidityYears: 10,
				},
			})

			root, err := hsm.GetCACertificate(ctx, ProfileRootCA)
			if err != nil {
				t.Fatalf("GetCACertificate(root) failed: %v", err)
			}
			if !root.IsCA {
				t.Error("root CA must set IsCA (basicConstraints cA=TRUE)")
			}
			if !root.BasicConstraintsValid {
				t.Error("root CA must set BasicConstraintsValid")
			}
			if root.KeyUsage&x509.KeyUsageCertSign == 0 {
				t.Error("root CA KeyUsage must include CertSign")
			}
			if root.KeyUsage&x509.KeyUsageCRLSign == 0 {
				t.Error("root CA KeyUsage must include CRLSign")
			}
			assertValidityYears(t, root, 10)

			if root.Issuer.String() != root.Subject.String() {
				t.Errorf("root CA must be self-signed: issuer=%q subject=%q", root.Issuer.String(), root.Subject.String())
			}
			if err := root.CheckSignatureFrom(root); err != nil {
				t.Errorf("root CA self-signature invalid: %v", err)
			}

			issued := hsm.rootCA
			if issued.Profile != ProfileRootCA {
				t.Errorf("root CA profile = %q, want %q", issued.Profile, ProfileRootCA)
			}
			if issued.SerialNumber != root.SerialNumber.String() {
				t.Errorf("root serial = %q, certificate serial = %q", issued.SerialNumber, root.SerialNumber.String())
			}
			if !issued.ExpiresAt.Equal(root.NotAfter) {
				t.Errorf("root ExpiresAt = %s, certificate NotAfter = %s", issued.ExpiresAt, root.NotAfter)
			}
			if len(issued.PrivateKeyPEM) == 0 {
				t.Fatal("mock root CA must expose a private key PEM")
			}
			keyBlock, _ := pem.Decode(issued.PrivateKeyPEM)
			if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
				t.Fatalf("root private key PEM is not a PRIVATE KEY block: %#v", keyBlock)
			}
			priv, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
			if err != nil {
				t.Fatalf("ParsePKCS8PrivateKey(root) failed: %v", err)
			}
			signer, ok := priv.(crypto.Signer)
			if !ok {
				t.Fatalf("root private key does not implement crypto.Signer: %T", priv)
			}
			assertPublicKeyMatches(t, root.PublicKey, signer.Public())

			certBlock, _ := pem.Decode(issued.CertificatePEM)
			if certBlock == nil || certBlock.Type != "CERTIFICATE" {
				t.Fatalf("root certificate PEM is not a CERTIFICATE block: %#v", certBlock)
			}
			parsed, err := x509.ParseCertificate(certBlock.Bytes)
			if err != nil {
				t.Fatalf("ParseCertificate(root PEM) failed: %v", err)
			}
			if !bytes.Equal(parsed.Raw, root.Raw) {
				t.Error("root certificate PEM does not round-trip to the issued certificate")
			}

			diskKey, err := os.ReadFile(filepath.Join(dir, "root-ca.key"))
			if err != nil {
				t.Fatalf("read root-ca.key failed: %v", err)
			}
			if !bytes.Equal(diskKey, issued.PrivateKeyPEM) {
				t.Error("on-disk root key does not match the returned private key PEM")
			}
		})
	}
}

func TestOrgIntermediateCAProfile(t *testing.T) {
	ctx := context.Background()

	t.Run("constraints-and-issuer", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		root, err := hsm.GetCACertificate(ctx, ProfileRootCA)
		if err != nil {
			t.Fatalf("GetCACertificate(root) failed: %v", err)
		}

		// First issuance for the org triggers intermediate CA creation.
		device := mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, "laptop-a", 7*24*time.Hour)

		ca, ok := hsm.intermediates[testOrgA]
		if !ok {
			t.Fatalf("no intermediate CA created for org %s", testOrgA)
		}
		cert := ca.Certificate
		if ca.Profile != ProfileOrgIntermediateCA {
			t.Errorf("intermediate profile = %q, want %q", ca.Profile, ProfileOrgIntermediateCA)
		}
		if !cert.IsCA {
			t.Error("intermediate CA must set IsCA")
		}
		if !cert.BasicConstraintsValid {
			t.Error("intermediate CA must set BasicConstraintsValid")
		}
		if cert.MaxPathLen != 0 {
			t.Errorf("intermediate MaxPathLen = %d, want 0", cert.MaxPathLen)
		}
		if !cert.MaxPathLenZero {
			t.Error("intermediate MaxPathLenZero must be set so pathLenConstraint=0 is encoded")
		}
		if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			t.Error("intermediate CA KeyUsage must include CertSign")
		}
		if cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
			t.Error("intermediate CA KeyUsage must include CRLSign")
		}
		assertValidityYears(t, cert, 5)

		if cert.Issuer.String() != root.Subject.String() {
			t.Errorf("intermediate issuer = %q, want root subject %q", cert.Issuer.String(), root.Subject.String())
		}
		if err := cert.CheckSignatureFrom(root); err != nil {
			t.Errorf("intermediate must be signed by the root CA: %v", err)
		}
		if err := cert.CheckSignatureFrom(cert); err == nil {
			t.Error("org intermediate must not be self-signed")
		}

		keyBlock, _ := pem.Decode(ca.PrivateKeyPEM)
		if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
			t.Fatalf("intermediate private key PEM is not a PRIVATE KEY block: %#v", keyBlock)
		}
		priv, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			t.Fatalf("ParsePKCS8PrivateKey(intermediate) failed: %v", err)
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			t.Fatalf("intermediate private key does not implement crypto.Signer: %T", priv)
		}
		assertPublicKeyMatches(t, cert.PublicKey, signer.Public())

		if _, err := device.Certificate.Verify(x509.VerifyOptions{
			Roots:         certificatePool(root),
			Intermediates: certificatePool(cert),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Errorf("device certificate must chain root -> intermediate: %v", err)
		}
		if _, err := device.Certificate.Verify(x509.VerifyOptions{
			Roots:     certificatePool(root),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err == nil {
			t.Error("device certificate must not verify directly against the root CA")
		}
	})

	t.Run("per-org-isolation", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		devA := mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, "laptop-a", time.Hour)
		devB := mustIssueSimpleDeviceCertificate(t, hsm, testOrgB, "laptop-b", time.Hour)

		caA, ok := hsm.intermediates[testOrgA]
		if !ok {
			t.Fatalf("no intermediate CA for org %s", testOrgA)
		}
		caB, ok := hsm.intermediates[testOrgB]
		if !ok {
			t.Fatalf("no intermediate CA for org %s", testOrgB)
		}

		if caA.SerialNumber == caB.SerialNumber {
			t.Errorf("org intermediates share serial %q", caA.SerialNumber)
		}
		if bytes.Equal(caA.Certificate.Raw, caB.Certificate.Raw) {
			t.Error("org intermediates must be distinct certificates")
		}
		if caA.Certificate.Subject.String() == caB.Certificate.Subject.String() {
			t.Errorf("org intermediates share subject %q", caA.Certificate.Subject.String())
		}
		if !strings.Contains(caA.Certificate.Subject.CommonName, testOrgA) {
			t.Errorf("org A intermediate CN %q must include the org ID", caA.Certificate.Subject.CommonName)
		}
		if !strings.Contains(caB.Certificate.Subject.CommonName, testOrgB) {
			t.Errorf("org B intermediate CN %q must include the org ID", caB.Certificate.Subject.CommonName)
		}

		if devA.Certificate.Issuer.String() != caA.Certificate.Subject.String() {
			t.Errorf("org A device issuer = %q, want %q", devA.Certificate.Issuer.String(), caA.Certificate.Subject.String())
		}
		if devB.Certificate.Issuer.String() != caB.Certificate.Subject.String() {
			t.Errorf("org B device issuer = %q, want %q", devB.Certificate.Issuer.String(), caB.Certificate.Subject.String())
		}
		if err := devA.Certificate.CheckSignatureFrom(caA.Certificate); err != nil {
			t.Errorf("org A device must be signed by org A intermediate: %v", err)
		}
		if err := devB.Certificate.CheckSignatureFrom(caB.Certificate); err != nil {
			t.Errorf("org B device must be signed by org B intermediate: %v", err)
		}
		if err := devA.Certificate.CheckSignatureFrom(caB.Certificate); err == nil {
			t.Error("org A device must not verify under org B intermediate")
		}
		if err := devB.Certificate.CheckSignatureFrom(caA.Certificate); err == nil {
			t.Error("org B device must not verify under org A intermediate")
		}

		root := hsm.rootCA.Certificate
		for _, ca := range []*IssuedCertificate{caA, caB} {
			if err := ca.Certificate.CheckSignatureFrom(root); err != nil {
				t.Errorf("intermediate %q must be root-signed: %v", ca.Certificate.Subject.CommonName, err)
			}
		}

		// Intermediate CA caching is per org: re-issuing must reuse it.
		_ = mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, "laptop-a2", time.Hour)
		if got := hsm.intermediates[testOrgA]; got.SerialNumber != caA.SerialNumber {
			t.Error("org A intermediate must be reused for subsequent issuance")
		}
		if len(hsm.intermediates) != 2 {
			t.Errorf("expected exactly 2 org intermediates, got %d", len(hsm.intermediates))
		}

		if _, err := devB.Certificate.Verify(x509.VerifyOptions{
			Roots:     certificatePool(caA.Certificate),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err == nil {
			t.Error("org B device must not chain to org A intermediate")
		}
	})
}

func TestDeviceMTLSProfile(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		ttl  time.Duration
		alg  KeyAlgorithm
	}{
		{"seven-day-ecdsa-p256", 7 * 24 * time.Hour, KeyAlgorithmECDSAP256},
		{"one-day-ecdsa-p384", 24 * time.Hour, KeyAlgorithmECDSAP384},
		{"one-hour-ed25519", time.Hour, KeyAlgorithmEd25519},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			hsm := newDefaultTestHSM(t)
			key := newTestSigner(t, tc.alg)

			// Hostile CSR: every identity value below must be overridden by
			// the server, including the reserved org:/device: URI SANs.
			csr := mustCreateCSR(t, key, &x509.CertificateRequest{
				Subject: pkix.Name{
					CommonName:   "device-attacker",
					Organization: []string{"evil-org"},
				},
				DNSNames: []string{"attacker.example.com"},
				URIs: []*url.URL{
					{Scheme: "org", Opaque: testOrgB},
					{Scheme: "device", Opaque: "attacker"},
				},
			})

			issued := mustIssueDeviceCertificate(t, hsm, &CertificateRequest{
				Profile:        ProfileDeviceMTLS,
				Subject:        "device-laptop-1",
				OrganisationID: testOrgA,
				DeviceID:       "laptop-1",
				CSR:            csr,
				KeyAlgorithm:   tc.alg,
				TTL:            tc.ttl,
			})
			cert := issued.Certificate

			if issued.Profile != ProfileDeviceMTLS {
				t.Errorf("device profile = %q, want %q", issued.Profile, ProfileDeviceMTLS)
			}
			if cert.IsCA {
				t.Error("device certificate must set IsCA=false")
			}
			if !cert.BasicConstraintsValid {
				t.Error("device certificate must set BasicConstraintsValid")
			}
			if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
				t.Error("device KeyUsage must include DigitalSignature")
			}
			if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
				t.Error("device certificate must not include CertSign")
			}
			if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
				t.Errorf("device ExtKeyUsage = %v, want exactly [ClientAuth]", cert.ExtKeyUsage)
			}
			assertValidityAround(t, cert, tc.ttl, 5*time.Second)
			if !issued.ExpiresAt.Equal(cert.NotAfter) {
				t.Errorf("ExpiresAt = %s, certificate NotAfter = %s", issued.ExpiresAt, cert.NotAfter)
			}

			if cert.Subject.CommonName != "device-laptop-1" {
				t.Errorf("server must control CN, got %q", cert.Subject.CommonName)
			}
			if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != testOrgA {
				t.Errorf("server must control Organization, got %v", cert.Subject.Organization)
			}
			assertSingleURISAN(t, cert, "org", testOrgA)
			assertSingleURISAN(t, cert, "device", "laptop-1")

			assertPublicKeyMatches(t, csr.PublicKey, cert.PublicKey)
			assertPublicKeyMatches(t, key.Public(), cert.PublicKey)

			if len(issued.PrivateKeyPEM) != 0 {
				t.Error("device private key must never be returned (TPM-bound)")
			}
			if issued.SerialNumber != cert.SerialNumber.String() {
				t.Errorf("issued serial = %q, certificate serial = %q", issued.SerialNumber, cert.SerialNumber.String())
			}

			ca, ok := hsm.intermediates[testOrgA]
			if !ok {
				t.Fatalf("no intermediate CA for org %s", testOrgA)
			}
			root := hsm.rootCA.Certificate
			if cert.Issuer.String() != ca.Certificate.Subject.String() {
				t.Errorf("device issuer = %q, want %q", cert.Issuer.String(), ca.Certificate.Subject.String())
			}
			if err := cert.CheckSignatureFrom(ca.Certificate); err != nil {
				t.Errorf("device certificate must be signed by the org intermediate: %v", err)
			}

			verifyOpts := x509.VerifyOptions{
				Roots:         certificatePool(root),
				Intermediates: certificatePool(ca.Certificate),
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			if _, err := cert.Verify(verifyOpts); err != nil {
				t.Errorf("device client-auth chain invalid: %v", err)
			}
			serverOpts := verifyOpts
			serverOpts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			if _, err := cert.Verify(serverOpts); err == nil {
				t.Error("device certificate must not be valid for TLS server auth")
			}

			stored, err := hsm.GetCertificate(ctx, issued.SerialNumber)
			if err != nil {
				t.Fatalf("GetCertificate(%s) failed: %v", issued.SerialNumber, err)
			}
			if stored.SerialNumber.Cmp(cert.SerialNumber) != 0 {
				t.Error("stored certificate serial does not match the issued certificate")
			}
		})
	}
}

func TestPolicySigningProfile(t *testing.T) {
	ctx := context.Background()
	payload := []byte(`{"org_id":"` + testOrgA + `","policy_id":"policy-1","version_epoch":1}`)

	t.Run("per-org-keys-and-signatures", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		sigA, err := hsm.SignPolicy(ctx, testOrgA, payload)
		if err != nil {
			t.Fatalf("SignPolicy(org A) failed: %v", err)
		}
		sigB, err := hsm.SignPolicy(ctx, testOrgB, payload)
		if err != nil {
			t.Fatalf("SignPolicy(org B) failed: %v", err)
		}
		if len(sigA) != ed25519.SignatureSize {
			t.Errorf("org A signature length = %d, want %d", len(sigA), ed25519.SignatureSize)
		}
		if len(sigB) != ed25519.SignatureSize {
			t.Errorf("org B signature length = %d, want %d", len(sigB), ed25519.SignatureSize)
		}
		if bytes.Equal(sigA, sigB) {
			t.Error("different orgs must not produce identical policy signatures")
		}

		pubA, err := hsm.GetPolicySigningPublicKey(ctx, testOrgA)
		if err != nil {
			t.Fatalf("GetPolicySigningPublicKey(org A) failed: %v", err)
		}
		pubB, err := hsm.GetPolicySigningPublicKey(ctx, testOrgB)
		if err != nil {
			t.Fatalf("GetPolicySigningPublicKey(org B) failed: %v", err)
		}
		if len(pubA) != ed25519.PublicKeySize {
			t.Errorf("org A public key length = %d, want %d", len(pubA), ed25519.PublicKeySize)
		}
		if bytes.Equal(pubA, pubB) {
			t.Error("different orgs must not share a policy public key")
		}

		if err := hsm.VerifyPolicySignature(ctx, testOrgA, payload, sigA); err != nil {
			t.Errorf("org A signature must verify: %v", err)
		}
		if err := hsm.VerifyPolicySignature(ctx, testOrgB, payload, sigB); err != nil {
			t.Errorf("org B signature must verify: %v", err)
		}
		if err := hsm.VerifyPolicySignature(ctx, testOrgA, payload, sigB); err == nil {
			t.Error("org B signature must not verify for org A")
		}
		if err := hsm.VerifyPolicySignature(ctx, testOrgB, payload, sigA); err == nil {
			t.Error("org A signature must not verify for org B")
		}
		if ed25519.Verify(ed25519.PublicKey(pubA), payload, sigB) {
			t.Error("org B signature must not verify under org A public key")
		}
		if ed25519.Verify(ed25519.PublicKey(pubB), payload, sigA) {
			t.Error("org A signature must not verify under org B public key")
		}

		// Persisted public keys must be valid PKIX PEM, not raw key bytes.
		diskPEM, err := os.ReadFile(filepath.Join(hsm.keyDir, "policy-"+testOrgA+".pub"))
		if err != nil {
			t.Fatalf("read persisted policy public key failed: %v", err)
		}
		block, _ := pem.Decode(diskPEM)
		if block == nil || block.Type != "PUBLIC KEY" {
			t.Fatalf("persisted policy public key is not a PUBLIC KEY PEM block: %#v", block)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatalf("ParsePKIXPublicKey(policy) failed: %v", err)
		}
		diskPub, ok := parsed.(ed25519.PublicKey)
		if !ok || !bytes.Equal(diskPub, pubA) {
			t.Error("persisted policy public key does not match the API public key")
		}
	})

	t.Run("tamper-detection", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		sig, err := hsm.SignPolicy(ctx, testOrgA, payload)
		if err != nil {
			t.Fatalf("SignPolicy failed: %v", err)
		}
		if err := hsm.VerifyPolicySignature(ctx, testOrgA, append([]byte(nil), payload...), sig); err != nil {
			t.Errorf("signature must verify for the original payload: %v", err)
		}

		tamperedPayload := append([]byte(nil), payload...)
		tamperedPayload[0] ^= 0x01
		if err := hsm.VerifyPolicySignature(ctx, testOrgA, tamperedPayload, sig); err == nil {
			t.Error("signature must fail for a tampered payload")
		}

		tamperedSignature := append([]byte(nil), sig...)
		tamperedSignature[0] ^= 0x01
		if err := hsm.VerifyPolicySignature(ctx, testOrgA, payload, tamperedSignature); err == nil {
			t.Error("signature must fail after tampering with the signature")
		}
	})

	t.Run("unknown-org", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		const unknownOrg = "00000000-0000-0000-0000-000000000000"
		if _, err := hsm.GetPolicySigningPublicKey(ctx, unknownOrg); err == nil {
			t.Error("GetPolicySigningPublicKey must fail for an unknown org")
		}
		if err := hsm.VerifyPolicySignature(ctx, unknownOrg, payload, make([]byte, ed25519.SignatureSize)); err == nil {
			t.Error("VerifyPolicySignature must fail for an unknown org")
		}
	})

	t.Run("public-key-is-not-aliased", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		sig, err := hsm.SignPolicy(ctx, testOrgA, payload)
		if err != nil {
			t.Fatalf("SignPolicy failed: %v", err)
		}
		pub, err := hsm.GetPolicySigningPublicKey(ctx, testOrgA)
		if err != nil {
			t.Fatalf("GetPolicySigningPublicKey failed: %v", err)
		}
		original := append([]byte(nil), pub...)
		for i := range pub {
			pub[i] ^= 0xff
		}
		if err := hsm.VerifyPolicySignature(ctx, testOrgA, payload, sig); err != nil {
			t.Fatalf("mutating the returned public key corrupted the signing key: %v", err)
		}
		again, err := hsm.GetPolicySigningPublicKey(ctx, testOrgA)
		if err != nil {
			t.Fatalf("GetPolicySigningPublicKey failed: %v", err)
		}
		if !bytes.Equal(again, original) {
			t.Error("GetPolicySigningPublicKey must return a copy of the key material")
		}
	})

	t.Run("concurrent-sign-and-verify", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		const (
			goroutines = 8
			iterations = 20
		)
		var wg sync.WaitGroup
		errCh := make(chan error, goroutines*iterations)
		for g := 0; g < goroutines; g++ {
			orgID := testOrgA
			if g%2 == 1 {
				orgID = testOrgB
			}
			wg.Add(1)
			go func(g int, orgID string) {
				defer wg.Done()
				for i := 0; i < iterations; i++ {
					message := []byte(fmt.Sprintf("policy-%d-%d", g, i))
					sig, err := hsm.SignPolicy(ctx, orgID, message)
					if err != nil {
						errCh <- err
						return
					}
					if err := hsm.VerifyPolicySignature(ctx, orgID, message, sig); err != nil {
						errCh <- err
						return
					}
					if _, err := hsm.GetPolicySigningPublicKey(ctx, orgID); err != nil {
						errCh <- err
						return
					}
				}
			}(g, orgID)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Errorf("concurrent policy signing failed: %v", err)
		}
	})
}

func TestRevocationAndCRL(t *testing.T) {
	ctx := context.Background()

	t.Run("revoked-serial-in-crl", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		kept := mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, "keep", 7*24*time.Hour)
		compromised := mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, "compromised", 7*24*time.Hour)
		ceased := mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, "ceased", 7*24*time.Hour)

		revocations := []struct {
			cert   *IssuedCertificate
			reason RevocationReason
		}{
			{compromised, RevocationReasonKeyCompromise},
			{ceased, RevocationReasonCessationOfOperation},
		}
		for _, revocation := range revocations {
			if err := hsm.RevokeCertificate(ctx, revocation.cert.SerialNumber, revocation.reason); err != nil {
				t.Fatalf("RevokeCertificate(%s) failed: %v", revocation.cert.SerialNumber, err)
			}
		}

		crlDER, err := hsm.GenerateCRL(ctx, ProfileOrgIntermediateCA)
		if err != nil {
			t.Fatalf("GenerateCRL failed: %v", err)
		}
		crl, err := x509.ParseCRL(crlDER)
		if err != nil {
			t.Fatalf("ParseCRL failed: %v", err)
		}

		ca, ok := hsm.intermediates[testOrgA]
		if !ok {
			t.Fatalf("no intermediate CA for org %s", testOrgA)
		}
		if crl.TBSCertList.Issuer.String() != ca.Certificate.Subject.String() {
			t.Errorf("CRL issuer = %q, want %q", crl.TBSCertList.Issuer.String(), ca.Certificate.Subject.String())
		}
		if err := ca.Certificate.CheckCRLSignature(crl); err != nil {
			t.Errorf("CRL signature invalid: %v", err)
		}
		if !crl.TBSCertList.NextUpdate.After(crl.TBSCertList.ThisUpdate) {
			t.Error("CRL nextUpdate must be after thisUpdate")
		}

		entries := make(map[string]pkix.RevokedCertificate, len(crl.TBSCertList.RevokedCertificates))
		for _, entry := range crl.TBSCertList.RevokedCertificates {
			entries[entry.SerialNumber.String()] = entry
		}
		if _, ok := entries[compromised.SerialNumber]; !ok {
			t.Errorf("revoked serial %s missing from CRL", compromised.SerialNumber)
		}
		if _, ok := entries[ceased.SerialNumber]; !ok {
			t.Errorf("revoked serial %s missing from CRL", ceased.SerialNumber)
		}
		if _, ok := entries[kept.SerialNumber]; ok {
			t.Errorf("non-revoked serial %s must not appear in the CRL", kept.SerialNumber)
		}
		if len(entries) != len(revocations) {
			t.Errorf("CRL has %d entries, want %d", len(entries), len(revocations))
		}

		if reason, ok := crlEntryReasonCode(entries[compromised.SerialNumber].Extensions); !ok {
			t.Error("compromised CRL entry is missing a reasonCode extension")
		} else if reason != int(RevocationReasonKeyCompromise) {
			t.Errorf("reasonCode = %d, want %d", reason, RevocationReasonKeyCompromise)
		}
		if reason, ok := crlEntryReasonCode(entries[ceased.SerialNumber].Extensions); !ok {
			t.Error("ceased CRL entry is missing a reasonCode extension")
		} else if reason != int(RevocationReasonCessationOfOperation) {
			t.Errorf("reasonCode = %d, want %d", reason, RevocationReasonCessationOfOperation)
		}
		if number, ok := crlNumberValue(crl.TBSCertList.Extensions); !ok {
			t.Error("CRL is missing the cRLNumber extension")
		} else if number <= 0 {
			t.Errorf("cRLNumber = %d, want > 0", number)
		}

		// GetCertificate is a retrieval API: revoked certificates remain
		// retrievable; revocation is enforced by RenewCertificate and the CRL.
		stored, err := hsm.GetCertificate(ctx, compromised.SerialNumber)
		if err != nil {
			t.Fatalf("GetCertificate(revoked) failed: %v", err)
		}
		if stored.SerialNumber.Cmp(compromised.Certificate.SerialNumber) != 0 {
			t.Error("revoked certificate serial mismatch on retrieval")
		}

		if _, err := hsm.RenewCertificate(ctx, compromised.SerialNumber, 7*24*time.Hour); err == nil {
			t.Error("revoked certificate must not be renewable")
		} else if !strings.Contains(err.Error(), "revoked") {
			t.Errorf("renew revoked error = %v, want it to mention revocation", err)
		}
		if _, err := hsm.RenewCertificate(ctx, kept.SerialNumber, 7*24*time.Hour); err != nil {
			t.Errorf("non-revoked certificate must be renewable: %v", err)
		}

		if err := hsm.RevokeCertificate(ctx, "999999999999999999", RevocationReasonUnspecified); err == nil {
			t.Error("revoking an unknown serial must fail")
		}
		if _, err := hsm.GetCACertificate(ctx, ProfileDeviceMTLS); err == nil {
			t.Error("GetCACertificate must reject a non-CA profile")
		}
		if _, err := hsm.GenerateCRL(ctx, ProfileDeviceMTLS); err == nil {
			t.Error("GenerateCRL must reject a non-CA profile")
		}

		if err := hsm.HealthCheck(ctx); err != nil {
			t.Errorf("HealthCheck failed after revocations: %v", err)
		}
	})

	t.Run("crl-does-not-cross-orgs", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		certA := mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, "device-a", time.Hour)
		certB := mustIssueSimpleDeviceCertificate(t, hsm, testOrgB, "device-b", time.Hour)
		if err := hsm.RevokeCertificate(ctx, certA.SerialNumber, RevocationReasonKeyCompromise); err != nil {
			t.Fatalf("revoke org A certificate failed: %v", err)
		}
		if err := hsm.RevokeCertificate(ctx, certB.SerialNumber, RevocationReasonSuperseded); err != nil {
			t.Fatalf("revoke org B certificate failed: %v", err)
		}

		crlDER, err := hsm.GenerateCRL(ctx, ProfileOrgIntermediateCA)
		if err != nil {
			t.Fatalf("GenerateCRL failed: %v", err)
		}
		crl, err := x509.ParseCRL(crlDER)
		if err != nil {
			t.Fatalf("ParseCRL failed: %v", err)
		}

		caA := hsm.intermediates[testOrgA].Certificate
		caB := hsm.intermediates[testOrgB].Certificate
		var signer *x509.Certificate
		switch crl.TBSCertList.Issuer.String() {
		case caA.Subject.String():
			signer = caA
		case caB.Subject.String():
			signer = caB
		default:
			t.Fatalf("CRL issuer %q does not match an org intermediate", crl.TBSCertList.Issuer.String())
		}
		if err := signer.CheckCRLSignature(crl); err != nil {
			t.Errorf("CRL signature invalid: %v", err)
		}

		listed := make(map[string]bool, len(crl.TBSCertList.RevokedCertificates))
		for _, entry := range crl.TBSCertList.RevokedCertificates {
			listed[entry.SerialNumber.String()] = true
		}
		own, other := certA, certB
		if signer == caB {
			own, other = certB, certA
		}
		if !listed[own.SerialNumber] {
			t.Errorf("CRL from %q must list its own revoked certificate", signer.Subject.CommonName)
		}
		if listed[other.SerialNumber] {
			t.Error("CRL must not list another org's revoked certificate (cross-org leak)")
		}
	})

	t.Run("health-check-after-close", func(t *testing.T) {
		hsm := newDefaultTestHSM(t)
		if err := hsm.HealthCheck(ctx); err != nil {
			t.Fatalf("HealthCheck after initialization failed: %v", err)
		}
		if err := hsm.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		if err := hsm.HealthCheck(ctx); err == nil {
			t.Error("HealthCheck must fail after Close")
		}
	})
}

func TestRenewalProfile(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		renewTTL time.Duration
	}{
		{"shorter-ttl", time.Hour},
		{"seven-day-ttl", 7 * 24 * time.Hour},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			hsm := newDefaultTestHSM(t)
			key := newTestSigner(t, KeyAlgorithmECDSAP256)
			csr := mustCreateCSR(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "csr-ignored"}})

			original := mustIssueDeviceCertificate(t, hsm, &CertificateRequest{
				Profile:        ProfileDeviceMTLS,
				Subject:        "device-renew-target",
				OrganisationID: testOrgA,
				DeviceID:       "renew-target",
				CSR:            csr,
				KeyAlgorithm:   KeyAlgorithmECDSAP256,
				TTL:            24 * time.Hour,
			})

			renewed, err := hsm.RenewCertificate(ctx, original.SerialNumber, tc.renewTTL)
			if err != nil {
				t.Fatalf("RenewCertificate failed: %v", err)
			}
			if renewed == nil || renewed.Certificate == nil {
				t.Fatal("RenewCertificate returned an incomplete certificate")
			}

			if renewed.SerialNumber == original.SerialNumber {
				t.Error("renewed certificate must have a new serial number")
			}
			if renewed.Certificate.SerialNumber.Cmp(original.Certificate.SerialNumber) == 0 {
				t.Error("renewed certificate serial must differ from the original")
			}
			if renewed.Profile != ProfileDeviceMTLS {
				t.Errorf("renewed profile = %q, want %q", renewed.Profile, ProfileDeviceMTLS)
			}
			if len(renewed.PrivateKeyPEM) != 0 {
				t.Error("renewed device certificate must not return a private key")
			}

			if renewed.Certificate.Subject.String() != original.Certificate.Subject.String() {
				t.Errorf("renewed subject = %q, want %q", renewed.Certificate.Subject.String(), original.Certificate.Subject.String())
			}
			if renewed.Certificate.Subject.CommonName != "device-renew-target" {
				t.Errorf("renewed CN = %q, want %q", renewed.Certificate.Subject.CommonName, "device-renew-target")
			}
			assertPublicKeyMatches(t, original.Certificate.PublicKey, renewed.Certificate.PublicKey)
			assertPublicKeyMatches(t, key.Public(), renewed.Certificate.PublicKey)
			assertValidityAround(t, renewed.Certificate, tc.renewTTL, 5*time.Second)
			if !renewed.ExpiresAt.Equal(renewed.Certificate.NotAfter) {
				t.Errorf("renewed ExpiresAt = %s, certificate NotAfter = %s", renewed.ExpiresAt, renewed.Certificate.NotAfter)
			}

			if renewed.Certificate.IsCA {
				t.Error("renewed device certificate must not be a CA")
			}
			if !renewed.Certificate.BasicConstraintsValid {
				t.Error("renewed device certificate must keep BasicConstraintsValid")
			}
			if len(renewed.Certificate.ExtKeyUsage) != 1 || renewed.Certificate.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
				t.Errorf("renewed ExtKeyUsage = %v, want exactly [ClientAuth]", renewed.Certificate.ExtKeyUsage)
			}
			assertSingleURISAN(t, renewed.Certificate, "org", testOrgA)
			assertSingleURISAN(t, renewed.Certificate, "device", "renew-target")

			if renewed.Certificate.Issuer.String() != original.Certificate.Issuer.String() {
				t.Errorf("renewed issuer = %q, want %q", renewed.Certificate.Issuer.String(), original.Certificate.Issuer.String())
			}
			ca, ok := hsm.intermediates[testOrgA]
			if !ok {
				t.Fatalf("no intermediate CA for org %s", testOrgA)
			}
			if err := renewed.Certificate.CheckSignatureFrom(ca.Certificate); err != nil {
				t.Errorf("renewed certificate must be signed by the org intermediate: %v", err)
			}
			if _, err := renewed.Certificate.Verify(x509.VerifyOptions{
				Roots:         certificatePool(hsm.rootCA.Certificate),
				Intermediates: certificatePool(ca.Certificate),
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}); err != nil {
				t.Errorf("renewed certificate chain invalid: %v", err)
			}

			if _, err := hsm.GetCertificate(ctx, renewed.SerialNumber); err != nil {
				t.Errorf("renewed serial is not retrievable: %v", err)
			}
			if _, err := hsm.GetCertificate(ctx, original.SerialNumber); err != nil {
				t.Errorf("renewal must not remove the previous certificate: %v", err)
			}

			if err := hsm.RevokeCertificate(ctx, original.SerialNumber, RevocationReasonSuperseded); err != nil {
				t.Fatalf("revoke original certificate failed: %v", err)
			}
			if _, err := hsm.RenewCertificate(ctx, original.SerialNumber, tc.renewTTL); err == nil {
				t.Error("revoked certificate must not be renewable")
			} else if !strings.Contains(err.Error(), "revoked") {
				t.Errorf("renew revoked error = %v, want it to mention revocation", err)
			}
			if _, err := hsm.RenewCertificate(ctx, "123456789012345678", tc.renewTTL); err == nil {
				t.Error("renewing an unknown serial must fail")
			}
		})
	}
}

func TestIssuedSerialNumbersAreUnique(t *testing.T) {
	hsm := newDefaultTestHSM(t)
	seen := make(map[string]bool)
	for i := 0; i < 50; i++ {
		issued := mustIssueSimpleDeviceCertificate(t, hsm, testOrgA, fmt.Sprintf("bulk-%02d", i), time.Hour)
		if issued.Certificate.SerialNumber.Sign() <= 0 {
			t.Fatalf("certificate serial must be positive, got %s", issued.Certificate.SerialNumber)
		}
		if seen[issued.SerialNumber] {
			t.Fatalf("duplicate certificate serial number %s", issued.SerialNumber)
		}
		seen[issued.SerialNumber] = true
	}
}

// crlEntryReasonCode extracts and decodes the RFC 5280 reasonCode extension.
func crlEntryReasonCode(extensions []pkix.Extension) (int, bool) {
	for _, extension := range extensions {
		if len(extension.Id) != 4 || extension.Id[0] != 2 || extension.Id[1] != 5 || extension.Id[2] != 29 || extension.Id[3] != 21 {
			continue
		}
		var reason asn1.Enumerated
		rest, err := asn1.Unmarshal(extension.Value, &reason)
		if err != nil || len(rest) != 0 {
			return 0, false
		}
		return int(reason), true
	}
	return 0, false
}

// crlNumberValue extracts the X.509 v2 cRLNumber extension.
func crlNumberValue(extensions []pkix.Extension) (int64, bool) {
	for _, extension := range extensions {
		if len(extension.Id) != 4 || extension.Id[0] != 2 || extension.Id[1] != 5 || extension.Id[2] != 29 || extension.Id[3] != 20 {
			continue
		}
		var number int64
		rest, err := asn1.Unmarshal(extension.Value, &number)
		if err != nil || len(rest) != 0 {
			return 0, false
		}
		return number, true
	}
	return 0, false
}
