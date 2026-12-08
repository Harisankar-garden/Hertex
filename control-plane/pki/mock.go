// Package pki provides a mock software HSM implementation for testing.
package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// MockSoftwareHSM implements PKIInterface using local filesystem storage.
// THIS IS FOR TESTING ONLY - NOT FOR PRODUCTION USE.
type MockSoftwareHSM struct {
	mu            sync.RWMutex
	keyDir        string
	rootCA        *IssuedCertificate
	intermediates map[string]*IssuedCertificate // orgID -> cert
	policyKeys    map[string]ed25519.PrivateKey // orgID -> private key
	certStore     map[string]*IssuedCertificate // serial -> cert
	revoked       map[string]RevocationReason
	config        *PKIConfig
	initialized   bool
	// serialCounter is a strictly increasing source of certificate serial
	// numbers. Wall-clock nanoseconds alone can collide when several
	// certificates are issued within the same clock tick.
	serialCounter uint64
}

// NewMockSoftwareHSM creates a new mock HSM for testing.
func NewMockSoftwareHSM(keyDir string) *MockSoftwareHSM {
	return &MockSoftwareHSM{
		keyDir:        keyDir,
		intermediates: make(map[string]*IssuedCertificate),
		policyKeys:    make(map[string]ed25519.PrivateKey),
		certStore:     make(map[string]*IssuedCertificate),
		revoked:       make(map[string]RevocationReason),
		serialCounter: uint64(time.Now().UnixNano()),
	}
}

// nextSerialNumber returns a unique, strictly increasing serial number.
// Callers must hold m.mu.
func (m *MockSoftwareHSM) nextSerialNumber() *big.Int {
	m.serialCounter++
	return new(big.Int).SetUint64(m.serialCounter)
}

func (m *MockSoftwareHSM) Initialize(ctx context.Context, config *PKIConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.initialized {
		return nil
	}

	m.config = config
	if config.SoftwareHSM != nil && config.SoftwareHSM.KeyDir != "" {
		m.keyDir = config.SoftwareHSM.KeyDir
	}

	if err := os.MkdirAll(m.keyDir, 0700); err != nil {
		return fmt.Errorf("create key dir: %w", err)
	}

	// Generate or load Root CA
	if config.RootCA != nil {
		if err := m.generateRootCA(config.RootCA); err != nil {
			return fmt.Errorf("generate root CA: %w", err)
		}
	}

	// Generate policy signing keys for test orgs
	if config.PolicySigning != nil {
		// In tests, we'll generate keys on demand
	}

	m.initialized = true
	return nil
}

func (m *MockSoftwareHSM) generateRootCA(cfg *RootCAConfig) error {
	var priv crypto.Signer
	var err error

	switch cfg.KeyAlgorithm {
	case KeyAlgorithmECDSAP256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyAlgorithmECDSAP384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyAlgorithmRSA2048:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case KeyAlgorithmRSA3072:
		priv, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		return fmt.Errorf("unsupported key algorithm for root CA: %s", cfg.KeyAlgorithm)
	}
	if err != nil {
		return err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: cfg.Subject,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(cfg.ValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		return err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	var keyPEM []byte
	if keyBytes, err := x509.MarshalPKCS8PrivateKey(priv); err == nil {
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	}

	m.rootCA = &IssuedCertificate{
		Certificate:    cert,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
		SerialNumber:   cert.SerialNumber.String(),
		ExpiresAt:      cert.NotAfter,
		Profile:        ProfileRootCA,
	}

	// Save to disk
	_ = os.WriteFile(filepath.Join(m.keyDir, "root-ca.crt"), certPEM, 0600)
	_ = os.WriteFile(filepath.Join(m.keyDir, "root-ca.key"), keyPEM, 0600)

	return nil
}

func (m *MockSoftwareHSM) getOrCreateIntermediateCA(ctx context.Context, orgID string) (*IssuedCertificate, error) {
	// Must be called with m.mu already held
	if ca, ok := m.intermediates[orgID]; ok {
		return ca, nil
	}

	if m.rootCA == nil {
		return nil, errors.New("root CA not initialized")
	}

	cfg := m.config.IntermediateCA
	if cfg == nil {
		cfg = &IntermediateCAConfig{
			KeyAlgorithm:  KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		}
	}

	var priv crypto.Signer
	var err error

	switch cfg.KeyAlgorithm {
	case KeyAlgorithmECDSAP256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyAlgorithmECDSAP384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyAlgorithmRSA2048:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case KeyAlgorithmRSA3072:
		priv, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		return nil, fmt.Errorf("unsupported key algorithm: %s", cfg.KeyAlgorithm)
	}
	if err != nil {
		return nil, err
	}

	rootPrivBlock, _ := pem.Decode(m.rootCA.PrivateKeyPEM)
	if rootPrivBlock == nil {
		return nil, errors.New("failed to decode root CA private key PEM")
	}
	rootPriv, err := x509.ParsePKCS8PrivateKey(rootPrivBlock.Bytes)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: m.nextSerialNumber(),
		Subject: pkix.Name{
			CommonName: fmt.Sprintf("Org Intermediate CA - %s", orgID),
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(cfg.ValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		// An org intermediate issues leaf certificates only. MaxPathLenZero
		// is required for pathLenConstraint=0 to actually be encoded; without
		// it Go treats MaxPathLen=0 as "unset" and the CA could sign another CA.
		MaxPathLen:     0,
		MaxPathLenZero: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, m.rootCA.Certificate, priv.Public(), rootPriv)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	var keyPEM []byte
	if keyBytes, err := x509.MarshalPKCS8PrivateKey(priv); err == nil {
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	}

	issued := &IssuedCertificate{
		Certificate:    cert,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
		SerialNumber:   cert.SerialNumber.String(),
		ExpiresAt:      cert.NotAfter,
		Profile:        ProfileOrgIntermediateCA,
	}

	m.intermediates[orgID] = issued
	m.certStore[issued.SerialNumber] = issued

	// Save to disk
	_ = os.WriteFile(filepath.Join(m.keyDir, fmt.Sprintf("intermediate-%s.crt", orgID)), certPEM, 0600)
	_ = os.WriteFile(filepath.Join(m.keyDir, fmt.Sprintf("intermediate-%s.key", orgID)), keyPEM, 0600)

	return issued, nil
}

func (m *MockSoftwareHSM) getOrCreatePolicyKey(ctx context.Context, orgID string) (ed25519.PrivateKey, error) {
	// Must be called with m.mu already held
	if key, ok := m.policyKeys[orgID]; ok {
		return key, nil
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	m.policyKeys[orgID] = priv
	// Store public key as a valid PKIX SubjectPublicKeyInfo PEM (not raw bytes).
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	_ = os.WriteFile(filepath.Join(m.keyDir, fmt.Sprintf("policy-%s.pub", orgID)), pubPEM, 0600)

	return priv, nil
}

func (m *MockSoftwareHSM) IssueCertificate(ctx context.Context, req *CertificateRequest) (*IssuedCertificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.initialized {
		return nil, errors.New("PKI not initialized")
	}

	if req.OrganisationID == "" {
		return nil, errors.New("organisation_id is required")
	}

	// Get intermediate CA for org
	intermediate, err := m.getOrCreateIntermediateCA(ctx, req.OrganisationID)
	if err != nil {
		return nil, err
	}

	// For device certificates, we expect a CSR that proves TPM binding
	// In mock, we accept the CSR and sign it
	var template *x509.Certificate

	if req.CSR != nil {
		template = &x509.Certificate{
			Subject:            req.CSR.Subject,
			DNSNames:           req.CSR.DNSNames,
			IPAddresses:        req.CSR.IPAddresses,
			URIs:               append([]*url.URL(nil), req.CSR.URIs...),
			PublicKey:          req.CSR.PublicKey,
			PublicKeyAlgorithm: req.CSR.PublicKeyAlgorithm,
		}
	} else {
		// Generate a key pair for the certificate since no CSR provided
		// (For testing purposes only - in production, device keys are TPM-bound)
		var templatePriv crypto.Signer
		switch req.KeyAlgorithm {
		case KeyAlgorithmECDSAP256:
			templatePriv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		case KeyAlgorithmECDSAP384:
			templatePriv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		case KeyAlgorithmRSA2048:
			templatePriv, err = rsa.GenerateKey(rand.Reader, 2048)
		case KeyAlgorithmRSA3072:
			templatePriv, err = rsa.GenerateKey(rand.Reader, 3072)
		default:
			return nil, fmt.Errorf("unsupported key algorithm: %s", req.KeyAlgorithm)
		}
		if err != nil {
			return nil, err
		}
		template = &x509.Certificate{
			Subject: pkix.Name{
				CommonName: req.Subject,
			},
			DNSNames:  req.SANs,
			PublicKey: templatePriv.Public(),
		}
	}

	// The server, not the CSR, is authoritative for tenant identity. Stamp the
	// org/device identity into Subject.Organization and URI SANs so the mTLS
	// interceptor can derive a verified org_id/device_id from the certificate.
	applyIdentity(template, req)

	template.SerialNumber = m.nextSerialNumber()
	template.NotBefore = time.Now()
	template.NotAfter = time.Now().Add(req.TTL)
	template.BasicConstraintsValid = true
	if req.Profile == ProfileOrgIntermediateCA || req.Profile == ProfileRootCA {
		template.IsCA = true
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = nil
	} else {
		template.IsCA = false
		template.KeyUsage = x509.KeyUsageDigitalSignature
		// Device certificates are client-only; never valid as a server cert.
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	intermediatePrivBlock, _ := pem.Decode(intermediate.PrivateKeyPEM)
	if intermediatePrivBlock == nil {
		return nil, errors.New("failed to decode intermediate CA private key PEM")
	}
	intermediatePriv, err := x509.ParsePKCS8PrivateKey(intermediatePrivBlock.Bytes)
	if err != nil {
		return nil, err
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, intermediate.Certificate, template.PublicKey, intermediatePriv)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	issued := &IssuedCertificate{
		Certificate:    cert,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  nil, // Private key never leaves TPM/HSM for device certs
		SerialNumber:   cert.SerialNumber.String(),
		ExpiresAt:      cert.NotAfter,
		Profile:        req.Profile,
	}

	m.certStore[issued.SerialNumber] = issued
	return issued, nil
}

func (m *MockSoftwareHSM) RenewCertificate(ctx context.Context, serialNumber string, ttl time.Duration) (*IssuedCertificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, ok := m.certStore[serialNumber]
	if !ok {
		return nil, errors.New("certificate not found")
	}

	if _, ok := m.revoked[serialNumber]; ok {
		return nil, errors.New("certificate revoked")
	}

	// Create new cert with same subject but new serial and extended expiry
	template := &x509.Certificate{
		Subject:               existing.Certificate.Subject,
		DNSNames:              existing.Certificate.DNSNames,
		IPAddresses:           existing.Certificate.IPAddresses,
		URIs:                  existing.Certificate.URIs,
		PublicKey:             existing.Certificate.PublicKey,
		SerialNumber:          m.nextSerialNumber(),
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              existing.Certificate.KeyUsage,
		ExtKeyUsage:           existing.Certificate.ExtKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  existing.Certificate.IsCA,
		MaxPathLen:            existing.Certificate.MaxPathLen,
		MaxPathLenZero:        existing.Certificate.MaxPathLenZero,
	}

	// Find issuing CA. A renewed certificate must keep the same issuer as the
	// original: the root is self-signed, an intermediate is signed by the root,
	// and a device certificate is signed by its own org's intermediate.
	var issuer *IssuedCertificate
	switch {
	case existing.Profile == ProfileRootCA:
		issuer = existing
	case existing.Certificate.IsCA:
		issuer = m.rootCA
	default:
		for _, ca := range m.intermediates {
			if existing.Certificate.CheckSignatureFrom(ca.Certificate) == nil {
				issuer = ca
				break
			}
		}
	}

	if issuer == nil {
		return nil, errors.New("issuer not found")
	}

	issuerPrivBlock, _ := pem.Decode(issuer.PrivateKeyPEM)
	if issuerPrivBlock == nil {
		return nil, errors.New("failed to decode issuer private key PEM")
	}
	issuerPriv, err := x509.ParsePKCS8PrivateKey(issuerPrivBlock.Bytes)
	if err != nil {
		return nil, err
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, issuer.Certificate, template.PublicKey, issuerPriv)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	issued := &IssuedCertificate{
		Certificate:    cert,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  nil,
		SerialNumber:   cert.SerialNumber.String(),
		ExpiresAt:      cert.NotAfter,
		Profile:        existing.Profile,
	}

	m.certStore[issued.SerialNumber] = issued
	return issued, nil
}

func (m *MockSoftwareHSM) RevokeCertificate(ctx context.Context, serialNumber string, reason RevocationReason) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.certStore[serialNumber]; !ok {
		return errors.New("certificate not found")
	}

	m.revoked[serialNumber] = reason
	return nil
}

func (m *MockSoftwareHSM) GetCertificate(ctx context.Context, serialNumber string) (*x509.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if issued, ok := m.certStore[serialNumber]; ok {
		return issued.Certificate, nil
	}
	return nil, errors.New("certificate not found")
}

func (m *MockSoftwareHSM) GetCACertificate(ctx context.Context, profile CertificateProfile) (*x509.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	switch profile {
	case ProfileRootCA:
		if m.rootCA != nil {
			return m.rootCA.Certificate, nil
		}
		return nil, errors.New("root CA not initialized")
	case ProfileOrgIntermediateCA:
		// The interface cannot address an intermediate CA by org ID, so fall
		// back to a deterministic choice instead of random map iteration.
		if ca := m.firstIntermediate(); ca != nil {
			return ca.Certificate, nil
		}
		return nil, errors.New("no intermediate CA available")
	default:
		return nil, fmt.Errorf("profile %s is not a CA profile", profile)
	}
}

// firstIntermediate returns the lexicographically first org intermediate CA.
// Callers must hold m.mu.
func (m *MockSoftwareHSM) firstIntermediate() *IssuedCertificate {
	if len(m.intermediates) == 0 {
		return nil
	}
	orgIDs := make([]string, 0, len(m.intermediates))
	for orgID := range m.intermediates {
		orgIDs = append(orgIDs, orgID)
	}
	sort.Strings(orgIDs)
	return m.intermediates[orgIDs[0]]
}

func (m *MockSoftwareHSM) GenerateCRL(ctx context.Context, profile CertificateProfile) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var ca *IssuedCertificate
	switch profile {
	case ProfileRootCA:
		ca = m.rootCA
	case ProfileOrgIntermediateCA:
		ca = m.firstIntermediate()
	default:
		return nil, fmt.Errorf("profile %s is not a CA profile", profile)
	}

	if ca == nil {
		return nil, errors.New("CA not initialized")
	}

	caPrivBlock, _ := pem.Decode(ca.PrivateKeyPEM)
	if caPrivBlock == nil {
		return nil, errors.New("failed to decode CA private key PEM")
	}
	caPriv, err := x509.ParsePKCS8PrivateKey(caPrivBlock.Bytes)
	if err != nil {
		return nil, err
	}
	caSigner, ok := caPriv.(crypto.Signer)
	if !ok {
		return nil, errors.New("CA private key does not implement crypto.Signer")
	}

	// Sort serials so the generated CRL is stable; map iteration is randomized.
	serials := make([]string, 0, len(m.revoked))
	for serial := range m.revoked {
		serials = append(serials, serial)
	}
	sort.Strings(serials)

	now := time.Now()
	revokedCerts := make([]pkix.RevokedCertificate, 0, len(serials))
	for _, serial := range serials {
		issued, ok := m.certStore[serial]
		if !ok {
			continue
		}
		// A CRL only covers the issuing CA's scope. Listing another CA's
		// serials would leak revocation state across organisations.
		if issued.Certificate.CheckSignatureFrom(ca.Certificate) != nil {
			continue
		}
		sn, ok := new(big.Int).SetString(serial, 10)
		if !ok {
			continue
		}

		entry := pkix.RevokedCertificate{
			SerialNumber:   sn,
			RevocationTime: now,
		}
		// RFC 5280 reasonCode is a DER-encoded ENUMERATED. Emitting a raw byte
		// produces a malformed extension that CRL consumers cannot parse.
		if reason := m.revoked[serial]; reason != RevocationReasonUnspecified {
			reasonDER, err := asn1.Marshal(asn1.Enumerated(reason))
			if err != nil {
				return nil, err
			}
			entry.Extensions = []pkix.Extension{{
				Id:       []int{2, 5, 29, 21}, // id-ce-reasonCode
				Critical: false,
				Value:    reasonDER,
			}}
		}
		revokedCerts = append(revokedCerts, entry)
	}

	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:              m.nextSerialNumber(),
		ThisUpdate:          now,
		NextUpdate:          now.Add(24 * time.Hour),
		RevokedCertificates: revokedCerts,
	}, ca.Certificate, caSigner)
	if err != nil {
		return nil, err
	}

	return crl, nil
}

func (m *MockSoftwareHSM) SignPolicy(ctx context.Context, orgID string, payload []byte) ([]byte, error) {
	// getOrCreatePolicyKey writes m.policyKeys, so it must run under the write
	// lock; the ed25519 key itself is immutable once created.
	m.mu.Lock()
	priv, err := m.getOrCreatePolicyKey(ctx, orgID)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, payload), nil
}

func (m *MockSoftwareHSM) VerifyPolicySignature(ctx context.Context, orgID string, payload, signature []byte) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	priv, ok := m.policyKeys[orgID]
	if !ok {
		return errors.New("policy key not found for org")
	}
	pub := priv.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, payload, signature) {
		return errors.New("signature verification failed")
	}
	return nil
}

func (m *MockSoftwareHSM) GetPolicySigningPublicKey(ctx context.Context, orgID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	priv, ok := m.policyKeys[orgID]
	if !ok {
		return nil, errors.New("policy key not found for org")
	}
	pub := priv.Public().(ed25519.PublicKey)
	// Return a copy: the result is a sub-slice of the private key and callers
	// must not be able to corrupt signing material by mutating it.
	return append([]byte(nil), pub...), nil
}

func (m *MockSoftwareHSM) HealthCheck(ctx context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.initialized {
		return errors.New("not initialized")
	}
	if m.rootCA == nil {
		return errors.New("root CA not available")
	}
	return nil
}

func (m *MockSoftwareHSM) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.initialized = false
	return nil
}

// applyIdentity overrides CSR-supplied identity with the server-assigned
// organisation and device identifiers.
func applyIdentity(template *x509.Certificate, req *CertificateRequest) {
	// org: and device: are reserved identity namespaces that only the server
	// may populate. Never inherit them from a CSR: a caller could otherwise
	// smuggle a second identity past the mTLS interceptor, which reads the
	// first matching URI SAN.
	template.URIs = stripIdentityURIs(template.URIs)

	if req.Subject != "" {
		template.Subject.CommonName = req.Subject
	} else if req.DeviceID != "" {
		if strings.HasPrefix(req.DeviceID, "device-") {
			template.Subject.CommonName = req.DeviceID
		} else {
			template.Subject.CommonName = "device-" + req.DeviceID
		}
	}

	if req.OrganisationID != "" {
		template.Subject.Organization = []string{req.OrganisationID}
		template.URIs = appendURISAN(template.URIs, "org:"+req.OrganisationID)
	}
	if req.DeviceID != "" {
		template.URIs = appendURISAN(template.URIs, "device:"+req.DeviceID)
	}
}

// stripIdentityURIs removes reserved org:/device: identity URIs from a
// CSR-derived SAN list.
func stripIdentityURIs(uris []*url.URL) []*url.URL {
	filtered := make([]*url.URL, 0, len(uris))
	for _, uri := range uris {
		if uri.Scheme == "org" || uri.Scheme == "device" {
			continue
		}
		filtered = append(filtered, uri)
	}
	return filtered
}

func appendURISAN(uris []*url.URL, raw string) []*url.URL {
	for _, existing := range uris {
		if existing.String() == raw {
			return uris
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return uris
	}
	return append(uris, parsed)
}
