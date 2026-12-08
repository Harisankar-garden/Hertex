package gateway

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

const (
	testOrg          = "11111111-1111-4111-8111-111111111111"
	otherOrg         = "22222222-2222-4222-8222-222222222222"
	testDevice       = "abc123"
	testCell         = "cell-1"
	testIssuer       = "https://idp.example.test"
	testAudience     = "endpoint-admin"
	testProxySecret  = "test-proxy-secret"
	testHS256Secret  = "0123456789abcdef0123456789abcdef"
	testAssertIssuer = "test-gateway"
	testAssertAud    = "test-control-plane"
)

// testNow is a fixed clock so assertions, JWTs, and certificate windows are
// deterministic.
var testNow = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func newTestSigner(t *testing.T) *Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	signer, err := NewSignerFromSeed(seed, SignerOptions{
		Issuer:   testAssertIssuer,
		Audience: testAssertAud,
		TTL:      time.Minute,
		Clock:    func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return signer
}

func newTestVerifier(t *testing.T, signer *Signer) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(signer.PublicKey(), VerifierOptions{
		Issuer:   testAssertIssuer,
		Audience: testAssertAud,
		Clock:    func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	return verifier
}

func newTestJWTVerifier(t *testing.T) *JWTVerifier {
	t.Helper()
	verifier, err := NewHS256Verifier([]byte(testHS256Secret), JWTOptions{
		Issuer:    testIssuer,
		Audiences: []string{testAudience},
		Clock:     func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new JWT verifier: %v", err)
	}
	return verifier
}

func newTestMiddleware(t *testing.T, mutate func(*Config)) (*Middleware, *Signer, *testCA) {
	t.Helper()
	signer := newTestSigner(t)
	ca := newTestCA(t, "device-ca")
	cfg := Config{
		Signer:    signer,
		DeviceCAs: ca.pool,
		JWT:       newTestJWTVerifier(t),
		CellID:    testCell,
		Clock:     func() time.Time { return testNow },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	middleware, err := New(cfg)
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}
	return middleware, signer, ca
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate CA serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Test CA"}},
		NotBefore:             testNow.Add(-24 * time.Hour),
		NotAfter:              testNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) issueDevice(t *testing.T, orgID, deviceID string, notBefore, notAfter time.Time) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate device key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate device serial: %v", err)
	}
	orgURI, err := url.Parse("org:" + orgID)
	if err != nil {
		t.Fatalf("parse org URI: %v", err)
	}
	deviceURI, err := url.Parse("device:" + deviceID)
	if err != nil {
		t.Fatalf("parse device URI: %v", err)
	}
	var uris []*url.URL
	if orgID != "" {
		uris = append(uris, orgURI)
	}
	if deviceID != "" {
		uris = append(uris, deviceURI)
	}
	subject := pkix.Name{}
	if orgID != "" {
		subject.Organization = []string{orgID}
	}
	if deviceID != "" {
		subject.CommonName = "device-" + deviceID
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create device certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse device certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, cert
}

func newTLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	// RequestClientCert lets the request reach the middleware so it can return
	// an HTTP 403 instead of failing the TLS handshake. Chain verification is
	// performed by the middleware against DeviceCAs.
	server.TLS = &tls.Config{
		ClientAuth: tls.RequestClientCert,
		MinVersion: tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func newTLSClient(t *testing.T, server *httptest.Server, cert *tls.Certificate) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	tlsConfig := &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
	}
	if cert != nil {
		tlsConfig.Certificates = []tls.Certificate{*cert}
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func readBody(t *testing.T, response *http.Response) []byte {
	t.Helper()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatalf("close response body: %v", err)
	}
	return body
}

func responseErrorCode(t *testing.T, response *http.Response) string {
	t.Helper()
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(readBody(t, response), &payload); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	return payload.Error
}

func adminClaims(role string) map[string]interface{} {
	return map[string]interface{}{
		"sub":    "user-123",
		"iss":    testIssuer,
		"aud":    testAudience,
		"iat":    testNow.Add(-time.Minute).Unix(),
		"exp":    testNow.Add(time.Hour).Unix(),
		"org_id": testOrg,
		"role":   role,
		"email":  "admin@example.test",
	}
}

func signHS256(t *testing.T, secret string, claims map[string]interface{}) string {
	t.Helper()
	return signJWT(t, map[string]string{"alg": "HS256", "typ": "JWT"}, claims, func(input []byte) []byte {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(input)
		return mac.Sum(nil)
	})
}

func signJWT(t *testing.T, header map[string]string, claims interface{}, sign func([]byte) []byte) string {
	t.Helper()
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal JWT header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal JWT claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	return input + "." + base64.RawURLEncoding.EncodeToString(sign([]byte(input)))
}

func xfccHeader(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return fmt.Sprintf(`By=spiffe://test;Hash=deadbeef;Cert="%s";Subject="CN=device-%s"`,
		url.PathEscape(string(pemBytes)), testDevice)
}
