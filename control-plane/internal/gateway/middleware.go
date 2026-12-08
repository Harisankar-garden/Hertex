package gateway

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"control-plane/internal/auth"
)

// Headers the gateway owns. Client-supplied values for any of these are
// stripped before a request reaches a downstream service.
const (
	HeaderOrgID               = "X-Org-Id"
	HeaderDeviceID            = "X-Device-Id"
	HeaderClientCert          = "X-Client-Cert"
	HeaderForwardedClientCert = "X-Forwarded-Client-Cert"
	HeaderGatewayAssertion    = "X-Gateway-Assertion"
	HeaderGatewayProxySecret  = "X-Gateway-Proxy-Secret"
	HeaderAuthOrgID           = "X-Auth-Org-Id"
	HeaderAuthDeviceID        = "X-Auth-Device-Id"
	HeaderAuthRole            = "X-Auth-Role"
	HeaderAuthRoute           = "X-Auth-Route"
	HeaderAuthSubject         = "X-Auth-Subject"
	headerAuthorization       = "Authorization"
	headerForwardedOrg        = "X-Forwarded-Org"
	headerForwardedUser       = "X-Forwarded-User"
	headerForwardedEmail      = "X-Forwarded-Email"
)

// RevocationChecker is the short-lived device certificate revocation lookup
// (Redis/CRL/OCSP in production). Errors fail closed.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, certSerial string) (bool, error)
}

// DeviceCAStore resolves the trust bundle for one organisation. It is preferred
// over the global DeviceCAs pool in multi-tenant deployments: the org id is
// read from the certificate first, then the chain is verified against that
// org's intermediate CA only. A certificate from org A therefore cannot claim
// org B even if both CAs share a global bundle.
type DeviceCAStore interface {
	CertPool(ctx context.Context, orgID string) (*x509.CertPool, error)
}

// StaticDeviceCAStore is an in-memory DeviceCAStore for tests and small
// self-hosted deployments.
type StaticDeviceCAStore map[string]*x509.CertPool

// CertPool implements DeviceCAStore.
func (s StaticDeviceCAStore) CertPool(_ context.Context, orgID string) (*x509.CertPool, error) {
	if s == nil {
		return nil, nil
	}
	return s[orgID], nil
}

// StaticRevocation is an in-memory revocation checker for tests and small
// self-hosted deployments.
type StaticRevocation map[string]bool

// IsRevoked implements RevocationChecker.
func (s StaticRevocation) IsRevoked(_ context.Context, certSerial string) (bool, error) {
	if s == nil {
		return false, nil
	}
	if revoked, ok := s[certSerial]; ok {
		return revoked, nil
	}
	if revoked, ok := s[strings.ToLower(certSerial)]; ok {
		return revoked, nil
	}
	if revoked, ok := s[strings.ToUpper(certSerial)]; ok {
		return revoked, nil
	}
	return false, nil
}

// Identity is the verified caller identity after the gateway has authenticated
// the request. It is placed in the request context and encoded into the signed
// assertion.
type Identity struct {
	Route       string
	OrgID       string
	DeviceID    string
	CertSerial  string
	CellID      string
	Role        string
	Subject     string
	Email       string
	Certificate *x509.Certificate
	Assertion   string
}

type identityContextKey struct{}

// IdentityFromContext returns the verified identity attached by DeviceAuth,
// AdminAuth, or AssertionAuth.
func IdentityFromContext(ctx context.Context) (*Identity, bool) {
	identity, ok := ctx.Value(identityContextKey{}).(*Identity)
	return identity, ok
}

// Config configures the gateway middleware.
type Config struct {
	// Signer mints the internal assertion. Required at the edge.
	Signer *Signer
	// Verifier checks assertions in downstream services. When nil it is
	// derived from Signer.
	Verifier *Verifier
	// JWT verifies admin OIDC tokens. Required for the admin route.
	JWT *JWTVerifier
	// DeviceCAs is the fallback trust bundle for device client certificates.
	// For multi-tenant deployments use DeviceCAStore instead.
	DeviceCAs *x509.CertPool
	// DeviceCAStore resolves the per-organisation intermediate CA. When set it
	// takes precedence over DeviceCAs.
	DeviceCAStore DeviceCAStore
	// Revocation is optional; when set, errors fail closed.
	Revocation RevocationChecker
	// CellID is recorded in the assertion.
	CellID string
	// TrustForwardedClientCert enables Envoy's X-Forwarded-Client-Cert. It
	// requires ProxySecret to be set, otherwise the header is spoofable.
	TrustForwardedClientCert bool
	// ProxySecret authenticates the trusted proxy on the XFCC path.
	ProxySecret string
	// Clock is injectable for tests.
	Clock func() time.Time
	// Leeway tolerates small clock skew on assertion verification.
	Leeway time.Duration
}

// Middleware implements the device mTLS and admin JWT authentication paths.
type Middleware struct {
	signer        *Signer
	verifier      *Verifier
	jwt           *JWTVerifier
	deviceCAs     *x509.CertPool
	deviceCAStore DeviceCAStore
	revocation    RevocationChecker
	cellID        string
	trustXFCC     bool
	proxySecret   string
	clock         func() time.Time
}

// New validates the configuration and returns a Middleware.
func New(cfg Config) (*Middleware, error) {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Signer == nil && cfg.Verifier == nil {
		return nil, errors.New("gateway: a signer or verifier is required")
	}
	if cfg.TrustForwardedClientCert && strings.TrimSpace(cfg.ProxySecret) == "" {
		return nil, errors.New("gateway: trusting X-Forwarded-Client-Cert requires a proxy secret")
	}

	verifier := cfg.Verifier
	if verifier == nil {
		var err error
		verifier, err = NewVerifier(cfg.Signer.PublicKey(), VerifierOptions{
			Issuer:   cfg.Signer.Issuer(),
			Audience: cfg.Signer.Audience(),
			Leeway:   cfg.Leeway,
			Clock:    cfg.Clock,
		})
		if err != nil {
			return nil, err
		}
	}

	return &Middleware{
		signer:        cfg.Signer,
		verifier:      verifier,
		jwt:           cfg.JWT,
		deviceCAs:     cfg.DeviceCAs,
		deviceCAStore: cfg.DeviceCAStore,
		revocation:    cfg.Revocation,
		cellID:        cfg.CellID,
		trustXFCC:     cfg.TrustForwardedClientCert,
		proxySecret:   cfg.ProxySecret,
		clock:         cfg.Clock,
	}, nil
}

// DeviceAuth authenticates the mTLS client certificate, strips spoofable
// identity headers, and forwards the request with a signed assertion.
func (m *Middleware) DeviceAuth(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := m.authenticateDevice(r)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), identityContextKey{}, identity))
		stripUntrustedHeaders(r.Header)
		r.Header.Set(HeaderGatewayAssertion, identity.Assertion)
		next.ServeHTTP(w, r)
	})
}

// AdminAuth authenticates the OIDC JWT, enforces RBAC, strips spoofable
// identity headers, and forwards the request with a signed assertion.
func (m *Middleware) AdminAuth(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := m.authenticateAdmin(r)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), identityContextKey{}, identity))
		stripUntrustedHeaders(r.Header)
		r.Header.Set(HeaderGatewayAssertion, identity.Assertion)
		next.ServeHTTP(w, r)
	})
}

// ExtAuthzDevice is the HTTP ext_authz endpoint for the Envoy device listener.
// A 200 response carries the assertion in a response header that Envoy copies
// upstream; any other status denies the request.
func (m *Middleware) ExtAuthzDevice() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := m.authenticateDevice(r)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		writeExtAuthzOK(w, identity)
	})
}

// ExtAuthzAdmin is the HTTP ext_authz endpoint for the Envoy admin listener.
func (m *Middleware) ExtAuthzAdmin() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, err := m.authenticateAdmin(r)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		writeExtAuthzOK(w, identity)
	})
}

// AssertionAuth verifies the gateway assertion on a downstream request and
// attaches the identity to the context. Downstream services should use this
// instead of trusting X-Org-Id/X-Device-Id.
func (m *Middleware) AssertionAuth(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(r.Header.Get(HeaderGatewayAssertion))
		if token == "" {
			writeAuthError(w, unauthorized("gateway assertion is missing"))
			return
		}
		assertion, err := m.verifier.Verify(token)
		if err != nil {
			writeAuthError(w, unauthorized("gateway assertion is invalid"))
			return
		}
		identity := identityFromAssertion(assertion)
		identity.Assertion = token
		r = r.WithContext(context.WithValue(r.Context(), identityContextKey{}, identity))
		stripUntrustedHeaders(r.Header)
		r.Header.Set(HeaderGatewayAssertion, token)
		next.ServeHTTP(w, r)
	})
}

func (m *Middleware) authenticateDevice(r *http.Request) (*Identity, error) {
	cert, intermediates, err := m.deviceCertificate(r)
	if err != nil {
		return nil, err
	}

	// The org/device claims are untrusted until the chain verifies. Read them
	// first only to select the tenant-specific CA; a certificate from org A
	// that claims org B will fail verification against org B's CA.
	orgID := auth.ExtractOrgIDFromCertificate(cert)
	if orgID == "" {
		return nil, forbidden("client certificate has no org identity")
	}
	if _, err := uuid.Parse(orgID); err != nil {
		return nil, forbidden("client certificate org identity is invalid")
	}
	deviceID := auth.ExtractDeviceIDFromCertificate(cert)
	if deviceID == "" {
		return nil, forbidden("client certificate has no device identity")
	}

	roots := m.deviceCAs
	if m.deviceCAStore != nil {
		pool, lookupErr := m.deviceCAStore.CertPool(r.Context(), orgID)
		if lookupErr != nil {
			return nil, unavailable("device certificate authority lookup failed")
		}
		if pool == nil {
			return nil, forbidden("no device certificate authority is configured for this organisation")
		}
		roots = pool
	}
	if roots == nil {
		return nil, forbidden("device certificate authority is not configured")
	}

	verifyOptions := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: x509.NewCertPool(),
		CurrentTime:   m.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	for _, intermediate := range intermediates {
		verifyOptions.Intermediates.AddCert(intermediate)
	}
	if _, err := cert.Verify(verifyOptions); err != nil {
		return nil, forbidden("client certificate is not trusted")
	}

	serial := cert.SerialNumber.Text(16)
	if m.revocation != nil {
		revoked, revErr := m.revocation.IsRevoked(r.Context(), serial)
		if revErr != nil {
			return nil, unavailable("certificate revocation check failed")
		}
		if revoked {
			return nil, forbidden("client certificate is revoked")
		}
	}

	if m.signer == nil {
		return nil, internal("assertion signer is not configured")
	}
	token, err := m.signer.Sign(Assertion{
		OrgID:      orgID,
		DeviceID:   deviceID,
		CertSerial: serial,
		CellID:     m.cellID,
		Route:      RouteDevice,
		Subject:    "device:" + deviceID,
	})
	if err != nil {
		return nil, internal("could not mint gateway assertion")
	}

	return &Identity{
		Route:       RouteDevice,
		OrgID:       orgID,
		DeviceID:    deviceID,
		CertSerial:  serial,
		CellID:      m.cellID,
		Subject:     "device:" + deviceID,
		Certificate: cert,
		Assertion:   token,
	}, nil
}

func (m *Middleware) authenticateAdmin(r *http.Request) (*Identity, error) {
	if m.jwt == nil {
		return nil, unauthorized("admin JWT verifier is not configured")
	}
	token, err := bearerToken(r.Header.Get(headerAuthorization))
	if err != nil {
		return nil, unauthorized(err.Error())
	}
	claims, err := m.jwt.Verify(token)
	if err != nil {
		return nil, unauthorized("admin token is invalid")
	}

	role := normaliseRole(claims.Role, claims.Roles...)
	if err := authorizeAdminRequest(role, r.Method, r.URL.Path); err != nil {
		return nil, forbidden("role is not permitted to perform this operation")
	}

	if m.signer == nil {
		return nil, internal("assertion signer is not configured")
	}
	assertion, err := m.signer.Sign(Assertion{
		OrgID:   claims.OrgID,
		CellID:  m.cellID,
		Role:    role,
		Route:   RouteAdmin,
		Subject: claims.Subject,
	})
	if err != nil {
		return nil, internal("could not mint gateway assertion")
	}

	return &Identity{
		Route:     RouteAdmin,
		OrgID:     claims.OrgID,
		CellID:    m.cellID,
		Role:      role,
		Subject:   claims.Subject,
		Email:     claims.Email,
		Assertion: assertion,
	}, nil
}

func (m *Middleware) deviceCertificate(r *http.Request) (*x509.Certificate, []*x509.Certificate, error) {
	if forwarded := strings.TrimSpace(r.Header.Get(HeaderForwardedClientCert)); forwarded != "" {
		if !m.trustXFCC {
			return nil, nil, forbidden("forwarded client certificate is not trusted")
		}
		provided := r.Header.Get(HeaderGatewayProxySecret)
		if subtle.ConstantTimeCompare([]byte(provided), []byte(m.proxySecret)) != 1 {
			return nil, nil, forbidden("forwarded client certificate proxy secret is invalid")
		}
		certs, err := parseXFCC(forwarded)
		if err != nil {
			return nil, nil, forbidden("forwarded client certificate is malformed")
		}
		return certs[0], certs[1:], nil
	}

	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, nil, forbidden("client certificate is required")
	}
	return r.TLS.PeerCertificates[0], r.TLS.PeerCertificates[1:], nil
}

func identityFromAssertion(assertion *Assertion) *Identity {
	return &Identity{
		Route:      assertion.Route,
		OrgID:      assertion.OrgID,
		DeviceID:   assertion.DeviceID,
		CertSerial: assertion.CertSerial,
		CellID:     assertion.CellID,
		Role:       assertion.Role,
		Subject:    assertion.Subject,
	}
}

func bearerToken(header string) (string, error) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("authorization header must be Bearer <token>")
	}
	if parts[1] == "" {
		return "", errors.New("bearer token is empty")
	}
	return parts[1], nil
}

func writeExtAuthzOK(w http.ResponseWriter, identity *Identity) {
	w.Header().Set(HeaderGatewayAssertion, identity.Assertion)
	w.Header().Set(HeaderAuthOrgID, identity.OrgID)
	w.Header().Set(HeaderAuthRoute, identity.Route)
	if identity.DeviceID != "" {
		w.Header().Set(HeaderAuthDeviceID, identity.DeviceID)
	}
	if identity.Role != "" {
		w.Header().Set(HeaderAuthRole, identity.Role)
	}
	if identity.Subject != "" {
		w.Header().Set(HeaderAuthSubject, identity.Subject)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// stripUntrustedHeaders removes every client-controllable header that a
// downstream service might mistakenly trust.
func stripUntrustedHeaders(header http.Header) {
	for _, name := range []string{
		HeaderOrgID,
		HeaderDeviceID,
		HeaderClientCert,
		HeaderForwardedClientCert,
		HeaderGatewayAssertion,
		HeaderGatewayProxySecret,
		HeaderAuthOrgID,
		HeaderAuthDeviceID,
		HeaderAuthRole,
		HeaderAuthRoute,
		HeaderAuthSubject,
		headerForwardedOrg,
		headerForwardedUser,
		headerForwardedEmail,
	} {
		header.Del(name)
	}
}

type authError struct {
	status  int
	code    string
	message string
}

func (e *authError) Error() string { return e.message }

func forbidden(message string) error {
	return &authError{status: http.StatusForbidden, code: "forbidden", message: message}
}

func unauthorized(message string) error {
	return &authError{status: http.StatusUnauthorized, code: "unauthorized", message: message}
}

func unavailable(message string) error {
	return &authError{status: http.StatusServiceUnavailable, code: "unavailable", message: message}
}

func internal(message string) error {
	return &authError{status: http.StatusInternalServerError, code: "internal_error", message: message}
}

func writeAuthError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	message := "authorization failed"
	var authErr *authError
	if errors.As(err, &authErr) {
		status = authErr.status
		code = authErr.code
		message = authErr.message
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}

// parseXFCC extracts the certificate chain from Envoy's
// X-Forwarded-Client-Cert header. Envoy percent-encodes the PEM block.
func parseXFCC(value string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, entry := range splitOutsideQuotes(value, ',') {
		for _, part := range splitOutsideQuotes(entry, ';') {
			key, raw, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "Cert") {
				continue
			}
			raw = strings.TrimSpace(raw)
			if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
				raw = raw[1 : len(raw)-1]
			}
			decoded, err := url.PathUnescape(raw)
			if err != nil {
				return nil, fmt.Errorf("gateway: unescape XFCC certificate: %w", err)
			}
			block, _ := pem.Decode([]byte(decoded))
			if block == nil {
				return nil, errors.New("gateway: XFCC certificate is not PEM")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("gateway: parse XFCC certificate: %w", err)
			}
			certs = append(certs, cert)
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("gateway: XFCC header has no certificate")
	}
	return certs, nil
}

func splitOutsideQuotes(value string, separator rune) []string {
	var parts []string
	var current strings.Builder
	inQuotes := false
	escaped := false
	for _, r := range value {
		switch {
		case escaped:
			current.WriteRune(r)
			escaped = false
		case r == '\\' && inQuotes:
			current.WriteRune(r)
			escaped = true
		case r == '"':
			inQuotes = !inQuotes
			current.WriteRune(r)
		case r == separator && !inQuotes:
			parts = append(parts, current.String())
			current.Reset()
		default:
			current.WriteRune(r)
		}
	}
	parts = append(parts, current.String())
	return parts
}

func (m *Middleware) now() time.Time {
	if m.clock == nil {
		return time.Now()
	}
	return m.clock()
}
