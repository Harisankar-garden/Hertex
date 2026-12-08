// Package gateway implements the API gateway AuthN/AuthZ split described in
// Project Core §4.1.A.
//
// Device traffic is authenticated with short-lived mTLS certificates. Admin
// traffic is authenticated with OIDC/SAML JWTs. Both paths strip any
// client-supplied identity headers and mint a short-lived Ed25519 assertion
// that downstream services verify instead of trusting X-Org-Id/X-Device-Id.
package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// RouteDevice is the mTLS-authenticated device route.
	RouteDevice = "device"
	// RouteAdmin is the OIDC/JWT-authenticated admin route.
	RouteAdmin = "admin"

	// DefaultAssertionIssuer is the default assertion issuer.
	DefaultAssertionIssuer = "endpoint-gateway"
	// DefaultAssertionAudience is the default downstream audience.
	DefaultAssertionAudience = "endpoint-control-plane"

	// DefaultAssertionTTL bounds how long a downstream service can trust an
	// assertion. Keep it short: it is minted per request.
	DefaultAssertionTTL = 60 * time.Second

	maxAssertionSize = 16 * 1024
)

var (
	// ErrAssertionInvalid marks a malformed or tampered assertion.
	ErrAssertionInvalid = errors.New("gateway assertion invalid")
	// ErrAssertionExpired marks an assertion outside its validity window.
	ErrAssertionExpired = errors.New("gateway assertion expired")
	// ErrAssertionAudience marks an assertion for another audience.
	ErrAssertionAudience = errors.New("gateway assertion audience mismatch")
	// ErrAssertionIssuer marks an assertion from another issuer.
	ErrAssertionIssuer = errors.New("gateway assertion issuer mismatch")
)

// Assertion is the Gateway-signed internal identity token. It deliberately
// carries only identity data, never credentials or policy payloads.
type Assertion struct {
	Issuer     string `json:"iss"`
	Audience   string `json:"aud"`
	Subject    string `json:"sub"`
	IssuedAt   int64  `json:"iat"`
	NotBefore  int64  `json:"nbf,omitempty"`
	ExpiresAt  int64  `json:"exp"`
	OrgID      string `json:"org_id"`
	DeviceID   string `json:"device_id,omitempty"`
	CertSerial string `json:"cert_serial,omitempty"`
	CellID     string `json:"cell_id,omitempty"`
	Role       string `json:"role,omitempty"`
	Route      string `json:"route"`
}

// SignerOptions configures assertion minting.
type SignerOptions struct {
	Issuer   string
	Audience string
	TTL      time.Duration
	KeyID    string
	Clock    func() time.Time
}

// Signer mints Ed25519 assertions. The private key must live in a KMS/HSM in
// production; the file-backed helper exists for self-hosted deployments and
// tests.
type Signer struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	issuer     string
	audience   string
	keyID      string
	ttl        time.Duration
	now        func() time.Time
}

// NewSigner validates key material and returns a Signer.
func NewSigner(privateKey ed25519.PrivateKey, opts SignerOptions) (*Signer, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("gateway: assertion private key must be 64 bytes")
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("gateway: assertion private key has no public key")
	}

	opts = normaliseSignerOptions(opts)
	if opts.KeyID == "" {
		opts.KeyID = keyIDFromPublicKey(publicKey)
	}
	return &Signer{
		privateKey: privateKey,
		publicKey:  publicKey,
		issuer:     opts.Issuer,
		audience:   opts.Audience,
		keyID:      opts.KeyID,
		ttl:        opts.TTL,
		now:        opts.Clock,
	}, nil
}

// NewSignerFromSeed derives a Signer from a 32-byte seed.
func NewSignerFromSeed(seed []byte, opts SignerOptions) (*Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("gateway: assertion seed must be 32 bytes")
	}
	return NewSigner(ed25519.NewKeyFromSeed(seed), opts)
}

// GenerateSigner creates a new random signing key.
func GenerateSigner(opts SignerOptions) (*Signer, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("gateway: generate assertion key: %w", err)
	}
	return NewSigner(privateKey, opts)
}

// LoadOrCreateSigner loads a PKCS#8 Ed25519 key from path, creating a 0600 key
// file if it does not exist. Creation is serialised with O_EXCL so two
// processes cannot race into different keys.
func LoadOrCreateSigner(path string, opts SignerOptions) (*Signer, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("gateway: assertion key path is empty")
	}

	for attempt := 0; attempt < 2; attempt++ {
		data, err := os.ReadFile(path)
		if err == nil {
			privateKey, parseErr := ParsePrivateKeyPEM(data)
			if parseErr != nil {
				return nil, parseErr
			}
			return NewSigner(privateKey, opts)
		}
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("gateway: read assertion key: %w", err)
		}

		_, privateKey, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("gateway: generate assertion key: %w", genErr)
		}
		pemData, encErr := EncodePrivateKeyPEM(privateKey)
		if encErr != nil {
			return nil, encErr
		}
		if mkErr := os.MkdirAll(filepath.Dir(path), 0o700); mkErr != nil {
			return nil, fmt.Errorf("gateway: create assertion key directory: %w", mkErr)
		}

		file, openErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(openErr) {
			// Another process won the race; reload its key.
			continue
		}
		if openErr != nil {
			return nil, fmt.Errorf("gateway: create assertion key: %w", openErr)
		}
		if _, writeErr := file.Write(pemData); writeErr != nil {
			_ = file.Close()
			return nil, fmt.Errorf("gateway: write assertion key: %w", writeErr)
		}
		if syncErr := file.Sync(); syncErr != nil {
			_ = file.Close()
			return nil, fmt.Errorf("gateway: sync assertion key: %w", syncErr)
		}
		if closeErr := file.Close(); closeErr != nil {
			return nil, fmt.Errorf("gateway: close assertion key: %w", closeErr)
		}
		return NewSigner(privateKey, opts)
	}

	return nil, errors.New("gateway: could not create assertion key")
}

func normaliseSignerOptions(opts SignerOptions) SignerOptions {
	if opts.Issuer == "" {
		opts.Issuer = DefaultAssertionIssuer
	}
	if opts.Audience == "" {
		opts.Audience = DefaultAssertionAudience
	}
	if opts.TTL <= 0 {
		opts.TTL = DefaultAssertionTTL
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return opts
}

// PublicKey returns the Ed25519 public key downstream verifiers need.
func (s *Signer) PublicKey() ed25519.PublicKey {
	if s == nil {
		return nil
	}
	return append(ed25519.PublicKey(nil), s.publicKey...)
}

// Issuer returns the configured issuer.
func (s *Signer) Issuer() string { return s.issuer }

// Audience returns the configured audience.
func (s *Signer) Audience() string { return s.audience }

// KeyID returns the key identifier placed in the assertion header.
func (s *Signer) KeyID() string { return s.keyID }

// TTL returns the assertion lifetime.
func (s *Signer) TTL() time.Duration { return s.ttl }

// Sign fills in defaults and returns a compact EdDSA assertion.
func (s *Signer) Sign(assertion Assertion) (string, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return "", errors.New("gateway: signer is not configured")
	}
	if strings.TrimSpace(assertion.OrgID) == "" {
		return "", fmt.Errorf("%w: org_id is required", ErrAssertionInvalid)
	}
	if assertion.Route != RouteDevice && assertion.Route != RouteAdmin {
		return "", fmt.Errorf("%w: unknown route %q", ErrAssertionInvalid, assertion.Route)
	}
	if assertion.Route == RouteDevice && strings.TrimSpace(assertion.DeviceID) == "" {
		return "", fmt.Errorf("%w: device_id is required for device assertions", ErrAssertionInvalid)
	}

	now := s.now().UTC()
	if assertion.Issuer == "" {
		assertion.Issuer = s.issuer
	}
	if assertion.Audience == "" {
		assertion.Audience = s.audience
	}
	if assertion.IssuedAt == 0 {
		assertion.IssuedAt = now.Unix()
	}
	if assertion.NotBefore == 0 {
		assertion.NotBefore = assertion.IssuedAt
	}
	if assertion.ExpiresAt == 0 {
		assertion.ExpiresAt = now.Add(s.ttl).Unix()
	}
	if assertion.Subject == "" {
		if assertion.Route == RouteDevice {
			assertion.Subject = "device:" + assertion.DeviceID
		} else {
			assertion.Subject = "admin"
		}
	}

	header := map[string]string{
		"alg": "EdDSA",
		"typ": "JWT",
	}
	if s.keyID != "" {
		header["kid"] = s.keyID
	}
	return signCompact(s.privateKey, header, assertion)
}

// VerifierOptions configures assertion verification.
type VerifierOptions struct {
	Issuer   string
	Audience string
	Leeway   time.Duration
	Clock    func() time.Time
}

// Verifier checks assertions minted by a Signer.
type Verifier struct {
	publicKey ed25519.PublicKey
	issuer    string
	audience  string
	leeway    time.Duration
	now       func() time.Time
}

// NewVerifier returns a verifier for the supplied public key.
func NewVerifier(publicKey ed25519.PublicKey, opts VerifierOptions) (*Verifier, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("gateway: assertion public key must be 32 bytes")
	}
	if opts.Leeway < 0 {
		opts.Leeway = 0
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return &Verifier{
		publicKey: append(ed25519.PublicKey(nil), publicKey...),
		issuer:    opts.Issuer,
		audience:  opts.Audience,
		leeway:    opts.Leeway,
		now:       opts.Clock,
	}, nil
}

// Verify returns the assertion after checking the signature, issuer, audience,
// and validity window.
func (v *Verifier) Verify(token string) (*Assertion, error) {
	if v == nil || len(v.publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("gateway: assertion verifier is not configured")
	}

	var assertion Assertion
	if _, err := verifyCompact(v.publicKey, token, &assertion); err != nil {
		return nil, err
	}
	if v.issuer != "" && assertion.Issuer != v.issuer {
		return nil, fmt.Errorf("%w: got %q", ErrAssertionIssuer, assertion.Issuer)
	}
	if v.audience != "" && assertion.Audience != v.audience {
		return nil, fmt.Errorf("%w: got %q", ErrAssertionAudience, assertion.Audience)
	}
	if assertion.ExpiresAt == 0 {
		return nil, fmt.Errorf("%w: exp is required", ErrAssertionInvalid)
	}
	if strings.TrimSpace(assertion.OrgID) == "" {
		return nil, fmt.Errorf("%w: org_id is required", ErrAssertionInvalid)
	}

	now := v.now().UTC()
	if now.After(time.Unix(assertion.ExpiresAt, 0).Add(v.leeway)) {
		return nil, ErrAssertionExpired
	}
	if assertion.NotBefore != 0 && now.Add(v.leeway).Before(time.Unix(assertion.NotBefore, 0)) {
		return nil, fmt.Errorf("%w: not yet valid", ErrAssertionInvalid)
	}
	if assertion.IssuedAt != 0 && time.Unix(assertion.IssuedAt, 0).After(now.Add(v.leeway)) {
		return nil, fmt.Errorf("%w: issued in the future", ErrAssertionInvalid)
	}
	return &assertion, nil
}

func signCompact(privateKey ed25519.PrivateKey, header, claims interface{}) (string, error) {
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("gateway: marshal assertion header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("gateway: marshal assertion claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	signature := ed25519.Sign(privateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func verifyCompact(publicKey ed25519.PublicKey, token string, claims interface{}) (map[string]interface{}, error) {
	if len(token) == 0 {
		return nil, fmt.Errorf("%w: empty token", ErrAssertionInvalid)
	}
	if len(token) > maxAssertionSize {
		return nil, fmt.Errorf("%w: token too large", ErrAssertionInvalid)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: compact serialization requires three parts", ErrAssertionInvalid)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed header", ErrAssertionInvalid)
	}
	var header map[string]interface{}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: malformed header JSON", ErrAssertionInvalid)
	}
	alg, _ := header["alg"].(string)
	if alg != "EdDSA" {
		return nil, fmt.Errorf("%w: unsupported alg %q", ErrAssertionInvalid, alg)
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: malformed signature", ErrAssertionInvalid)
	}
	if !ed25519.Verify(publicKey, []byte(parts[0]+"."+parts[1]), signature) {
		return nil, fmt.Errorf("%w: signature mismatch", ErrAssertionInvalid)
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed claims", ErrAssertionInvalid)
	}
	if err := json.Unmarshal(claimsBytes, claims); err != nil {
		return nil, fmt.Errorf("%w: malformed claims JSON", ErrAssertionInvalid)
	}
	return header, nil
}

// ParsePrivateKeyPEM parses a PKCS#8 Ed25519 private key.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("gateway: no PEM block in assertion key")
	}

	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("gateway: parse PKCS#8 assertion key: %w", err)
		}
		privateKey, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("gateway: assertion key is not Ed25519")
		}
		return privateKey, nil
	case "ED25519 PRIVATE KEY":
		switch len(block.Bytes) {
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(block.Bytes), nil
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(block.Bytes), nil
		default:
			return nil, errors.New("gateway: malformed Ed25519 private key")
		}
	default:
		return nil, fmt.Errorf("gateway: unsupported assertion key PEM type %q", block.Type)
	}
}

// ParsePublicKeyPEM parses a PKIX Ed25519 public key.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("gateway: no PEM block in assertion public key")
	}
	switch block.Type {
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("gateway: parse assertion public key: %w", err)
		}
		publicKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("gateway: assertion public key is not Ed25519")
		}
		return publicKey, nil
	case "ED25519 PUBLIC KEY":
		if len(block.Bytes) != ed25519.PublicKeySize {
			return nil, errors.New("gateway: malformed Ed25519 public key")
		}
		return ed25519.PublicKey(block.Bytes), nil
	default:
		return nil, fmt.Errorf("gateway: unsupported assertion public key PEM type %q", block.Type)
	}
}

// EncodePrivateKeyPEM serialises an Ed25519 private key as PKCS#8 PEM.
func EncodePrivateKeyPEM(privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("gateway: assertion private key must be 64 bytes")
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("gateway: marshal assertion key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// EncodePublicKeyPEM serialises an Ed25519 public key as PKIX PEM.
func EncodePublicKeyPEM(publicKey ed25519.PublicKey) ([]byte, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("gateway: assertion public key must be 32 bytes")
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("gateway: marshal assertion public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func keyIDFromPublicKey(publicKey ed25519.PublicKey) string {
	if len(publicKey) == 0 {
		return ""
	}
	sum := sha256.Sum256(publicKey)
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}
