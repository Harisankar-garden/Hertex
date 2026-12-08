package gateway

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// JWTAlgHS256 is the shared-secret algorithm used for local/simple OIDC
	// deployments.
	JWTAlgHS256 = "HS256"
	// JWTAlgRS256 is the RSA algorithm used by most OIDC providers.
	JWTAlgRS256 = "RS256"

	defaultMaxJWTSize = 16 * 1024
	minHS256Secret    = 32
	minRSABits        = 2048
)

var (
	// ErrTokenInvalid marks a malformed, unsigned, or wrongly-signed JWT.
	ErrTokenInvalid = errors.New("jwt invalid")
	// ErrTokenExpired marks a JWT outside its validity window.
	ErrTokenExpired = errors.New("jwt expired")
	// ErrTokenNotYetValid marks a JWT used before its nbf time.
	ErrTokenNotYetValid = errors.New("jwt not yet valid")
	// ErrTokenAudience marks a JWT for another audience.
	ErrTokenAudience = errors.New("jwt audience mismatch")
	// ErrTokenIssuer marks a JWT from another issuer.
	ErrTokenIssuer = errors.New("jwt issuer mismatch")
	// ErrTokenOrg marks a JWT without a usable org_id claim.
	ErrTokenOrg = errors.New("jwt missing org claim")
)

// JWTOptions configures admin JWT verification.
type JWTOptions struct {
	Issuer       string
	Audiences    []string
	Leeway       time.Duration
	Clock        func() time.Time
	MaxTokenSize int
}

// JWTClaims is the validated subset of an OIDC JWT the gateway needs.
type JWTClaims struct {
	Subject   string
	Issuer    string
	Audience  []string
	ExpiresAt time.Time
	NotBefore time.Time
	IssuedAt  time.Time
	OrgID     string
	Role      string
	Roles     []string
	Email     string
	Scopes    []string
	Raw       map[string]interface{}
}

// JWTVerifier validates HS256 or RS256 admin JWTs. Only the configured
// algorithm is accepted, which prevents "alg" confusion attacks.
type JWTVerifier struct {
	algorithm    string
	hmacKey      []byte
	rsaKey       *rsa.PublicKey
	jwks         *JWKSResolver
	issuer       string
	audiences    []string
	leeway       time.Duration
	maxTokenSize int
	now          func() time.Time
}

// NewHS256Verifier returns an HMAC-SHA256 verifier. The secret must be at least
// 32 bytes.
func NewHS256Verifier(secret []byte, opts JWTOptions) (*JWTVerifier, error) {
	if len(secret) < minHS256Secret {
		return nil, fmt.Errorf("gateway: HS256 secret must be at least %d bytes", minHS256Secret)
	}
	verifier := newJWTVerifier(JWTAlgHS256, opts)
	verifier.hmacKey = append([]byte(nil), secret...)
	return verifier, nil
}

// NewRS256Verifier returns an RSA-SHA256 verifier. The key must be at least
// 2048 bits.
func NewRS256Verifier(publicKey *rsa.PublicKey, opts JWTOptions) (*JWTVerifier, error) {
	if publicKey == nil {
		return nil, errors.New("gateway: RS256 public key is nil")
	}
	if publicKey.N.BitLen() < minRSABits {
		return nil, fmt.Errorf("gateway: RS256 key must be at least %d bits", minRSABits)
	}
	verifier := newJWTVerifier(JWTAlgRS256, opts)
	verifier.rsaKey = publicKey
	return verifier, nil
}

// NewJWKSVerifier returns an RS256 verifier backed by an OIDC provider's JWKS
// endpoint. Keys are selected by the token's kid and refreshed on rotation.
// Call Warm before serving traffic to fail fast on a bad endpoint.
func NewJWKSVerifier(jwksURL string, opts JWTOptions, client *http.Client) (*JWTVerifier, error) {
	resolver, err := NewJWKSResolver(jwksURL, client)
	if err != nil {
		return nil, err
	}
	verifier := newJWTVerifier(JWTAlgRS256, opts)
	verifier.jwks = resolver
	return verifier, nil
}

// Warm populates the JWKS cache. It is a no-op for static-key verifiers.
func (v *JWTVerifier) Warm(ctx context.Context) error {
	if v == nil || v.jwks == nil {
		return nil
	}
	return v.jwks.Warm(ctx)
}

func newJWTVerifier(algorithm string, opts JWTOptions) *JWTVerifier {
	if opts.Leeway < 0 {
		opts.Leeway = 0
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.MaxTokenSize <= 0 {
		opts.MaxTokenSize = defaultMaxJWTSize
	}
	audiences := make([]string, 0, len(opts.Audiences))
	for _, audience := range opts.Audiences {
		if audience = strings.TrimSpace(audience); audience != "" {
			audiences = append(audiences, audience)
		}
	}
	return &JWTVerifier{
		algorithm:    algorithm,
		issuer:       opts.Issuer,
		audiences:    audiences,
		leeway:       opts.Leeway,
		maxTokenSize: opts.MaxTokenSize,
		now:          opts.Clock,
	}
}

// Verify validates the compact JWT and returns its claims.
func (v *JWTVerifier) Verify(token string) (*JWTClaims, error) {
	if v == nil {
		return nil, errors.New("gateway: JWT verifier is not configured")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("%w: empty token", ErrTokenInvalid)
	}
	if len(token) > v.maxTokenSize {
		return nil, fmt.Errorf("%w: token too large", ErrTokenInvalid)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: compact serialization requires three parts", ErrTokenInvalid)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed header", ErrTokenInvalid)
	}
	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
		KeyID     string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("%w: malformed header JSON", ErrTokenInvalid)
	}
	if header.Algorithm != v.algorithm {
		return nil, fmt.Errorf("%w: alg %q is not accepted", ErrTokenInvalid, header.Algorithm)
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed signature", ErrTokenInvalid)
	}
	if err := v.verifySignature([]byte(parts[0]+"."+parts[1]), signature, header.KeyID); err != nil {
		return nil, err
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: malformed payload", ErrTokenInvalid)
	}
	var payload jwtPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("%w: malformed payload JSON", ErrTokenInvalid)
	}

	claims, err := v.validatePayload(&payload)
	if err != nil {
		return nil, err
	}
	return claims, nil
}

func (v *JWTVerifier) verifySignature(signingInput, signature []byte, keyID string) error {
	switch v.algorithm {
	case JWTAlgHS256:
		mac := hmac.New(sha256.New, v.hmacKey)
		_, _ = mac.Write(signingInput)
		if !hmac.Equal(mac.Sum(nil), signature) {
			return fmt.Errorf("%w: signature mismatch", ErrTokenInvalid)
		}
		return nil
	case JWTAlgRS256:
		key := v.rsaKey
		if v.jwks != nil {
			resolved, err := v.jwks.key(context.Background(), keyID)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrTokenInvalid, err)
			}
			key = resolved
		}
		if key == nil {
			return fmt.Errorf("%w: no RSA key configured", ErrTokenInvalid)
		}
		digest := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
			return fmt.Errorf("%w: signature mismatch", ErrTokenInvalid)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported algorithm", ErrTokenInvalid)
	}
}

func (v *JWTVerifier) validatePayload(payload *jwtPayload) (*JWTClaims, error) {
	now := v.now().UTC()

	expiresAt, err := unixSeconds("exp", payload.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if expiresAt.IsZero() {
		return nil, fmt.Errorf("%w: exp is required", ErrTokenInvalid)
	}
	if now.After(expiresAt.Add(v.leeway)) {
		return nil, ErrTokenExpired
	}

	notBefore, err := unixSeconds("nbf", payload.NotBefore)
	if err != nil {
		return nil, err
	}
	if !notBefore.IsZero() && now.Add(v.leeway).Before(notBefore) {
		return nil, ErrTokenNotYetValid
	}

	issuedAt, err := unixSeconds("iat", payload.IssuedAt)
	if err != nil {
		return nil, err
	}
	if !issuedAt.IsZero() && issuedAt.After(now.Add(v.leeway)) {
		return nil, fmt.Errorf("%w: iat is in the future", ErrTokenInvalid)
	}

	if v.issuer != "" && payload.Issuer != v.issuer {
		return nil, fmt.Errorf("%w: got %q", ErrTokenIssuer, payload.Issuer)
	}
	if len(v.audiences) > 0 && !audienceMatches(payload.Audience, v.audiences) {
		return nil, fmt.Errorf("%w: got %v", ErrTokenAudience, []string(payload.Audience))
	}

	orgID := strings.TrimSpace(payload.OrgID)
	if orgID == "" {
		orgID = strings.TrimSpace(payload.Org)
	}
	if orgID == "" {
		return nil, ErrTokenOrg
	}
	if _, err := uuid.Parse(orgID); err != nil {
		return nil, fmt.Errorf("%w: org_id is not a UUID", ErrTokenOrg)
	}

	roles := append([]string(nil), payload.Roles...)
	if len(roles) == 0 && strings.TrimSpace(payload.Role) != "" {
		roles = []string{payload.Role}
	}
	role := ""
	for _, candidate := range roles {
		if candidate = strings.ToLower(strings.TrimSpace(candidate)); candidate != "" {
			role = candidate
			break
		}
	}

	scopes := append([]string(nil), payload.SCP...)
	if len(scopes) == 0 && strings.TrimSpace(payload.Scope) != "" {
		scopes = strings.Fields(payload.Scope)
	}

	return &JWTClaims{
		Subject:   payload.Subject,
		Issuer:    payload.Issuer,
		Audience:  append([]string(nil), payload.Audience...),
		ExpiresAt: expiresAt,
		NotBefore: notBefore,
		IssuedAt:  issuedAt,
		OrgID:     orgID,
		Role:      role,
		Roles:     roles,
		Email:     payload.Email,
		Scopes:    scopes,
		Raw:       payload.Raw,
	}, nil
}

func unixSeconds(name string, value float64) (time.Time, error) {
	if value == 0 {
		return time.Time{}, nil
	}
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > math.MaxInt64 {
		return time.Time{}, fmt.Errorf("%w: invalid %s", ErrTokenInvalid, name)
	}
	seconds := int64(value)
	if float64(seconds) != value {
		return time.Time{}, fmt.Errorf("%w: %s must be an integer", ErrTokenInvalid, name)
	}
	return time.Unix(seconds, 0).UTC(), nil
}

func audienceMatches(actual, expected []string) bool {
	for _, want := range expected {
		for _, got := range actual {
			if got == want {
				return true
			}
		}
	}
	return false
}

// ParseRSAPublicKeyPEM parses a PKIX or PKCS#1 RSA public key.
func ParseRSAPublicKeyPEM(data []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("gateway: no PEM block in RSA public key")
	}

	if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if rsaKey, ok := key.(*rsa.PublicKey); ok {
			return rsaKey, nil
		}
		return nil, errors.New("gateway: public key is not RSA")
	}
	if rsaKey, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return rsaKey, nil
	}
	return nil, errors.New("gateway: could not parse RSA public key")
}

// jwtPayload mirrors the OIDC claims we consume. Audience, role, and scp are
// accepted as either a string or an array, as real providers do both.
type jwtPayload struct {
	Subject   string          `json:"sub"`
	Issuer    string          `json:"iss"`
	Audience  stringOrStrings `json:"aud"`
	ExpiresAt float64         `json:"exp"`
	NotBefore float64         `json:"nbf"`
	IssuedAt  float64         `json:"iat"`
	OrgID     string          `json:"org_id"`
	Org       string          `json:"org"`
	Role      string          `json:"role"`
	Roles     stringOrStrings `json:"roles"`
	Email     string          `json:"email"`
	Scope     string          `json:"scope"`
	SCP       stringOrStrings `json:"scp"`
	Raw       map[string]interface{}
}

// UnmarshalJSON keeps the raw claim map for auditing while decoding known
// fields.
func (p *jwtPayload) UnmarshalJSON(data []byte) error {
	type plain jwtPayload
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*p = jwtPayload(decoded)
	p.Raw = raw
	return nil
}

type stringOrStrings []string

func (s *stringOrStrings) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		*s = nil
		return nil
	}
	if data[0] == '"' {
		var value string
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		if value == "" {
			*s = nil
		} else {
			*s = []string{value}
		}
		return nil
	}
	var values []string
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	*s = values
	return nil
}
