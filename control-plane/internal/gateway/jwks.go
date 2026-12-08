package gateway

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultJWKSCacheTTL  = 15 * time.Minute
	defaultJWKSMinReload = time.Minute
	defaultJWKSTimeout   = 5 * time.Second
	maxJWKSBody          = 1 << 20
)

// JWKSResolver fetches an OIDC provider's JSON Web Key Set and caches the RSA
// signing keys. Unknown key ids trigger a rate-limited refresh so key rotation
// is picked up without a restart, while an attacker cannot force a fetch on
// every request by inventing kid values.
type JWKSResolver struct {
	url       string
	client    *http.Client
	cacheTTL  time.Duration
	minReload time.Duration
	now       func() time.Time

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	KeyType  string `json:"kty"`
	KeyID    string `json:"kid"`
	Use      string `json:"use"`
	Alg      string `json:"alg"`
	Modulus  string `json:"n"`
	Exponent string `json:"e"`
}

// NewJWKSResolver returns a resolver for the provider's JWKS endpoint. HTTPS
// is required; plain HTTP is accepted only for loopback addresses so local
// test providers work without weakening production deployments.
func NewJWKSResolver(rawURL string, client *http.Client) (*JWKSResolver, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("gateway: parse JWKS URL: %w", err)
	}
	if parsed.User != nil {
		return nil, errors.New("gateway: JWKS URL must not contain credentials")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		host := parsed.Hostname()
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return nil, errors.New("gateway: JWKS URL must use https (http is only allowed for loopback)")
			}
		}
	default:
		return nil, fmt.Errorf("gateway: JWKS URL scheme %q is not supported", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("gateway: JWKS URL has no host")
	}
	if client == nil {
		client = &http.Client{Timeout: defaultJWKSTimeout}
	}
	return &JWKSResolver{
		url:       parsed.String(),
		client:    client,
		cacheTTL:  defaultJWKSCacheTTL,
		minReload: defaultJWKSMinReload,
		now:       time.Now,
		keys:      map[string]*rsa.PublicKey{},
	}, nil
}

// Warm fetches the key set eagerly so a misconfigured provider fails at
// startup instead of rejecting the first login.
func (r *JWKSResolver) Warm(ctx context.Context) error {
	if r == nil {
		return errors.New("gateway: JWKS resolver is not configured")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.refreshLocked(ctx)
}

// key returns the RSA key for kid, refreshing the cache when it is stale or
// the id is unknown.
func (r *JWKSResolver) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if r == nil {
		return nil, errors.New("gateway: JWKS resolver is not configured")
	}
	if kid == "" {
		return nil, fmt.Errorf("%w: token header has no kid", ErrTokenInvalid)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	if r.fetchedAt.IsZero() || now.Sub(r.fetchedAt) >= r.cacheTTL {
		if err := r.refreshLocked(ctx); err != nil {
			return nil, err
		}
	}

	if key, ok := r.keys[kid]; ok {
		return key, nil
	}

	// A rotated key is not in the cache yet. Refresh once, but only after the
	// reload cooldown so unknown kids cannot hammer the provider.
	if now.Sub(r.lastAttempt) >= r.minReload {
		if err := r.refreshLocked(ctx); err != nil {
			return nil, err
		}
		if key, ok := r.keys[kid]; ok {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: unknown kid %q", ErrTokenInvalid, kid)
}

func (r *JWKSResolver) refreshLocked(ctx context.Context) error {
	r.lastAttempt = r.now()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return fmt.Errorf("gateway: build JWKS request: %w", err)
	}
	request.Header.Set("Accept", "application/json")

	response, err := r.client.Do(request)
	if err != nil {
		return fmt.Errorf("gateway: fetch JWKS: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
		return fmt.Errorf("gateway: JWKS endpoint returned %s", response.Status)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxJWKSBody+1))
	if err != nil {
		return fmt.Errorf("gateway: read JWKS: %w", err)
	}
	if len(body) > maxJWKSBody {
		return errors.New("gateway: JWKS document is too large")
	}

	var document jwksDocument
	if err := json.Unmarshal(body, &document); err != nil {
		return fmt.Errorf("gateway: decode JWKS: %w", err)
	}
	if len(document.Keys) == 0 {
		return errors.New("gateway: JWKS document contains no keys")
	}

	keys := make(map[string]*rsa.PublicKey, len(document.Keys))
	for _, entry := range document.Keys {
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		if entry.KeyType != "RSA" {
			continue
		}
		if entry.Alg != "" && entry.Alg != JWTAlgRS256 {
			continue
		}
		if entry.KeyID == "" {
			continue
		}
		key, err := rsaKey(entry.Modulus, entry.Exponent)
		if err != nil {
			return fmt.Errorf("gateway: JWKS key %q: %w", entry.KeyID, err)
		}
		if _, duplicate := keys[entry.KeyID]; duplicate {
			return fmt.Errorf("gateway: JWKS has duplicate kid %q", entry.KeyID)
		}
		keys[entry.KeyID] = key
	}
	if len(keys) == 0 {
		return errors.New("gateway: JWKS document contains no usable RS256 signing keys")
	}

	r.keys = keys
	r.fetchedAt = r.now()
	return nil
}

func rsaKey(modulus, exponent string) (*rsa.PublicKey, error) {
	n, err := decodeJWKInteger(modulus)
	if err != nil {
		return nil, fmt.Errorf("modulus: %w", err)
	}
	e, err := decodeJWKInteger(exponent)
	if err != nil {
		return nil, fmt.Errorf("exponent: %w", err)
	}
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > int64(^uint(0)>>1) || e.Int64()%2 == 0 {
		return nil, errors.New("exponent is out of range")
	}
	key := &rsa.PublicKey{N: n, E: int(e.Int64())}
	if key.N.BitLen() < minRSABits {
		return nil, fmt.Errorf("key must be at least %d bits", minRSABits)
	}
	return key, nil
}

func decodeJWKInteger(value string) (*big.Int, error) {
	if value == "" {
		return nil, errors.New("value is empty")
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("value is not base64url")
	}
	if len(raw) == 0 {
		return nil, errors.New("value is empty")
	}
	return new(big.Int).SetBytes(raw), nil
}
