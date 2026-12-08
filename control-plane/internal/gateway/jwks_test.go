package gateway

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// jwksFixture is a test OIDC provider serving a mutable key set.
type jwksFixture struct {
	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetches int
	status  int
	body    string
}

func newJWKSFixture(t *testing.T, keys map[string]*rsa.PublicKey) *jwksFixture {
	t.Helper()
	return &jwksFixture{keys: keys, status: http.StatusOK}
}

func (f *jwksFixture) setKeys(keys map[string]*rsa.PublicKey) {
	f.mu.Lock()
	f.keys = keys
	f.mu.Unlock()
}

func (f *jwksFixture) setResponse(status int, body string) {
	f.mu.Lock()
	f.status = status
	f.body = body
	f.mu.Unlock()
}

func (f *jwksFixture) fetchCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches
}

func (f *jwksFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetches++
	if f.status != http.StatusOK {
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(`{"error":"unavailable"}`))
		return
	}
	if f.body != "" {
		_, _ = w.Write([]byte(f.body))
		return
	}
	document := map[string]interface{}{"keys": make([]map[string]string, 0, len(f.keys))}
	for kid, key := range f.keys {
		document["keys"] = append(document["keys"].([]map[string]string), map[string]string{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": JWTAlgRS256,
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(document)
}

func newJWKSVerifier(t *testing.T, fixture *jwksFixture) (*JWTVerifier, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(fixture)
	t.Cleanup(server.Close)

	verifier, err := NewJWKSVerifier(server.URL, JWTOptions{
		Issuer:    testIssuer,
		Audiences: []string{testAudience},
		Clock:     func() time.Time { return testNow },
	}, server.Client())
	if err != nil {
		t.Fatalf("new JWKS verifier: %v", err)
	}
	return verifier, server
}

func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

func signRS256WithKid(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]interface{}) string {
	t.Helper()
	return signJWT(t, map[string]string{"alg": JWTAlgRS256, "typ": "JWT", "kid": kid}, claims, func(input []byte) []byte {
		digest := sha256.Sum256(input)
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("sign RS256 token: %v", err)
		}
		return signature
	})
}

func TestJWKSVerifierSelectsKeyByKid(t *testing.T) {
	key := mustRSAKey(t)
	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{"key-1": &key.PublicKey})
	verifier, _ := newJWKSVerifier(t, fixture)

	if err := verifier.Warm(context.Background()); err != nil {
		t.Fatalf("warm JWKS: %v", err)
	}
	claims, err := verifier.Verify(signRS256WithKid(t, key, "key-1", adminClaims(RoleAdmin)))
	if err != nil {
		t.Fatalf("verify JWKS token: %v", err)
	}
	if claims.OrgID != testOrg || claims.Role != RoleAdmin {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if fixture.fetchCount() != 1 {
		t.Fatalf("JWKS fetches = %d, want 1", fixture.fetchCount())
	}
}

func TestJWKSVerifierRefreshesOnUnknownKid(t *testing.T) {
	first := mustRSAKey(t)
	second := mustRSAKey(t)
	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{"key-1": &first.PublicKey})
	verifier, _ := newJWKSVerifier(t, fixture)
	verifier.jwks.minReload = 0
	verifier.jwks.cacheTTL = 0

	if err := verifier.Warm(context.Background()); err != nil {
		t.Fatalf("warm JWKS: %v", err)
	}

	// A token for a newly rotated key forces one refresh and then verifies.
	fixture.setKeys(map[string]*rsa.PublicKey{"key-2": &second.PublicKey})
	claims, err := verifier.Verify(signRS256WithKid(t, second, "key-2", adminClaims(RoleOperator)))
	if err != nil {
		t.Fatalf("verify rotated key: %v", err)
	}
	if claims.Role != RoleOperator {
		t.Fatalf("role = %q, want %q", claims.Role, RoleOperator)
	}
}

func TestJWKSVerifierRateLimitsUnknownKid(t *testing.T) {
	key := mustRSAKey(t)
	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{"key-1": &key.PublicKey})
	verifier, _ := newJWKSVerifier(t, fixture)
	verifier.jwks.minReload = 24 * time.Hour

	if err := verifier.Warm(context.Background()); err != nil {
		t.Fatalf("warm JWKS: %v", err)
	}
	fetches := fixture.fetchCount()

	_, err := verifier.Verify(signRS256WithKid(t, key, "invented", adminClaims(RoleAdmin)))
	if !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unknown kid error = %v, want ErrTokenInvalid", err)
	}
	if fixture.fetchCount() != fetches {
		t.Fatalf("JWKS fetches = %d, want no refresh (%d)", fixture.fetchCount(), fetches)
	}
}

func TestJWKSVerifierRequiresKid(t *testing.T) {
	key := mustRSAKey(t)
	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{"key-1": &key.PublicKey})
	verifier, _ := newJWKSVerifier(t, fixture)

	token := signJWT(t, map[string]string{"alg": JWTAlgRS256, "typ": "JWT"}, adminClaims(RoleAdmin), func(input []byte) []byte {
		digest := sha256.Sum256(input)
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return signature
	})
	_, err := verifier.Verify(token)
	if !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("missing kid error = %v, want ErrTokenInvalid", err)
	}
}

func TestJWKSVerifierRejectsAlgorithmConfusion(t *testing.T) {
	key := mustRSAKey(t)
	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{"key-1": &key.PublicKey})
	verifier, _ := newJWKSVerifier(t, fixture)

	// HS256 must be rejected even when the token carries a valid kid.
	token := signHS256(t, testHS256Secret, adminClaims(RoleAdmin))
	if _, err := verifier.Verify(token); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("HS256 token error = %v, want ErrTokenInvalid", err)
	}
}

func TestJWKSVerifierWarmFailsOnBadProvider(t *testing.T) {
	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{})
	fixture.setResponse(http.StatusInternalServerError, "")
	verifier, _ := newJWKSVerifier(t, fixture)

	if err := verifier.Warm(context.Background()); err == nil {
		t.Fatal("expected Warm to fail on a 500 response")
	}

	key := mustRSAKey(t)
	_, err := verifier.Verify(signRS256WithKid(t, key, "key-1", adminClaims(RoleAdmin)))
	if !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unreachable JWKS error = %v, want ErrTokenInvalid", err)
	}
}

func TestJWKSVerifierRejectsWeakOrMalformedKeys(t *testing.T) {
	weak := mustRSAKey(t)
	weak.PublicKey.N = new(big.Int).Lsh(big.NewInt(1), 1023)

	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{"weak": &weak.PublicKey})
	verifier, _ := newJWKSVerifier(t, fixture)
	if err := verifier.Warm(context.Background()); err == nil {
		t.Fatal("expected Warm to reject a 1024-bit key")
	}

	fixture.setResponse(http.StatusOK, `{"keys":[]}`)
	if err := verifier.Warm(context.Background()); err == nil {
		t.Fatal("expected Warm to reject an empty key set")
	}

	valid := mustRSAKey(t)
	modulus := base64.RawURLEncoding.EncodeToString(valid.N.Bytes())
	exponent := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(valid.E)).Bytes())
	duplicate := fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"dup","n":%q,"e":%q},{"kty":"RSA","kid":"dup","n":%q,"e":%q}]}`,
		modulus, exponent, modulus, exponent)
	fixture.setResponse(http.StatusOK, duplicate)
	if err := verifier.Warm(context.Background()); err == nil {
		t.Fatal("expected Warm to reject duplicate kids")
	}

	fixture.setResponse(http.StatusOK, `not json`)
	if err := verifier.Warm(context.Background()); err == nil {
		t.Fatal("expected Warm to reject malformed JSON")
	}
}

func TestNewJWKSVerifierRequiresSecureURL(t *testing.T) {
	options := JWTOptions{Issuer: testIssuer}

	if _, err := NewJWKSVerifier("http://idp.example.test/jwks", options, nil); err == nil {
		t.Fatal("expected plain HTTP to a public host to be rejected")
	}
	if _, err := NewJWKSVerifier("http://127.0.0.1:9999/jwks", options, nil); err != nil {
		t.Fatalf("loopback HTTP should be allowed for local providers: %v", err)
	}
	if _, err := NewJWKSVerifier("https://idp.example.test/jwks", options, nil); err != nil {
		t.Fatalf("https JWKS URL: %v", err)
	}
	if _, err := NewJWKSVerifier("ftp://idp.example.test/jwks", options, nil); err == nil {
		t.Fatal("expected unsupported URL scheme to be rejected")
	}
	if _, err := NewJWKSVerifier("https://user:pass@idp.example.test/jwks", options, nil); err == nil {
		t.Fatal("expected credentials in the JWKS URL to be rejected")
	}
}

func TestJWKSResolverRefreshesExpiredCache(t *testing.T) {
	first := mustRSAKey(t)
	second := mustRSAKey(t)
	fixture := newJWKSFixture(t, map[string]*rsa.PublicKey{"key-1": &first.PublicKey})
	verifier, _ := newJWKSVerifier(t, fixture)
	verifier.jwks.cacheTTL = 0

	if err := verifier.Warm(context.Background()); err != nil {
		t.Fatalf("warm JWKS: %v", err)
	}
	fixture.setKeys(map[string]*rsa.PublicKey{"key-2": &second.PublicKey})

	// The stale cache must be replaced before looking up the key.
	if _, err := verifier.Verify(signRS256WithKid(t, second, "key-2", adminClaims(RoleAdmin))); err != nil {
		t.Fatalf("verify after cache expiry: %v", err)
	}
	if fixture.fetchCount() < 2 {
		t.Fatalf("JWKS fetches = %d, want at least 2", fixture.fetchCount())
	}
}

func TestJWKSResolverWarmRequiresResolver(t *testing.T) {
	var resolver *JWKSResolver
	if err := resolver.Warm(context.Background()); err == nil {
		t.Fatal("expected a nil resolver to fail")
	}
}
