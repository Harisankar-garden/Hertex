package gateway

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

func TestJWTVerifyHS256(t *testing.T) {
	verifier := newTestJWTVerifier(t)
	token := signHS256(t, testHS256Secret, adminClaims(RoleAdmin))

	claims, err := verifier.Verify(token)
	if err != nil {
		t.Fatalf("verify JWT: %v", err)
	}
	if claims.OrgID != testOrg {
		t.Errorf("org_id = %q, want %q", claims.OrgID, testOrg)
	}
	if claims.Role != RoleAdmin {
		t.Errorf("role = %q, want %q", claims.Role, RoleAdmin)
	}
	if claims.Subject != "user-123" {
		t.Errorf("sub = %q, want user-123", claims.Subject)
	}
	if claims.Email != "admin@example.test" {
		t.Errorf("email = %q, want admin@example.test", claims.Email)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != testAudience {
		t.Errorf("aud = %v, want [%s]", claims.Audience, testAudience)
	}
	if want := time.Unix(testNow.Add(time.Hour).Unix(), 0).UTC(); !claims.ExpiresAt.Equal(want) {
		t.Errorf("exp = %v, want %v", claims.ExpiresAt, want)
	}
}

func TestJWTRejectsInvalidTokens(t *testing.T) {
	verifier := newTestJWTVerifier(t)

	tests := []struct {
		name   string
		token  func(t *testing.T) string
		target error
	}{
		{
			name: "missing org",
			token: func(t *testing.T) string {
				claims := adminClaims(RoleAdmin)
				delete(claims, "org_id")
				return signHS256(t, testHS256Secret, claims)
			},
			target: ErrTokenOrg,
		},
		{
			name: "non-UUID org",
			token: func(t *testing.T) string {
				claims := adminClaims(RoleAdmin)
				claims["org_id"] = "not-a-uuid"
				return signHS256(t, testHS256Secret, claims)
			},
			target: ErrTokenOrg,
		},
		{
			name: "expired",
			token: func(t *testing.T) string {
				claims := adminClaims(RoleAdmin)
				claims["exp"] = testNow.Add(-time.Minute).Unix()
				return signHS256(t, testHS256Secret, claims)
			},
			target: ErrTokenExpired,
		},
		{
			name: "missing exp",
			token: func(t *testing.T) string {
				claims := adminClaims(RoleAdmin)
				delete(claims, "exp")
				return signHS256(t, testHS256Secret, claims)
			},
			target: ErrTokenInvalid,
		},
		{
			name: "not yet valid",
			token: func(t *testing.T) string {
				claims := adminClaims(RoleAdmin)
				claims["nbf"] = testNow.Add(time.Minute).Unix()
				return signHS256(t, testHS256Secret, claims)
			},
			target: ErrTokenNotYetValid,
		},
		{
			name: "wrong issuer",
			token: func(t *testing.T) string {
				claims := adminClaims(RoleAdmin)
				claims["iss"] = "https://evil.example.test"
				return signHS256(t, testHS256Secret, claims)
			},
			target: ErrTokenIssuer,
		},
		{
			name: "wrong audience",
			token: func(t *testing.T) string {
				claims := adminClaims(RoleAdmin)
				claims["aud"] = "other-api"
				return signHS256(t, testHS256Secret, claims)
			},
			target: ErrTokenAudience,
		},
		{
			name: "wrong secret",
			token: func(t *testing.T) string {
				return signHS256(t, "ffffffffffffffffffffffffffffffff", adminClaims(RoleAdmin))
			},
			target: ErrTokenInvalid,
		},
		{
			name: "alg none",
			token: func(t *testing.T) string {
				return signJWT(t, map[string]string{"alg": "none", "typ": "JWT"}, adminClaims(RoleAdmin), func([]byte) []byte {
					return nil
				})
			},
			target: ErrTokenInvalid,
		},
		{
			name:   "malformed",
			token:  func(t *testing.T) string { return "not-a-jwt" },
			target: ErrTokenInvalid,
		},
		{
			name:   "empty",
			token:  func(t *testing.T) string { return "" },
			target: ErrTokenInvalid,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := verifier.Verify(test.token(t)); !errors.Is(err, test.target) {
				t.Fatalf("Verify() error = %v, want %v", err, test.target)
			}
		})
	}
}

func TestJWTAudienceArray(t *testing.T) {
	verifier := newTestJWTVerifier(t)
	claims := adminClaims(RoleViewer)
	claims["aud"] = []string{"other-api", testAudience}
	token := signHS256(t, testHS256Secret, claims)

	if _, err := verifier.Verify(token); err != nil {
		t.Fatalf("verify JWT with audience array: %v", err)
	}
}

func TestJWTVerifyRS256(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	verifier, err := NewRS256Verifier(&privateKey.PublicKey, JWTOptions{
		Issuer:    testIssuer,
		Audiences: []string{testAudience},
		Clock:     func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new RS256 verifier: %v", err)
	}

	token := signJWT(t, map[string]string{"alg": "RS256", "typ": "JWT"}, adminClaims(RoleOperator), func(input []byte) []byte {
		digest := sha256.Sum256(input)
		signature, signErr := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, digest[:])
		if signErr != nil {
			t.Fatalf("sign RS256 token: %v", signErr)
		}
		return signature
	})

	claims, err := verifier.Verify(token)
	if err != nil {
		t.Fatalf("verify RS256 token: %v", err)
	}
	if claims.Role != RoleOperator {
		t.Errorf("role = %q, want %q", claims.Role, RoleOperator)
	}

	// A token signed with the wrong algorithm must be rejected even if the
	// signature bytes are structurally valid.
	if _, err := verifier.Verify(signHS256(t, testHS256Secret, adminClaims(RoleAdmin))); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("HS256 token on RS256 verifier error = %v, want ErrTokenInvalid", err)
	}
}

func TestJWTParseRSAPublicKeyPEM(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal RSA public key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	parsed, err := ParseRSAPublicKeyPEM(pemBytes)
	if err != nil {
		t.Fatalf("parse RSA public key: %v", err)
	}
	if parsed.N.Cmp(privateKey.PublicKey.N) != 0 {
		t.Fatal("parsed RSA modulus differs")
	}
}

func TestJWTRejectsWeakKeys(t *testing.T) {
	if _, err := NewHS256Verifier([]byte("short"), JWTOptions{}); err == nil {
		t.Fatal("short HS256 secret was accepted")
	}
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate weak RSA key: %v", err)
	}
	if _, err := NewRS256Verifier(&weakKey.PublicKey, JWTOptions{}); err == nil {
		t.Fatal("1024-bit RSA key was accepted")
	}
}
