package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"control-plane/internal/gateway"
	"control-plane/internal/rbac"
)

// newTestVerifier builds a gateway verifier backed by a deterministic signer.
func newTestVerifier(t *testing.T) (*gateway.Signer, *gateway.Verifier) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	signer, err := gateway.NewSignerFromSeed(seed, gateway.SignerOptions{
		Issuer:   adminTestIssuer,
		Audience: adminTestAudience,
	})
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	verifier, err := gateway.NewVerifier(signer.PublicKey(), gateway.VerifierOptions{
		Issuer:   adminTestIssuer,
		Audience: adminTestAudience,
	})
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	return signer, verifier
}

// signAssertion signs a gateway assertion for the given org and role.
func signAssertion(t *testing.T, signer *gateway.Signer, orgID, role, subject string) string {
	t.Helper()
	assertion, err := signer.Sign(gateway.Assertion{
		OrgID:   orgID,
		Role:    role,
		Route:   gateway.RouteAdmin,
		Subject: subject,
	})
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	return assertion
}

func TestInventoryEndpoints_RequireAssertion(t *testing.T) {
	_, verifier := newTestVerifier(t)
	handler := newHandler(nil, verifier, nil)

	paths := []string{
		"/v1/admin/policies",
		"/v1/admin/devices",
		"/v1/admin/groups",
		"/v1/admin/stats",
		"/v1/admin/session",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", response.Code)
			}
		})
	}
}

func TestSessionEndpoint_ReturnsRoleAndPermissions(t *testing.T) {
	signer, verifier := newTestVerifier(t)
	handler := newHandler(nil, verifier, nil)

	assertion := signAssertion(t, signer, adminTestOrg, gateway.RoleOperator, "op-1")
	request := httptest.NewRequest(http.MethodGet, "/v1/admin/session", nil)
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", response.Code, response.Body.String())
	}

	var body struct {
		OrgID       string          `json:"org_id"`
		Role        string          `json:"role"`
		Subject     string          `json:"subject"`
		Permissions map[string]bool `json:"permissions"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.OrgID != adminTestOrg {
		t.Fatalf("org_id = %q, want %q", body.OrgID, adminTestOrg)
	}
	if body.Role != gateway.RoleOperator {
		t.Fatalf("role = %q, want %q", body.Role, gateway.RoleOperator)
	}
	if body.Subject != "op-1" {
		t.Fatalf("subject = %q, want op-1", body.Subject)
	}
	if !body.Permissions[string(rbac.PermViewPolicies)] {
		t.Fatal("operator should have policies:view")
	}
	if body.Permissions[string(rbac.PermDeletePolicy)] {
		t.Fatal("operator should not have policies:delete")
	}
}

func TestOrgEndpoint_ForbiddenForOperator(t *testing.T) {
	signer, verifier := newTestVerifier(t)
	handler := newHandler(nil, verifier, nil)

	assertion := signAssertion(t, signer, adminTestOrg, gateway.RoleOperator, "op-1")
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/orgs", strings.NewReader(`{"name":"x"}`))
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestTokenEndpoint_ForbiddenForViewer(t *testing.T) {
	signer, verifier := newTestVerifier(t)
	handler := newHandler(nil, verifier, nil)

	assertion := signAssertion(t, signer, adminTestOrg, gateway.RoleViewer, "viewer-1")
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/tokens", strings.NewReader(`{"jti":"abc"}`))
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestPolicyPathParsing(t *testing.T) {
	tests := []struct {
		path      string
		wantParts int
	}{
		{path: "baseline", wantParts: 1},
		{path: "baseline/7", wantParts: 2},
		{path: "baseline/7/extra", wantParts: 3},
		{path: "", wantParts: 0},
	}
	for _, test := range tests {
		parts := splitPath(test.path)
		if len(parts) != test.wantParts {
			t.Fatalf("splitPath(%q) = %d parts, want %d", test.path, len(parts), test.wantParts)
		}
	}
}

func TestParseUint(t *testing.T) {
	value, err := parseUint("42")
	if err != nil {
		t.Fatalf("parse 42: %v", err)
	}
	if value != 42 {
		t.Fatalf("parse 42 = %d, want 42", value)
	}
	if _, err := parseUint("abc"); err == nil {
		t.Fatal("expected error for non-numeric input")
	}
	if _, err := parseUint(""); err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestTrimPrefix(t *testing.T) {
	if got := trimPrefix("/v1/admin/policies/baseline", "/v1/admin/policies/"); got != "baseline" {
		t.Fatalf("trimPrefix = %q, want baseline", got)
	}
	if got := trimPrefix("/other", "/v1/admin/policies/"); got != "/other" {
		t.Fatalf("trimPrefix = %q, want /other", got)
	}
}
