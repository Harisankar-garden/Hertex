package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"control-plane/internal/gateway"
)

const (
	adminTestOrg      = "11111111-1111-4111-8111-111111111111"
	adminTestIssuer   = "test-gateway"
	adminTestAudience = "test-control-plane"
)

func TestAdminHandlerRoutes(t *testing.T) {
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

	handler := newHandler(nil, verifier, nil)

	// Viewer assertion (lacks admin role).
	viewerAssertion, err := signer.Sign(gateway.Assertion{
		OrgID:   adminTestOrg,
		Role:    gateway.RoleViewer,
		Route:   gateway.RouteAdmin,
		Subject: "viewer",
	})
	if err != nil {
		t.Fatalf("sign viewer assertion: %v", err)
	}

	tests := []struct {
		name      string
		method    string
		path      string
		body      string
		assertion string
		want      int
	}{
		{name: "health", method: http.MethodGet, path: "/healthz", want: http.StatusOK},
		{name: "audit delete forbidden", method: http.MethodDelete, path: "/v1/admin/audit", want: http.StatusForbidden},
		{name: "missing assertion", method: http.MethodPost, path: "/v1/admin/orgs", body: `{"name":"org-1"}`, want: http.StatusUnauthorized},
		{name: "wrong role", method: http.MethodPost, path: "/v1/admin/orgs", body: `{"name":"org-1"}`, assertion: viewerAssertion, want: http.StatusForbidden},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			if test.assertion != "" {
				request.Header.Set(gateway.HeaderGatewayAssertion, test.assertion)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d (body: %s)", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func TestAuditDeleteReturnsForbiddenJSON(t *testing.T) {
	handler := newHandler(nil, nil, nil)
	request := httptest.NewRequest(http.MethodDelete, "/v1/admin/audit", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Error != "forbidden" {
		t.Fatalf("error code = %q, want forbidden", body.Error)
	}
}

func TestDevInsecureAssertion(t *testing.T) {
	handler := newHandler(nil, nil, nil)

	// Without a verifier and without -dev-insecure, protected routes are
	// unavailable rather than silently trusted.
	request := httptest.NewRequest(http.MethodGet, "/v1/admin/session", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("without dev mode: status = %d, want 503", response.Code)
	}

	devAssertion = &gateway.Assertion{OrgID: adminTestOrg, Role: gateway.RoleAdmin, Route: "/"}
	defer func() { devAssertion = nil }()

	request = httptest.NewRequest(http.MethodGet, "/v1/admin/session", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("dev mode: status = %d, want 200 (body: %s)", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), adminTestOrg) {
		t.Fatalf("dev session body is missing the org: %s", response.Body.String())
	}
}

func TestAdminHealthHandler(t *testing.T) {
	handler := newHandler(nil, nil, nil)
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Status != "ok" {
		t.Fatalf("status = %q, want ok", body.Status)
	}
}
