package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"control-plane/internal/gateway"
)

func TestSimplifiedPolicyEndpoints_RequireAssertion(t *testing.T) {
	_, verifier := newTestVerifier(t)
	handler := newHandler(nil, verifier, nil)

	paths := []string{
		"/v1/admin/policy-rules",
		"/v1/admin/domain-catalog?q=whatsapp",
		"/v1/admin/violations",
		"/v1/admin/devices/LAPTOP-DEV-042/report",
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

func TestPolicyRulesPut_ForbiddenForViewer(t *testing.T) {
	signer, verifier := newTestVerifier(t)
	handler := newHandler(nil, verifier, nil)

	assertion := signAssertion(t, signer, adminTestOrg, gateway.RoleViewer, "viewer-1")
	request := httptest.NewRequest(http.MethodPut, "/v1/admin/policy-rules", strings.NewReader(`{"domains":[]}`))
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}

func TestDevicePolicyPut_ForbiddenForViewer(t *testing.T) {
	signer, verifier := newTestVerifier(t)
	handler := newHandler(nil, verifier, nil)

	assertion := signAssertion(t, signer, adminTestOrg, gateway.RoleViewer, "viewer-1")
	request := httptest.NewRequest(http.MethodPut, "/v1/admin/devices/LAPTOP-DEV-042/policy",
		strings.NewReader(`{"exempt":true}`))
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.Code)
	}
}
