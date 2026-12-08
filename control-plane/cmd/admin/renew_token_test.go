package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"control-plane/internal/gateway"
	"control-plane/internal/inventory"
	"control-plane/internal/rbac"
)

type fakeDeviceAdmin struct {
	exists bool
	err    error
}

func (f *fakeDeviceAdmin) HasDevice(context.Context, string, string) (bool, error) {
	return f.exists, f.err
}

func (f *fakeDeviceAdmin) DeviceReport(context.Context, string, string) (*inventory.DeviceReportView, error) {
	return nil, errors.New("not used in this test")
}

func (f *fakeDeviceAdmin) SaveDevicePolicy(context.Context, string, string, bool, string, map[string]bool) (*inventory.DevicePolicyView, error) {
	return nil, errors.New("not used in this test")
}

type fakeTokenIssuer struct {
	calls    int
	orgID    string
	jti      string
	hint     string
	ttl      time.Duration
	issueErr error
}

func (f *fakeTokenIssuer) IssueEnrollmentToken(_ context.Context, orgID, jti string, ttl time.Duration, deviceHint string) error {
	f.calls++
	f.orgID = orgID
	f.jti = jti
	f.hint = deviceHint
	f.ttl = ttl
	return f.issueErr
}

func newRenewTokenHandler(t *testing.T, svc *fakeDeviceAdmin, tokens enrollmentTokenIssuer) (http.HandlerFunc, *gateway.Signer) {
	t.Helper()
	signer, verifier := newTestVerifier(t)
	handler := withAssertionPerm(
		deviceSubresourceHandler(svc, tokens),
		verifier,
		deviceSubresourcePermission,
	)
	return handler, signer
}

func TestRenewToken_OperatorIssuesSingleUseTokenForDevice(t *testing.T) {
	svc := &fakeDeviceAdmin{exists: true}
	tokens := &fakeTokenIssuer{}
	handler, signer := newRenewTokenHandler(t, svc, tokens)

	assertion := signAssertion(t, signer, adminTestOrg, string(rbac.RoleOperator), "operator-1")
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/devices/LAPTOP-DEV-042/renew-token", strings.NewReader(""))
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (%s)", response.Code, response.Body.String())
	}

	if tokens.calls != 1 {
		t.Fatalf("token issuer called %d times, want 1", tokens.calls)
	}
	if tokens.orgID != adminTestOrg || tokens.hint != "LAPTOP-DEV-042" {
		t.Fatalf("token issued for wrong identity: org=%q hint=%q", tokens.orgID, tokens.hint)
	}
	if !strings.HasPrefix(tokens.jti, "renew-") {
		t.Fatalf("jti = %q, want a renew- prefix", tokens.jti)
	}
	if tokens.ttl != 15*time.Minute {
		t.Fatalf("ttl = %s, want 15m", tokens.ttl)
	}

	var body struct {
		JTI       string `json:"jti"`
		DeviceID  string `json:"device_id"`
		OrgID     string `json:"org_id"`
		Command   string `json:"command"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.JTI != tokens.jti || body.DeviceID != "LAPTOP-DEV-042" || body.OrgID != adminTestOrg {
		t.Fatalf("unexpected response: %+v", body)
	}
	if !strings.Contains(body.Command, tokens.jti) || !strings.Contains(body.Command, adminTestOrg) {
		t.Fatalf("command does not carry identity: %q", body.Command)
	}
	if _, err := time.Parse(time.RFC3339, body.ExpiresAt); err != nil {
		t.Fatalf("expires_at is not RFC3339: %q (%v)", body.ExpiresAt, err)
	}
}

func TestRenewToken_ViewerForbidden(t *testing.T) {
	handler, signer := newRenewTokenHandler(t, &fakeDeviceAdmin{exists: true}, &fakeTokenIssuer{})

	assertion := signAssertion(t, signer, adminTestOrg, string(rbac.RoleViewer), "viewer-1")
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/devices/LAPTOP-DEV-042/renew-token", nil)
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (%s)", response.Code, response.Body.String())
	}
}

func TestRenewToken_UnknownDeviceReturnsNotFound(t *testing.T) {
	handler, signer := newRenewTokenHandler(t, &fakeDeviceAdmin{exists: false}, &fakeTokenIssuer{})

	assertion := signAssertion(t, signer, adminTestOrg, string(rbac.RoleAdmin), "admin-1")
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/devices/MISSING/renew-token", nil)
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (%s)", response.Code, response.Body.String())
	}
}

func TestRenewToken_NoIssuerReturnsServiceUnavailable(t *testing.T) {
	handler, signer := newRenewTokenHandler(t, &fakeDeviceAdmin{exists: true}, nil)

	assertion := signAssertion(t, signer, adminTestOrg, string(rbac.RoleAdmin), "admin-1")
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/devices/LAPTOP-DEV-042/renew-token", nil)
	request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (%s)", response.Code, response.Body.String())
	}
}
