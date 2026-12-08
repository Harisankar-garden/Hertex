package gateway

import (
	"net/http"
	"testing"
	"time"
)

// TestIntegrationGatewayAuthSplit is the CHUNK-1.2 gate. It runs the real
// middleware over TLS and proves:
//
//   - the device route accepts a valid mTLS certificate, strips a spoofed
//     X-Org-Id, and forwards an assertion carrying the certificate-derived org;
//   - an untrusted client certificate receives HTTP 403;
//   - the admin route accepts a valid OIDC JWT and rejects a viewer write.
func TestIntegrationGatewayAuthSplit(t *testing.T) {
	middleware, signer, ca := newTestMiddleware(t, nil)

	var deviceAssertion string
	deviceHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(HeaderOrgID); got != "" {
			t.Errorf("spoofed X-Org-Id reached the device handler: %q", got)
		}
		deviceAssertion = r.Header.Get(HeaderGatewayAssertion)
		w.WriteHeader(http.StatusOK)
	})
	deviceServer := newTLSServer(t, middleware.DeviceAuth(deviceHandler))

	var adminAssertion string
	adminHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(HeaderOrgID); got != "" {
			t.Errorf("spoofed X-Org-Id reached the admin handler: %q", got)
		}
		adminAssertion = r.Header.Get(HeaderGatewayAssertion)
		w.WriteHeader(http.StatusOK)
	})
	adminServer := newTLSServer(t, middleware.AdminAuth(adminHandler))

	// 1. Valid device certificate + spoofed X-Org-Id.
	deviceCert, _ := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	request, err := http.NewRequest(http.MethodGet, deviceServer.URL+"/v1/device/policy", nil)
	if err != nil {
		t.Fatalf("new device request: %v", err)
	}
	request.Header.Set(HeaderOrgID, otherOrg)
	response, err := newTLSClient(t, deviceServer, &deviceCert).Do(request)
	if err != nil {
		t.Fatalf("device request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("valid device cert status = %d, want 200", response.StatusCode)
	}
	assertion := verifyMintedAssertion(t, signer, deviceAssertion)
	if assertion.OrgID != testOrg || assertion.DeviceID != testDevice || assertion.Route != RouteDevice {
		t.Fatalf("device assertion = %+v", assertion)
	}

	// 2. Untrusted client certificate -> 403.
	rogueCA := newTestCA(t, "rogue-ca")
	badCert, _ := rogueCA.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	response, err = newTLSClient(t, deviceServer, &badCert).Get(deviceServer.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("invalid cert request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid cert status = %d, want 403", response.StatusCode)
	}

	// 3. Valid admin JWT + spoofed X-Org-Id.
	adminToken := signHS256(t, testHS256Secret, adminClaims(RoleAdmin))
	request, err = http.NewRequest(http.MethodPost, adminServer.URL+"/v1/admin/policies", nil)
	if err != nil {
		t.Fatalf("new admin request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+adminToken)
	request.Header.Set(HeaderOrgID, otherOrg)
	response, err = newTLSClient(t, adminServer, nil).Do(request)
	if err != nil {
		t.Fatalf("admin request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("valid admin JWT status = %d, want 200", response.StatusCode)
	}
	adminID := verifyMintedAssertion(t, signer, adminAssertion)
	if adminID.OrgID != testOrg || adminID.Role != RoleAdmin || adminID.Route != RouteAdmin {
		t.Fatalf("admin assertion = %+v", adminID)
	}

	// 4. Viewer write -> 403.
	viewerToken := signHS256(t, testHS256Secret, adminClaims(RoleViewer))
	request, err = http.NewRequest(http.MethodPost, adminServer.URL+"/v1/admin/policies", nil)
	if err != nil {
		t.Fatalf("new viewer request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+viewerToken)
	response, err = newTLSClient(t, adminServer, nil).Do(request)
	if err != nil {
		t.Fatalf("viewer request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer write status = %d, want 403", response.StatusCode)
	}
}
