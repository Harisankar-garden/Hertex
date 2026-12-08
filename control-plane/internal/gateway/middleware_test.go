package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type observedRequest struct {
	called             bool
	orgHeader          string
	deviceHeader       string
	assertionHeader    string
	forwardedOrgHeader string
	identity           *Identity
}

func observe(r *http.Request) *observedRequest {
	identity, _ := IdentityFromContext(r.Context())
	return &observedRequest{
		called:             true,
		orgHeader:          r.Header.Get(HeaderOrgID),
		deviceHeader:       r.Header.Get(HeaderDeviceID),
		assertionHeader:    r.Header.Get(HeaderGatewayAssertion),
		forwardedOrgHeader: r.Header.Get(headerForwardedOrg),
		identity:           identity,
	}
}

func verifyMintedAssertion(t *testing.T, signer *Signer, token string) *Assertion {
	t.Helper()
	assertion, err := newTestVerifier(t, signer).Verify(token)
	if err != nil {
		t.Fatalf("verify minted assertion: %v", err)
	}
	return assertion
}

func TestDeviceAuthStripsSpoofedHeadersAndMintsAssertion(t *testing.T) {
	middleware, signer, ca := newTestMiddleware(t, nil)
	clientCert, leaf := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	var seen *observedRequest
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = observe(r)
		w.WriteHeader(http.StatusOK)
	})
	server := newTLSServer(t, middleware.DeviceAuth(handler))
	client := newTLSClient(t, server, &clientCert)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/device/policy", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set(HeaderOrgID, "99999999-9999-4999-8999-999999999999")
	request.Header.Set(HeaderDeviceID, "spoofed-device")
	request.Header.Set(HeaderGatewayAssertion, "spoofed-assertion")
	request.Header.Set(headerForwardedOrg, "spoofed-forwarded-org")

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", response.StatusCode, readBody(t, response))
	}
	_ = readBody(t, response)

	if seen == nil || !seen.called {
		t.Fatal("downstream handler was not called")
	}
	if seen.orgHeader != "" {
		t.Errorf("spoofed X-Org-Id reached downstream: %q", seen.orgHeader)
	}
	if seen.deviceHeader != "" {
		t.Errorf("spoofed X-Device-Id reached downstream: %q", seen.deviceHeader)
	}
	if seen.forwardedOrgHeader != "" {
		t.Errorf("spoofed X-Forwarded-Org reached downstream: %q", seen.forwardedOrgHeader)
	}
	if seen.assertionHeader == "" {
		t.Fatal("gateway assertion was not forwarded downstream")
	}
	if seen.identity == nil {
		t.Fatal("identity was not attached to the request context")
	}
	if seen.identity.OrgID != testOrg || seen.identity.DeviceID != testDevice {
		t.Errorf("identity = org %q device %q, want org %q device %q",
			seen.identity.OrgID, seen.identity.DeviceID, testOrg, testDevice)
	}
	if seen.identity.CertSerial != leaf.SerialNumber.Text(16) {
		t.Errorf("cert serial = %q, want %q", seen.identity.CertSerial, leaf.SerialNumber.Text(16))
	}

	assertion := verifyMintedAssertion(t, signer, seen.assertionHeader)
	if assertion.Route != RouteDevice {
		t.Errorf("assertion route = %q, want %q", assertion.Route, RouteDevice)
	}
	if assertion.OrgID != testOrg || assertion.DeviceID != testDevice {
		t.Errorf("assertion identity = org %q device %q, want org %q device %q",
			assertion.OrgID, assertion.DeviceID, testOrg, testDevice)
	}
	if assertion.CertSerial != leaf.SerialNumber.Text(16) {
		t.Errorf("assertion cert serial = %q, want %q", assertion.CertSerial, leaf.SerialNumber.Text(16))
	}
}

func TestDeviceAuthRejectsMissingCertificate(t *testing.T) {
	middleware, _, _ := newTestMiddleware(t, nil)
	called := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	server := newTLSServer(t, middleware.DeviceAuth(handler))
	client := newTLSClient(t, server, nil)

	response, err := client.Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	if code := responseErrorCode(t, response); code != "forbidden" {
		t.Fatalf("error code = %q, want forbidden", code)
	}
	if called {
		t.Fatal("downstream handler ran without a client certificate")
	}
}

func TestDeviceAuthRejectsUntrustedCertificate(t *testing.T) {
	middleware, _, _ := newTestMiddleware(t, nil)
	rogueCA := newTestCA(t, "rogue-ca")
	clientCert, _ := rogueCA.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	called := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	server := newTLSServer(t, middleware.DeviceAuth(handler))
	client := newTLSClient(t, server, &clientCert)

	response, err := client.Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	_ = readBody(t, response)
	if called {
		t.Fatal("downstream handler ran with an untrusted certificate")
	}
}

func TestDeviceAuthRejectsExpiredCertificate(t *testing.T) {
	middleware, _, ca := newTestMiddleware(t, nil)
	clientCert, _ := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-2*time.Hour), testNow.Add(-time.Hour))

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran with an expired certificate")
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := newTLSServer(t, middleware.DeviceAuth(handler))
	client := newTLSClient(t, server, &clientCert)

	response, err := client.Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestDeviceAuthRejectsMissingIdentity(t *testing.T) {
	tests := []struct {
		name     string
		orgID    string
		deviceID string
	}{
		{name: "missing org", orgID: "", deviceID: testDevice},
		{name: "missing device", orgID: testOrg, deviceID: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			middleware, _, ca := newTestMiddleware(t, nil)
			clientCert, _ := ca.issueDevice(t, test.orgID, test.deviceID, testNow.Add(-time.Hour), testNow.Add(time.Hour))
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("downstream handler ran without a usable identity")
				w.WriteHeader(http.StatusInternalServerError)
			})
			server := newTLSServer(t, middleware.DeviceAuth(handler))
			client := newTLSClient(t, server, &clientCert)

			response, err := client.Get(server.URL + "/v1/device/policy")
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			if response.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", response.StatusCode)
			}
			_ = readBody(t, response)
		})
	}
}

func TestDeviceAuthUsesPerOrgCA(t *testing.T) {
	signer := newTestSigner(t)
	caA := newTestCA(t, "ca-a")
	caB := newTestCA(t, "ca-b")
	middleware, err := New(Config{
		Signer: signer,
		DeviceCAStore: StaticDeviceCAStore{
			testOrg:  caA.pool,
			otherOrg: caB.pool,
		},
		Clock: func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}
	server := newTLSServer(t, middleware.DeviceAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	validCert, _ := caA.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	response, err := newTLSClient(t, server, &validCert).Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("valid request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("valid cert status = %d, want 200", response.StatusCode)
	}

	// caA signs a certificate that claims otherOrg. The store selects caB for
	// otherOrg, so chain verification must fail even though caA is trusted for
	// a different tenant.
	forgedCert, _ := caA.issueDevice(t, otherOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	response, err = newTLSClient(t, server, &forgedCert).Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("cross-tenant request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-tenant cert status = %d, want 403", response.StatusCode)
	}
}

type failingDeviceCAStore struct{}

func (failingDeviceCAStore) CertPool(context.Context, string) (*x509.CertPool, error) {
	return nil, errors.New("CA store unavailable")
}

func TestDeviceAuthPerOrgCALookupErrorFailsClosed(t *testing.T) {
	signer := newTestSigner(t)
	ca := newTestCA(t, "ca-a")
	clientCert, _ := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	middleware, err := New(Config{
		Signer:        signer,
		DeviceCAStore: failingDeviceCAStore{},
		Clock:         func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}
	server := newTLSServer(t, middleware.DeviceAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran while CA lookup failed")
		w.WriteHeader(http.StatusInternalServerError)
	})))

	response, err := newTLSClient(t, server, &clientCert).Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", response.StatusCode)
	}
}

func TestDeviceAuthNoCAForOrgFailsClosed(t *testing.T) {
	signer := newTestSigner(t)
	ca := newTestCA(t, "ca-a")
	clientCert, _ := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	middleware, err := New(Config{
		Signer:        signer,
		DeviceCAStore: StaticDeviceCAStore{},
		Clock:         func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}
	server := newTLSServer(t, middleware.DeviceAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran without an org CA")
		w.WriteHeader(http.StatusInternalServerError)
	})))

	response, err := newTLSClient(t, server, &clientCert).Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
}

func TestDeviceAuthRejectsRevokedCertificate(t *testing.T) {
	signer := newTestSigner(t)
	ca := newTestCA(t, "device-ca")
	clientCert, leaf := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	middleware, err := New(Config{
		Signer:     signer,
		DeviceCAs:  ca.pool,
		Revocation: StaticRevocation{leaf.SerialNumber.Text(16): true},
		Clock:      func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran with a revoked certificate")
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := newTLSServer(t, middleware.DeviceAuth(handler))
	client := newTLSClient(t, server, &clientCert)

	response, err := client.Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	_ = readBody(t, response)
}

type failingRevocation struct{}

func (failingRevocation) IsRevoked(context.Context, string) (bool, error) {
	return false, errors.New("revocation backend unavailable")
}

func TestDeviceAuthRevocationErrorFailsClosed(t *testing.T) {
	signer := newTestSigner(t)
	ca := newTestCA(t, "device-ca")
	clientCert, _ := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	middleware, err := New(Config{
		Signer:     signer,
		DeviceCAs:  ca.pool,
		Revocation: failingRevocation{},
		Clock:      func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran while revocation check failed")
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := newTLSServer(t, middleware.DeviceAuth(handler))
	client := newTLSClient(t, server, &clientCert)

	response, err := client.Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestDeviceAuthWithoutDeviceCAFailsClosed(t *testing.T) {
	signer := newTestSigner(t)
	ca := newTestCA(t, "device-ca")
	clientCert, _ := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))

	middleware, err := New(Config{
		Signer: signer,
		Clock:  func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran without a device CA")
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := newTLSServer(t, middleware.DeviceAuth(handler))
	client := newTLSClient(t, server, &clientCert)

	response, err := client.Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestAdminAuthStripsSpoofedHeadersAndMintsAssertion(t *testing.T) {
	middleware, signer, _ := newTestMiddleware(t, nil)
	token := signHS256(t, testHS256Secret, adminClaims(RoleAdmin))

	var seen *observedRequest
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = observe(r)
		w.WriteHeader(http.StatusOK)
	})
	server := newTLSServer(t, middleware.AdminAuth(handler))
	client := newTLSClient(t, server, nil)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/admin/policies", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set(HeaderOrgID, "99999999-9999-4999-8999-999999999999")
	request.Header.Set(HeaderDeviceID, "spoofed-device")
	request.Header.Set(HeaderGatewayAssertion, "spoofed-assertion")

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", response.StatusCode, readBody(t, response))
	}
	_ = readBody(t, response)

	if seen == nil || !seen.called {
		t.Fatal("downstream handler was not called")
	}
	if seen.orgHeader != "" || seen.deviceHeader != "" {
		t.Errorf("spoofed identity headers reached downstream: org=%q device=%q", seen.orgHeader, seen.deviceHeader)
	}
	if seen.assertionHeader == "" {
		t.Fatal("gateway assertion was not forwarded downstream")
	}
	if seen.identity == nil || seen.identity.OrgID != testOrg || seen.identity.Role != RoleAdmin {
		t.Fatalf("identity = %+v, want org %q role %q", seen.identity, testOrg, RoleAdmin)
	}

	assertion := verifyMintedAssertion(t, signer, seen.assertionHeader)
	if assertion.Route != RouteAdmin {
		t.Errorf("assertion route = %q, want %q", assertion.Route, RouteAdmin)
	}
	if assertion.OrgID != testOrg || assertion.Role != RoleAdmin {
		t.Errorf("assertion identity = org %q role %q, want org %q role %q",
			assertion.OrgID, assertion.Role, testOrg, RoleAdmin)
	}
}

func TestAdminAuthRejectsInvalidJWT(t *testing.T) {
	middleware, _, _ := newTestMiddleware(t, nil)

	tests := []struct {
		name   string
		header string
	}{
		{name: "missing", header: ""},
		{name: "malformed", header: "Bearer not-a-jwt"},
		{name: "wrong scheme", header: "Basic abc"},
		{
			name: "expired",
			header: "Bearer " + signHS256(t, testHS256Secret, func() map[string]interface{} {
				claims := adminClaims(RoleAdmin)
				claims["exp"] = testNow.Add(-time.Minute).Unix()
				return claims
			}()),
		},
		{
			name:   "wrong secret",
			header: "Bearer " + signHS256(t, "ffffffffffffffffffffffffffffffff", adminClaims(RoleAdmin)),
		},
		{
			name: "missing org",
			header: "Bearer " + signHS256(t, testHS256Secret, func() map[string]interface{} {
				claims := adminClaims(RoleAdmin)
				delete(claims, "org_id")
				return claims
			}()),
		},
		{
			name: "alg none",
			header: "Bearer " + signJWT(t, map[string]string{"alg": "none", "typ": "JWT"}, adminClaims(RoleAdmin), func([]byte) []byte {
				return nil
			}),
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran with an invalid admin token")
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := newTLSServer(t, middleware.AdminAuth(handler))
	client := newTLSClient(t, server, nil)

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/admin/policies", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if test.header != "" {
				request.Header.Set("Authorization", test.header)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", response.StatusCode)
			}
			if code := responseErrorCode(t, response); code != "unauthorized" {
				t.Fatalf("error code = %q, want unauthorized", code)
			}
		})
	}
}

func TestAdminAuthRBAC(t *testing.T) {
	middleware, _, _ := newTestMiddleware(t, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	server := newTLSServer(t, middleware.AdminAuth(handler))
	client := newTLSClient(t, server, nil)

	tests := []struct {
		name   string
		role   string
		method string
		path   string
		want   int
	}{
		{name: "viewer read", role: RoleViewer, method: http.MethodGet, path: "/v1/admin/policies", want: http.StatusOK},
		{name: "viewer write", role: RoleViewer, method: http.MethodPost, path: "/v1/admin/policies", want: http.StatusForbidden},
		{name: "operator write", role: RoleOperator, method: http.MethodPost, path: "/v1/admin/policies", want: http.StatusOK},
		{name: "operator delete", role: RoleOperator, method: http.MethodDelete, path: "/v1/admin/policies/1", want: http.StatusForbidden},
		{name: "admin delete", role: RoleAdmin, method: http.MethodDelete, path: "/v1/admin/policies/1", want: http.StatusOK},
		{name: "admin delete audit", role: RoleAdmin, method: http.MethodDelete, path: "/v1/admin/audit", want: http.StatusForbidden},
		{name: "viewer read audit", role: RoleViewer, method: http.MethodGet, path: "/v1/admin/audit", want: http.StatusOK},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token := signHS256(t, testHS256Secret, adminClaims(test.role))
			request, err := http.NewRequest(test.method, server.URL+test.path, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			request.Header.Set("Authorization", "Bearer "+token)
			response, err := client.Do(request)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			_ = readBody(t, response)
			if response.StatusCode != test.want {
				t.Fatalf("status = %d, want %d", response.StatusCode, test.want)
			}
		})
	}
}

func TestAdminAuthRoleArrayPicksHighest(t *testing.T) {
	middleware, _, _ := newTestMiddleware(t, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	server := newTLSServer(t, middleware.AdminAuth(handler))
	client := newTLSClient(t, server, nil)

	claims := adminClaims(RoleViewer)
	delete(claims, "role")
	claims["roles"] = []string{RoleViewer, RoleAdmin}
	token := signHS256(t, testHS256Secret, claims)

	request, err := http.NewRequest(http.MethodPost, server.URL+"/v1/admin/policies", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
}

func TestAdminAuthWithoutJWTVerifierFailsClosed(t *testing.T) {
	signer := newTestSigner(t)
	middleware, err := New(Config{Signer: signer, Clock: func() time.Time { return testNow }})
	if err != nil {
		t.Fatalf("new middleware: %v", err)
	}
	server := newTLSServer(t, middleware.AdminAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran without a JWT verifier")
		w.WriteHeader(http.StatusInternalServerError)
	})))
	client := newTLSClient(t, server, nil)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/admin/policies", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+signHS256(t, testHS256Secret, adminClaims(RoleAdmin)))
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestExtAuthzDeviceWithXFCC(t *testing.T) {
	middleware, signer, ca := newTestMiddleware(t, func(cfg *Config) {
		cfg.TrustForwardedClientCert = true
		cfg.ProxySecret = testProxySecret
	})
	_, leaf := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	header := xfccHeader(t, leaf)

	server := httptest.NewServer(middleware.ExtAuthzDevice())
	t.Cleanup(server.Close)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/device/policy", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set(HeaderForwardedClientCert, header)
	request.Header.Set(HeaderGatewayProxySecret, testProxySecret)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", response.StatusCode, readBody(t, response))
	}
	_ = readBody(t, response)

	assertionToken := response.Header.Get(HeaderGatewayAssertion)
	if assertionToken == "" {
		t.Fatal("ext_authz response did not include the gateway assertion")
	}
	assertion := verifyMintedAssertion(t, signer, assertionToken)
	if assertion.OrgID != testOrg || assertion.DeviceID != testDevice || assertion.Route != RouteDevice {
		t.Fatalf("assertion = %+v", assertion)
	}
}

func TestExtAuthzDeviceXFCCRequiresProxySecret(t *testing.T) {
	middleware, _, ca := newTestMiddleware(t, func(cfg *Config) {
		cfg.TrustForwardedClientCert = true
		cfg.ProxySecret = testProxySecret
	})
	_, leaf := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	server := httptest.NewServer(middleware.ExtAuthzDevice())
	t.Cleanup(server.Close)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/device/policy", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set(HeaderForwardedClientCert, xfccHeader(t, leaf))
	request.Header.Set(HeaderGatewayProxySecret, "wrong-secret")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestExtAuthzDeviceXFCCNotTrustedByDefault(t *testing.T) {
	middleware, _, ca := newTestMiddleware(t, nil)
	_, leaf := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	server := httptest.NewServer(middleware.ExtAuthzDevice())
	t.Cleanup(server.Close)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/device/policy", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set(HeaderForwardedClientCert, xfccHeader(t, leaf))
	request.Header.Set(HeaderGatewayProxySecret, testProxySecret)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestExtAuthzDeviceRejectsMalformedXFCC(t *testing.T) {
	middleware, _, _ := newTestMiddleware(t, func(cfg *Config) {
		cfg.TrustForwardedClientCert = true
		cfg.ProxySecret = testProxySecret
	})
	server := httptest.NewServer(middleware.ExtAuthzDevice())
	t.Cleanup(server.Close)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/v1/device/policy", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set(HeaderForwardedClientCert, `By=spiffe://test;Cert="not-pem"`)
	request.Header.Set(HeaderGatewayProxySecret, testProxySecret)

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	_ = readBody(t, response)
}

func TestExtAuthzAdmin(t *testing.T) {
	middleware, signer, _ := newTestMiddleware(t, nil)
	server := httptest.NewServer(middleware.ExtAuthzAdmin())
	t.Cleanup(server.Close)

	token := signHS256(t, testHS256Secret, adminClaims(RoleOperator))
	request, err := http.NewRequest(http.MethodPost, server.URL+"/v1/admin/policies", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set(HeaderOrgID, "99999999-9999-4999-8999-999999999999")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", response.StatusCode, readBody(t, response))
	}
	_ = readBody(t, response)

	assertion := verifyMintedAssertion(t, signer, response.Header.Get(HeaderGatewayAssertion))
	if assertion.OrgID != testOrg || assertion.Role != RoleOperator || assertion.Route != RouteAdmin {
		t.Fatalf("assertion = %+v", assertion)
	}
}

func TestAssertionAuthDownstream(t *testing.T) {
	middleware, signer, _ := newTestMiddleware(t, nil)
	token, err := signer.Sign(Assertion{
		OrgID:      testOrg,
		DeviceID:   testDevice,
		CellID:     testCell,
		Route:      RouteDevice,
		CertSerial: "ab12",
	})
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	var seen *observedRequest
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = observe(r)
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(middleware.AssertionAuth(handler))
	t.Cleanup(server.Close)

	request, err := http.NewRequest(http.MethodGet, server.URL+"/internal/policy", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set(HeaderGatewayAssertion, token)
	request.Header.Set(HeaderOrgID, "99999999-9999-4999-8999-999999999999")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", response.StatusCode, readBody(t, response))
	}
	_ = readBody(t, response)

	if seen == nil || seen.identity == nil {
		t.Fatal("downstream identity was not populated")
	}
	if seen.orgHeader != "" {
		t.Errorf("spoofed X-Org-Id reached downstream: %q", seen.orgHeader)
	}
	if seen.identity.OrgID != testOrg || seen.identity.DeviceID != testDevice {
		t.Fatalf("identity = %+v", seen.identity)
	}
}

func TestAssertionAuthRejectsMissingOrTamperedAssertion(t *testing.T) {
	middleware, signer, _ := newTestMiddleware(t, nil)
	token, err := signer.Sign(Assertion{OrgID: testOrg, DeviceID: testDevice, Route: RouteDevice})
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	parts := strings.Split(token, ".")
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("downstream handler ran with an invalid assertion")
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := httptest.NewServer(middleware.AssertionAuth(handler))
	t.Cleanup(server.Close)

	for name, value := range map[string]string{
		"missing":  "",
		"tampered": tampered,
	} {
		t.Run(name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, server.URL+"/internal/policy", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if value != "" {
				request.Header.Set(HeaderGatewayAssertion, value)
			}
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", response.StatusCode)
			}
			_ = readBody(t, response)
		})
	}
}

func TestNewRejectsUnsafeXFCCConfiguration(t *testing.T) {
	signer := newTestSigner(t)
	if _, err := New(Config{Signer: signer, TrustForwardedClientCert: true}); err == nil {
		t.Fatal("trusting XFCC without a proxy secret was accepted")
	}
}

func TestAdminAuthRejectsUnknownRoleWrites(t *testing.T) {
	middleware, _, _ := newTestMiddleware(t, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	server := newTLSServer(t, middleware.AdminAuth(handler))
	client := newTLSClient(t, server, nil)

	claims := adminClaims(RoleAdmin)
	claims["role"] = "superuser"
	token := signHS256(t, testHS256Secret, claims)

	request, err := http.NewRequest(http.MethodPost, server.URL+"/v1/admin/policies", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
}

func TestDeviceAuthTLSVersionIs13(t *testing.T) {
	middleware, _, ca := newTestMiddleware(t, nil)
	clientCert, _ := ca.issueDevice(t, testOrg, testDevice, testNow.Add(-time.Hour), testNow.Add(time.Hour))
	server := newTLSServer(t, middleware.DeviceAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			t.Errorf("TLS version = %x, want TLS 1.3", r.TLS.Version)
		}
		w.WriteHeader(http.StatusOK)
	})))
	client := newTLSClient(t, server, &clientCert)

	response, err := client.Get(server.URL + "/v1/device/policy")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = readBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
}
