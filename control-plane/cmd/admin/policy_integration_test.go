package main

// End-to-end coverage for the simplified policy endpoints against a real
// PostgreSQL instance. The suite is skipped unless TEST_ADMIN_DATABASE_URL and
// TEST_DATABASE_URL are set, exactly like the control-plane integration tests.
//
// Example:
//   TEST_ADMIN_DATABASE_URL='postgres://postgres@127.0.0.1:55432/endpoint_security_test?sslmode=disable' \
//   TEST_DATABASE_URL='postgres://endpoint_cp_test:endpoint_cp_test@127.0.0.1:55432/endpoint_security_test?sslmode=disable' \
//   go test ./cmd/admin -run TestAdminSimplifiedPolicy -v

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
	"control-plane/internal/gateway"
	"control-plane/internal/inventory"
)

func TestAdminSimplifiedPolicy(t *testing.T) {
	adminURL := os.Getenv("TEST_ADMIN_DATABASE_URL")
	appURL := os.Getenv("TEST_DATABASE_URL")
	if adminURL == "" || appURL == "" {
		t.Skip("set TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL to run this suite")
	}

	ctx := context.Background()
	admin, err := db.OpenDBURL(adminURL)
	if err != nil {
		t.Fatalf("open admin db: %v", err)
	}
	defer admin.Close()

	migrationsDir := os.Getenv("TEST_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = filepath.Join("..", "..", "migrations")
	}
	if err := admin.RunMigrations(migrationsDir); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	app, err := db.OpenDBURL(appURL)
	if err != nil {
		t.Fatalf("open app db: %v", err)
	}
	defer app.Close()

	orgID, err := app.BootstrapOrg(ctx, "Admin Policy Integration")
	if err != nil {
		t.Fatalf("bootstrap org: %v", err)
	}
	deviceID := "LAPTOP-INTEGRATION"
	if err := app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.UpsertDevice(ctx, &db.Device{OrgID: orgID, DeviceID: deviceID})
	}); err != nil {
		t.Fatalf("insert device: %v", err)
	}

	signer, verifier := newTestVerifier(t)
	handler := newHandler(app, verifier, inventory.NewService(app, devicegroup.NewService(app)))
	assertion := signAssertion(t, signer, orgID, gateway.RoleAdmin, "admin@acme.example")

	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		var reader *strings.Reader
		if body == "" {
			reader = strings.NewReader("")
		} else {
			reader = strings.NewReader(body)
		}
		request := httptest.NewRequest(method, path, reader)
		request.Header.Set(gateway.HeaderGatewayAssertion, assertion)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	// 1. The starter rule document is served for a fresh organisation.
	response := call(http.MethodGet, "/v1/admin/policy-rules", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET policy-rules = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var document struct {
		Revision            uint64 `json:"revision"`
		DefaultDomainAction string `json:"default_domain_action"`
		AuditOnly           bool   `json:"audit_only"`
		Applications        []struct {
			ID        string `json:"id"`
			Allowed   bool   `json:"allowed"`
			Publisher string `json:"publisher"`
			Hash      string `json:"hash"`
		} `json:"applications"`
		Domains []struct {
			Domain  string `json:"domain"`
			Allowed bool   `json:"allowed"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode policy rules: %v", err)
	}
	if document.DefaultDomainAction != "block" {
		t.Fatalf("default_domain_action = %q, want block", document.DefaultDomainAction)
	}
	if len(document.Domains) == 0 {
		t.Fatal("the starter document must contain domain rules")
	}

	// 2. Saving a document advances the revision.
	payload := `{"default_domain_action":"block","applications":[],` +
		`"external_devices":[],"domains":[{"domain":"github.com","allowed":true,"include_subdomains":true}]}`
	response = call(http.MethodPut, "/v1/admin/policy-rules", payload)
	if response.Code != http.StatusOK {
		t.Fatalf("PUT policy-rules = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode saved policy rules: %v", err)
	}
	if document.Revision == 0 {
		t.Fatal("the saved document must carry a revision")
	}
	if len(document.Domains) != 1 || document.Domains[0].Domain != "github.com" {
		t.Fatalf("unexpected saved domains: %+v", document.Domains)
	}

	// 2b. Audit mode and the application signing attributes round-trip.
	payload = `{"default_domain_action":"block","audit_only":true,` +
		`"applications":[{"id":"word","name":"Word","allowed":true,"publisher":"Contoso Ltd",` +
		`"hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}],` +
		`"external_devices":[],"domains":[]}`
	response = call(http.MethodPut, "/v1/admin/policy-rules", payload)
	if response.Code != http.StatusOK {
		t.Fatalf("PUT policy-rules = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode saved application rules: %v", err)
	}
	if !document.AuditOnly {
		t.Fatal("audit_only must round-trip through the admin API")
	}
	if len(document.Applications) != 1 {
		t.Fatalf("expected one application rule, got %d", len(document.Applications))
	}
	application := document.Applications[0]
	if application.Publisher != "Contoso Ltd" {
		t.Fatalf("publisher = %q, want Contoso Ltd", application.Publisher)
	}
	if application.Hash == "" {
		t.Fatal("the hash must round-trip through the admin API")
	}

	// A publisher on a blocked rule is rejected: WDAC is an allow-list.
	payload = `{"default_domain_action":"block","audit_only":false,` +
		`"applications":[{"id":"word","name":"Word","allowed":false,"publisher":"Contoso Ltd"}],` +
		`"external_devices":[],"domains":[]}`
	response = call(http.MethodPut, "/v1/admin/policy-rules", payload)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("PUT policy-rules = %d, want 400 (%s)", response.Code, response.Body.String())
	}

	// 3. The catalogue search resolves a service to all of its domains.
	response = call(http.MethodGet, "/v1/admin/domain-catalog?q=whatsapp", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET domain-catalog = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var catalog struct {
		Services []struct {
			ID      string `json:"id"`
			Domains []struct {
				Domain string `json:"domain"`
			} `json:"domains"`
		} `json:"services"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &catalog); err != nil {
		t.Fatalf("decode catalogue: %v", err)
	}
	if len(catalog.Services) != 1 || len(catalog.Services[0].Domains) < 2 {
		t.Fatalf("unexpected catalogue response: %+v", catalog.Services)
	}

	// 4. A device can be exempted and given its own domain overrides.
	response = call(http.MethodPut, "/v1/admin/devices/"+deviceID+"/policy",
		`{"exempt":true,"exempt_reason":"Administrator workstation","domain_overrides":{"notion.so":true}}`)
	if response.Code != http.StatusOK {
		t.Fatalf("PUT device policy = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var policy struct {
		Exempt          bool            `json:"exempt"`
		ExemptReason    string          `json:"exempt_reason"`
		DomainOverrides map[string]bool `json:"domain_overrides"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &policy); err != nil {
		t.Fatalf("decode device policy: %v", err)
	}
	if !policy.Exempt || policy.ExemptReason != "Administrator workstation" {
		t.Fatalf("unexpected device policy: %+v", policy)
	}
	if !policy.DomainOverrides["notion.so"] {
		t.Fatalf("unexpected overrides: %+v", policy.DomainOverrides)
	}

	// 5. The device report explains the state in plain language.
	response = call(http.MethodGet, "/v1/admin/devices/"+deviceID+"/report", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET device report = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var report struct {
		Summary        string   `json:"summary"`
		AllowedDomains []string `json:"allowed_domains"`
		Policy         struct {
			Exempt bool `json:"exempt"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode device report: %v", err)
	}
	if !report.Policy.Exempt {
		t.Fatal("the report must show the exemption")
	}
	if len(report.AllowedDomains) != 0 {
		t.Fatalf("an exempt device must have no effective domains, got %v", report.AllowedDomains)
	}
	if !strings.Contains(report.Summary, deviceID) {
		t.Fatalf("the summary must name the device, got %q", report.Summary)
	}

	// 6. The violations feed answers even when nothing has been blocked.
	response = call(http.MethodGet, "/v1/admin/violations?device_id="+deviceID, "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET violations = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var feed struct {
		Violations []map[string]any `json:"violations"`
		Counts     map[string]int   `json:"counts"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &feed); err != nil {
		t.Fatalf("decode violations: %v", err)
	}
	if len(feed.Violations) != 0 {
		t.Fatalf("expected no violations, got %d", len(feed.Violations))
	}
	if feed.Counts["total"] != 0 {
		t.Fatalf("unexpected counts: %+v", feed.Counts)
	}

	// 7. The device listing carries the exemption and the violation badge.
	response = call(http.MethodGet, "/v1/admin/devices", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET devices = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var listing struct {
		Devices []struct {
			DeviceID string `json:"device_id"`
			Exempt   bool   `json:"exempt"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listing); err != nil {
		t.Fatalf("decode devices: %v", err)
	}
	found := false
	for _, device := range listing.Devices {
		if device.DeviceID == deviceID {
			found = true
			if !device.Exempt {
				t.Fatal("the device listing must show the exemption")
			}
		}
	}
	if !found {
		t.Fatal("the device must be listed")
	}

	// 8. A malformed document is rejected with 400.
	response = call(http.MethodPut, "/v1/admin/policy-rules",
		`{"default_domain_action":"block","applications":[],"external_devices":[],`+
			`"domains":[{"domain":"not a domain","allowed":true}]}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid policy-rules = %d, want 400 (%s)", response.Code, response.Body.String())
	}

	// 9. The dashboard stats include the violation and exemption counters.
	response = call(http.MethodGet, "/v1/admin/stats", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET stats = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var stats struct {
		Violations24h   int `json:"violations_24h"`
		ViolationsTotal int `json:"violations_total"`
		ExemptDevices   int `json:"exempt_devices"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.ExemptDevices != 1 {
		t.Fatalf("exempt_devices = %d, want 1", stats.ExemptDevices)
	}
	if stats.Violations24h != 0 || stats.ViolationsTotal != 0 {
		t.Fatalf("unexpected violation stats: %+v", stats)
	}

	if !bytes.Contains(response.Body.Bytes(), []byte("exempt_devices")) {
		t.Fatal("the stats payload must expose the exemption counter")
	}

	// 10. A group scope inherits the global document until it has its own.
	response = call(http.MethodGet, "/v1/admin/policy-rules?scope=engineering", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET scoped policy-rules = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var scoped struct {
		Scope     string `json:"scope"`
		Inherited bool   `json:"inherited"`
		Revision  uint64 `json:"revision"`
		Domains   []struct {
			Domain string `json:"domain"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &scoped); err != nil {
		t.Fatalf("decode scoped policy rules: %v", err)
	}
	if scoped.Scope != "engineering" || !scoped.Inherited {
		t.Fatalf("unexpected scope metadata: %+v", scoped)
	}
	if len(scoped.Domains) != 1 || scoped.Domains[0].Domain != "github.com" {
		t.Fatalf("the inherited document must mirror the global one: %+v", scoped.Domains)
	}

	// 11. Saving a group document makes it independent of the global one.
	response = call(http.MethodPut, "/v1/admin/policy-rules?scope=engineering",
		`{"default_domain_action":"block","applications":[],"external_devices":[],`+
			`"domains":[{"domain":"gitlab.com","allowed":true,"include_subdomains":true}]}`)
	if response.Code != http.StatusOK {
		t.Fatalf("PUT scoped policy-rules = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &scoped); err != nil {
		t.Fatalf("decode saved scoped policy rules: %v", err)
	}
	if scoped.Inherited {
		t.Fatal("a saved group document no longer inherits")
	}
	if len(scoped.Domains) != 1 || scoped.Domains[0].Domain != "gitlab.com" {
		t.Fatalf("unexpected group domains: %+v", scoped.Domains)
	}

	// 12. A new device group can be created from the console.
	response = call(http.MethodPost, "/v1/admin/groups",
		`{"id":"engineering","name":"Engineering"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST groups = %d, want 201 (%s)", response.Code, response.Body.String())
	}
	var group struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &group); err != nil {
		t.Fatalf("decode group: %v", err)
	}
	if group.ID != "engineering" || group.Name != "Engineering" {
		t.Fatalf("unexpected group: %+v", group)
	}

	// 13. The audit trail is served with its tamper-evidence fields.
	if err := app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		hash := sha256.Sum256([]byte("integration audit payload"))
		inserted, err := tx.InsertAuditEvent(ctx, &db.AuditEvent{
			OrgID:         orgID,
			DeviceID:      deviceID,
			EventID:       "evt-integration-1",
			EventType:     "enforcement.usb_write_blocked",
			PayloadHash:   hash[:],
			TimestampUnix: uint64(time.Now().Unix()),
		})
		if err != nil {
			return err
		}
		if !inserted {
			return fmt.Errorf("the audit event was not inserted")
		}
		return nil
	}); err != nil {
		t.Fatalf("insert audit event: %v", err)
	}

	response = call(http.MethodGet, "/v1/admin/audit", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET audit = %d, want 200 (%s)", response.Code, response.Body.String())
	}
	var trail struct {
		Events []struct {
			EventID      string `json:"event_id"`
			DeviceID     string `json:"device_id"`
			Severity     string `json:"severity"`
			Summary      string `json:"summary"`
			EventHash    string `json:"event_hash"`
			PreviousHash string `json:"previous_hash"`
		} `json:"events"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &trail); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if len(trail.Events) == 0 {
		t.Fatal("the audit trail must contain the recorded event")
	}
	event := trail.Events[0]
	if event.EventID != "evt-integration-1" || event.DeviceID != deviceID {
		t.Fatalf("unexpected audit event: %+v", event)
	}
	if event.Severity != "warning" {
		t.Fatalf("severity = %q, want warning", event.Severity)
	}
	if event.EventHash == "" {
		t.Fatal("the audit event must expose its payload hash")
	}
	if event.Summary == "" {
		t.Fatal("the audit event must have a human-readable summary")
	}

	// 14. The enrollment token comes with a ready-to-run command.
	response = call(http.MethodPost, "/v1/admin/tokens",
		`{"jti":"integration-token","device_hint":"LAPTOP-INTEGRATION"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST tokens = %d, want 201 (%s)", response.Code, response.Body.String())
	}
	var token struct {
		JTI     string `json:"jti"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &token); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	if !strings.Contains(token.Command, "integration-token") {
		t.Fatalf("the enrollment command must contain the token, got %q", token.Command)
	}
}
