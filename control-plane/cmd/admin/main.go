// Command admin is the admin API server for enrolment-token issuance,
// organisation provisioning and the read-only inventory endpoints that back
// the admin portal. It sits behind the API gateway (CHUNK-1.2), which
// authenticates OIDC JWTs and enforces RBAC; this service trusts the
// gateway's x-gateway-assertion header for the caller's org and role.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"control-plane.pki"
	"control-plane/internal/db"
	"control-plane/internal/devicegroup"
	"control-plane/internal/gateway"
	"control-plane/internal/inventory"
	"control-plane/internal/rbac"
)

// devAssertion is non-nil only when the process was started with
// -dev-insecure. It lets a local or container deployment bypass the gateway
// assertion by trusting a fixed organisation and role. It must never be set in
// production; main sets it once before the server starts serving.
var devAssertion *gateway.Assertion

func main() {
	if err := run(); err != nil {
		log.Fatalf("admin: %v", err)
	}
}

func run() error {
	var (
		listen = flag.String("listen", ":8080", "HTTP listen address")

		dbHost     = flag.String("db-host", "127.0.0.1", "PostgreSQL host")
		dbPort     = flag.Int("db-port", 5432, "PostgreSQL port")
		dbUser     = flag.String("db-user", "postgres", "PostgreSQL user")
		dbPass     = flag.String("db-password", "postgres", "PostgreSQL password")
		dbName     = flag.String("db-name", "endpoint_security", "PostgreSQL database")
		dbSSLMode  = flag.String("db-sslmode", "disable", "PostgreSQL SSL mode")
		migrations = flag.String("migrations-dir", "", "goose migrations directory (applies on startup)")

		assertionPublicKeyFile = flag.String("assertion-public-key-file", "", "PEM file containing the gateway's Ed25519 assertion public key (enforces assertion auth)")
		assertionIssuer        = flag.String("assertion-issuer", gateway.DefaultAssertionIssuer, "expected assertion issuer")
		assertionAudience      = flag.String("assertion-audience", gateway.DefaultAssertionAudience, "expected assertion audience")

		allowSuperuser = flag.Bool("allow-superuser", false, "Allow a superuser/BYPASSRLS database role (local development only)")
		devInsecure    = flag.Bool("dev-insecure", false, "Trust a fixed organisation/role instead of the gateway assertion (local development/container only; never in production)")
		devOrgID       = flag.String("dev-org-id", "00000000-0000-0000-0000-000000000001", "Organisation id trusted by -dev-insecure")
		devRole        = flag.String("dev-role", "admin", "Role trusted by -dev-insecure (viewer, operator or admin)")

		downloadsDir       = flag.String("downloads-dir", "", "Directory holding HertexAgentSetup.exe / HertexAgent.msi (served at /downloads/; empty disables downloads)")
		policyKeyDir       = flag.String("policy-key-dir", "", "Software PKI key directory for the organisation policy-signing key (used by join codes)")
		controlPlaneCAFile = flag.String("control-plane-ca-file", "", "PEM file with the control-plane CA certificate to pin and embed in join codes")
	)
	flag.Parse()

	if *devInsecure {
		if *assertionPublicKeyFile != "" {
			return errors.New("admin: -dev-insecure cannot be combined with -assertion-public-key-file")
		}
		if !rbac.ValidRole(rbac.Role(*devRole)) {
			return fmt.Errorf("admin: -dev-role %q is not a known role", *devRole)
		}
		if *devOrgID == "" {
			return errors.New("admin: -dev-org-id is required with -dev-insecure")
		}
		devAssertion = &gateway.Assertion{
			Issuer: "dev", Audience: "dev", Subject: "dev",
			OrgID: *devOrgID, Role: *devRole, Route: "/",
		}
		log.Printf("WARNING: -dev-insecure is enabled; the admin API trusts organisation %s with role %s without a gateway assertion (never use in production)", *devOrgID, *devRole)
	}

	database, err := db.OpenDB(&db.DBConfig{
		Host:     *dbHost,
		Port:     *dbPort,
		User:     *dbUser,
		Password: *dbPass,
		DBName:   *dbName,
		SSLMode:  *dbSSLMode,
	})
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer database.Close()

	if *migrations != "" {
		if err := database.RunMigrations(*migrations); err != nil {
			return fmt.Errorf("run migrations: %w", err)
		}
	}

	if err := database.CheckRLSEnforcement(context.Background()); err != nil {
		if !*allowSuperuser {
			return fmt.Errorf("rls enforcement: %w", err)
		}
		log.Printf("WARNING: %v (allowed by -allow-superuser; local development only)", err)
	}

	var verifier *gateway.Verifier
	if *assertionPublicKeyFile != "" {
		data, err := os.ReadFile(*assertionPublicKeyFile)
		if err != nil {
			return fmt.Errorf("read assertion public key: %w", err)
		}
		publicKey, err := gateway.ParsePublicKeyPEM(data)
		if err != nil {
			return err
		}
		verifier, err = gateway.NewVerifier(publicKey, gateway.VerifierOptions{
			Issuer:   *assertionIssuer,
			Audience: *assertionAudience,
		})
		if err != nil {
			return err
		}
	}

	groups := devicegroup.NewService(database)
	inventorySvc := inventory.NewService(database, groups)

	handler := newHandlerWithConfig(database, verifier, inventorySvc, handlerConfig{
		DownloadsDir:       *downloadsDir,
		PolicyKeyDir:       *policyKeyDir,
		ControlPlaneCAFile: *controlPlaneCAFile,
	})
	server := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe()
	}()

	log.Printf("admin listening on %s (assertion_auth=%t)", *listen, verifier != nil)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
	}
	return nil
}

// handlerConfig carries the optional feature paths for the admin API. The zero
// value keeps the original behaviour: no installer downloads and no join-code
// key material (the portal then shows a warning instead of issuing a command
// the agent cannot verify).
type handlerConfig struct {
	DownloadsDir       string
	PolicyKeyDir       string
	ControlPlaneCAFile string
}

func newHandler(database *db.DB, verifier *gateway.Verifier, inventorySvc *inventory.Service) http.Handler {
	return newHandlerWithConfig(database, verifier, inventorySvc, handlerConfig{})
}

func newHandlerWithConfig(database *db.DB, verifier *gateway.Verifier, inventorySvc *inventory.Service, cfg handlerConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthHandler)
	// Installer downloads are public: the binary is not a secret, and the
	// endpoint must be able to fetch it before it has any credentials.
	mux.HandleFunc("/downloads/", downloadsHandler(cfg.DownloadsDir))

	mux.HandleFunc("/v1/admin/orgs", withAssertion(makeOrgHandler(database), verifier, rbac.PermManageOrg))
	mux.HandleFunc("/v1/admin/tokens", withAssertion(issueTokenHandler(database, cfg.PolicyKeyDir), verifier, rbac.PermManageTokens))
	// Fleet tokens and per-token status/revocation. The older /tokens route
	// stays as an alias so an existing console keeps working during an upgrade.
	mux.HandleFunc("/v1/admin/enrollment-tokens", withAssertion(issueTokenHandler(database, cfg.PolicyKeyDir), verifier, rbac.PermManageTokens))
	mux.HandleFunc("/v1/admin/enrollment-tokens/", withAssertionPerm(enrollmentTokenHandler(database), verifier,
		func(r *http.Request) rbac.Permission {
			if r.Method == http.MethodGet {
				return rbac.PermViewDevices
			}
			return rbac.PermManageTokens
		}))
	mux.HandleFunc("/v1/admin/enrollment-config", withAssertion(enrollmentConfigHandler(cfg), verifier, rbac.PermViewDevices))
	// The audit log is append-only for every role: the refusal is returned
	// before authentication so the guarantee holds even for direct calls.
	mux.HandleFunc("/v1/admin/audit", appendOnlyAuditRoute(auditHandler(inventorySvc), verifier))

	// Inventory endpoints back the admin portal. They are read-only and are
	// available to every authenticated role; the gateway assertion still
	// scopes every query to the caller's organisation.
	mux.HandleFunc("/v1/admin/policies", withAssertion(listPoliciesHandler(inventorySvc), verifier, rbac.PermViewPolicies))
	mux.HandleFunc("/v1/admin/policies/", withAssertion(getPolicyHandler(inventorySvc), verifier, rbac.PermViewPolicies))
	mux.HandleFunc("/v1/admin/devices", withAssertion(listDevicesHandler(inventorySvc), verifier, rbac.PermViewDevices))
	mux.HandleFunc("/v1/admin/devices/", withAssertionPerm(deviceSubresourceHandler(inventorySvc, database), verifier,
		deviceSubresourcePermission))
	mux.HandleFunc("/v1/admin/groups", withAssertionPerm(listGroupsHandler(inventorySvc), verifier,
		func(r *http.Request) rbac.Permission {
			if r.Method == http.MethodPost {
				return rbac.PermManageGroups
			}
			return rbac.PermViewGroups
		}))
	mux.HandleFunc("/v1/admin/usb-devices", withAssertionPerm(usbDevicesHandler(inventorySvc), verifier,
		func(r *http.Request) rbac.Permission {
			if r.Method == http.MethodGet {
				return rbac.PermViewDevices
			}
			return rbac.PermManageDevices
		}))
	mux.HandleFunc("/v1/admin/usb-devices/", withAssertionPerm(usbDeviceActionHandler(inventorySvc), verifier,
		func(r *http.Request) rbac.Permission {
			if r.Method == http.MethodGet {
				return rbac.PermViewDevices
			}
			return rbac.PermManageDevices
		}))
	mux.HandleFunc("/v1/admin/peripheral-rules", withAssertionPerm(peripheralRulesHandler(inventorySvc), verifier,
		func(r *http.Request) rbac.Permission {
			if r.Method == http.MethodGet {
				return rbac.PermViewDevices
			}
			return rbac.PermManageDevices
		}))
	mux.HandleFunc("/v1/admin/stats", withAssertion(statsHandler(inventorySvc), verifier, rbac.PermViewDevices))
	mux.HandleFunc("/v1/admin/session", withAssertion(sessionHandler(), verifier, rbac.PermViewDevices))

	// Simplified policy editing: one rule document per organisation plus the
	// per-device exceptions and the blocked-attempt feed the portal shows.
	mux.HandleFunc("/v1/admin/policy-rules", withAssertionPerm(policyRulesHandler(inventorySvc), verifier,
		func(r *http.Request) rbac.Permission {
			if r.Method == http.MethodPut {
				return rbac.PermCreatePolicy
			}
			return rbac.PermViewPolicies
		}))
	mux.HandleFunc("/v1/admin/domain-catalog", withAssertion(domainCatalogHandler(inventorySvc), verifier, rbac.PermViewPolicies))
	mux.HandleFunc("/v1/admin/violations", withAssertion(violationsHandler(inventorySvc), verifier, rbac.PermViewDevices))
	return mux
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// withAssertion verifies the gateway assertion and enforces the required
// permission before calling the wrapped handler. It extracts org_id and role
// from the assertion and passes them via context for downstream use.
func withAssertion(next http.HandlerFunc, verifier *gateway.Verifier, permission rbac.Permission) http.HandlerFunc {
	return withAssertionPerm(next, verifier, func(*http.Request) rbac.Permission {
		return permission
	})
}

// withAssertionPerm is the method-aware variant of withAssertion. It lets one
// route enforce different permissions per HTTP method, for example read-only
// access to a policy document but write access when it is saved.
func withAssertionPerm(next http.HandlerFunc, verifier *gateway.Verifier, permissionFor func(*http.Request) rbac.Permission) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var assertion *gateway.Assertion
		switch {
		case verifier != nil:
			token := r.Header.Get(gateway.HeaderGatewayAssertion)
			if token == "" {
				writeError(w, http.StatusUnauthorized, "unauthorized", "gateway assertion is missing")
				return
			}
			verified, err := verifier.Verify(token)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "unauthorized", "gateway assertion is invalid")
				return
			}
			assertion = verified
		case devAssertion != nil:
			// -dev-insecure only: trust the configured org/role for local
			// container development. main refuses to combine this with real
			// assertion auth and logs a warning at startup.
			synthetic := *devAssertion
			synthetic.Route = r.URL.Path
			assertion = &synthetic
		default:
			writeError(w, http.StatusServiceUnavailable, "assertion_auth", "assertion auth is not configured")
			return
		}
		role := rbac.Role(assertion.Role)
		if !rbac.ValidRole(role) {
			writeError(w, http.StatusForbidden, "forbidden", "unknown role")
			return
		}
		if err := rbac.Check(role, permissionFor(r)); err != nil {
			writeError(w, http.StatusForbidden, "forbidden", "role does not permit this operation")
			return
		}
		ctx := context.WithValue(r.Context(), assertionContextKey{}, assertion)
		next(w, r.WithContext(ctx))
	}
}

type assertionContextKey struct{}

func assertionFromContext(r *http.Request) *gateway.Assertion {
	a, _ := r.Context().Value(assertionContextKey{}).(*gateway.Assertion)
	return a
}

func makeOrgHandler(database *db.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		switch r.Method {
		case http.MethodPost:
			var req struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
				return
			}
			orgID, err := database.BootstrapOrg(r.Context(), req.Name)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"org_id": orgID})
		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
		}
	}
}

// appendOnlyAuditRoute refuses every attempt to mutate the audit trail before
// the request is authenticated. Reads still require a valid assertion with
// the audit:view permission.
func appendOnlyAuditRoute(next http.HandlerFunc, verifier *gateway.Verifier) http.HandlerFunc {
	read := withAssertion(next, verifier, rbac.PermViewAudit)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusForbidden, "forbidden", "audit events are immutable")
			return
		}
		read(w, r)
	}
}

// auditHandler serves the immutable audit trail.
//
// GET returns the events plus the newest Merkle anchor root. DELETE is always
// refused: the log is append-only for every role.
func auditHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			// The audit log is append-only. Return the explicit forbidden status
			// even for direct calls so the immutable-log contract is testable at
			// the API boundary as well as at the gateway.
			writeError(w, http.StatusForbidden, "forbidden", "audit events are immutable")
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}

		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		limit := 200
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "limit must be a positive integer")
				return
			}
			limit = parsed
		}

		events, anchor, err := svc.AuditEvents(r.Context(), assertion.OrgID, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"events": events,
			"anchor": anchor,
		})
	}
}

func issueTokenHandler(database *db.DB, policyKeyDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}

		var req struct {
			JTI        string `json:"jti"`
			DeviceHint string `json:"device_hint,omitempty"`
			TTLSeconds int64  `json:"ttl_seconds,omitempty"`
			GroupID    string `json:"group_id,omitempty"`
			Reusable   bool   `json:"reusable,omitempty"`
			MaxUses    *int   `json:"max_uses,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
			return
		}
		if req.JTI == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "jti is required")
			return
		}
		ttl := time.Duration(req.TTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 15 * time.Minute
		}
		if req.MaxUses != nil && *req.MaxUses <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "max_uses must be a positive integer")
			return
		}

		err := database.IssueEnrollmentTokenOptions(r.Context(), assertion.OrgID, db.EnrollmentTokenOptions{
			JTI:        req.JTI,
			TTL:        ttl,
			DeviceHint: req.DeviceHint,
			GroupID:    strings.TrimSpace(req.GroupID),
			Reusable:   req.Reusable,
			MaxUses:    req.MaxUses,
		})
		if err != nil {
			if errors.Is(err, db.ErrInvalidArgument) || errors.Is(err, db.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			if errors.Is(err, db.ErrConflict) {
				writeError(w, http.StatusConflict, "invalid_request", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}

		// The response carries the org policy-signing public key so the console
		// can pack it into the join code in the same round trip. A server that
		// has no key configured still issues the token; the console falls back
		// to /v1/admin/enrollment-config (which reports the same warning).
		policyPublicKey := ""
		if policyKeyDir != "" {
			if publicKey, err := pki.LoadOrCreatePolicySigningPublicKey(policyKeyDir, assertion.OrgID); err == nil {
				policyPublicKey = string(publicKey)
			} else {
				log.Printf("admin: policy-signing key for org %s unavailable: %v", assertion.OrgID, err)
			}
		}

		writeJSON(w, http.StatusCreated, map[string]any{
			"jti":                       req.JTI,
			"org_id":                    assertion.OrgID,
			"group_id":                  strings.TrimSpace(req.GroupID),
			"reusable":                  req.Reusable,
			"max_uses":                  req.MaxUses,
			"uses":                      0,
			"command":                   enrollmentCommand(assertion.OrgID, req.JTI),
			"expires_at":                time.Now().UTC().Add(ttl).Format(time.RFC3339),
			"policy_signing_public_key": policyPublicKey,
		})
	}
}

// enrollmentTokenHandler serves the enrollment-progress poll and revocation.
//
//	GET    /v1/admin/enrollment-tokens/{jti}         token status
//	DELETE /v1/admin/enrollment-tokens/{jti}         revoke
//	POST   /v1/admin/enrollment-tokens/{jti}/revoke  revoke
//
// The status poll is what the console uses to report "agent connected": the
// response names the device that consumed the token, so the operator does not
// have to type a hostname for the UI to find it.
func enrollmentTokenHandler(database *db.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		raw := strings.TrimPrefix(r.URL.Path, "/v1/admin/enrollment-tokens/")
		raw = strings.Trim(raw, "/")
		revoke := false
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(raw, "/revoke"):
			raw = strings.TrimSuffix(raw, "/revoke")
			revoke = true
		case r.Method == http.MethodDelete:
			revoke = true
		case r.Method == http.MethodGet:
		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
		jti := strings.Trim(raw, "/")
		if jti == "" || strings.Contains(jti, "/") {
			writeError(w, http.StatusBadRequest, "invalid_request", "a token id is required")
			return
		}

		if revoke {
			err := database.RevokeEnrollmentToken(r.Context(), assertion.OrgID, jti)
			if err != nil {
				if errors.Is(err, db.ErrNotFound) {
					writeError(w, http.StatusNotFound, "not_found", "enrollment token not found")
					return
				}
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"jti": jti, "status": "revoked"})
			return
		}

		token, err := database.EnrollmentTokenStatus(r.Context(), assertion.OrgID, jti)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "enrollment token not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}

		body := map[string]any{
			"jti":          token.JTI,
			"org_id":       token.OrgID,
			"status":       token.Status(time.Now().UTC()),
			"reusable":     token.Reusable,
			"max_uses":     token.MaxUses,
			"uses":         token.Uses,
			"group_id":     token.GroupID,
			"expires_at":   token.ExpiresAt.UTC().Format(time.RFC3339),
			"last_used_at": nil,
			"revoked_at":   nil,
		}
		if token.UsedAt != nil {
			body["used_at"] = token.UsedAt.UTC().Format(time.RFC3339)
		}
		if token.LastUsedAt != nil {
			body["last_used_at"] = token.LastUsedAt.UTC().Format(time.RFC3339)
		}
		if token.RevokedAt != nil {
			body["revoked_at"] = token.RevokedAt.UTC().Format(time.RFC3339)
		}
		if device, err := database.DeviceByEnrollmentToken(r.Context(), assertion.OrgID, jti); err == nil {
			body["device_id"] = device.DeviceID
			body["device_common_name"] = device.CommonName
			body["device_group"] = device.Group()
		} else if !errors.Is(err, db.ErrDeviceNotFound) {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}

		writeJSON(w, http.StatusOK, body)
	}
}

// enrollmentConfigHandler returns the material a join code must carry so the
// agent can verify the policy stream and pin the control plane's certificate:
// the organisation's Ed25519 policy-signing public key and the control-plane CA.
//
// A deployment that has not configured the paths still gets a 200 with
// warnings, so the console can render the command and explain what is missing
// instead of failing the whole enrollment screen.
func enrollmentConfigHandler(cfg handlerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}

		body := map[string]any{
			"org_id":                assertion.OrgID,
			"policy_public_key":     "",
			"server_ca_pem":         "",
			"server_ca_fingerprint": "",
			"warnings":              []string{},
		}
		warnings := make([]string, 0, 2)

		switch {
		case cfg.PolicyKeyDir != "":
			publicKey, err := pki.LoadOrCreatePolicySigningPublicKey(cfg.PolicyKeyDir, assertion.OrgID)
			if err != nil {
				warnings = append(warnings, "The organisation policy-signing key could not be loaded: "+err.Error())
			} else {
				body["policy_public_key"] = string(publicKey)
			}
		default:
			warnings = append(warnings, "This server has no policy-signing key configured (-policy-key-dir); the agent will refuse to start unless Agent:PolicySigningPublicKey is set out of band.")
		}

		if cfg.ControlPlaneCAFile != "" {
			pemBytes, err := os.ReadFile(cfg.ControlPlaneCAFile)
			switch {
			case err != nil:
				warnings = append(warnings, "The control-plane CA could not be read: "+err.Error())
			case len(pemBytes) == 0:
				warnings = append(warnings, "The control-plane CA file is empty; the agent cannot pin the server certificate.")
			default:
				body["server_ca_pem"] = string(pemBytes)
				if fingerprint, err := firstCertificateFingerprint(pemBytes); err == nil {
					body["server_ca_fingerprint"] = fingerprint
				} else {
					warnings = append(warnings, "The control-plane CA file has no PEM certificate: "+err.Error())
				}
			}
		} else {
			warnings = append(warnings, "This server has no control-plane CA configured (-control-plane-ca-file); the agent will fall back to the system trust store instead of pinning.")
		}

		body["warnings"] = warnings
		writeJSON(w, http.StatusOK, body)
	}
}

// firstCertificateFingerprint returns the hex SHA-256 of the first certificate
// in a PEM bundle. The installer accepts a join code whose fingerprint matches
// any certificate in the bundle, so this is an integrity check rather than a
// statement that the first block is the root.
func firstCertificateFingerprint(pemBytes []byte) (string, error) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return "", errors.New("no PEM certificate block found")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", fmt.Errorf("parse certificate: %w", err)
		}
		sum := sha256.Sum256(block.Bytes)
		return hex.EncodeToString(sum[:]), nil
	}
}

// downloadsHandler serves the Windows installer from a configured directory.
// The canonical name (HertexAgentSetup.exe) resolves to the newest versioned
// build, so a portal URL never has to be updated when the version changes.
func downloadsHandler(dir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
		if dir == "" {
			http.NotFound(w, r)
			return
		}

		name := path.Base(strings.TrimPrefix(r.URL.Path, "/downloads/"))
		if name == "" || name == "." || name == "/" || !allowedDownloadName(name) {
			http.NotFound(w, r)
			return
		}

		resolved, err := resolveDownload(dir, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(resolved)))
		http.ServeFile(w, r, resolved)
	}
}

func allowedDownloadName(name string) bool {
	switch {
	case name == "HertexAgentSetup.exe", name == "HertexAgent.msi":
		return true
	case strings.HasPrefix(name, "HertexAgentSetup-") && strings.HasSuffix(name, ".exe"):
		return true
	case strings.HasPrefix(name, "HertexAgent-") && strings.HasSuffix(name, ".msi"):
		return true
	default:
		return false
	}
}

func resolveDownload(dir, name string) (string, error) {
	exact := filepath.Join(dir, name)
	if info, err := os.Stat(exact); err == nil && !info.IsDir() {
		return exact, nil
	}

	var pattern string
	switch name {
	case "HertexAgentSetup.exe":
		pattern = filepath.Join(dir, "HertexAgentSetup-*.exe")
	case "HertexAgent.msi":
		pattern = filepath.Join(dir, "HertexAgent-*.msi")
	default:
		return "", fs.ErrNotExist
	}

	matches, err := filepath.Glob(pattern)
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fs.ErrNotExist
	}
	sort.Slice(matches, func(i, j int) bool {
		left, lerr := os.Stat(matches[i])
		right, rerr := os.Stat(matches[j])
		if lerr != nil || rerr != nil {
			return matches[i] > matches[j]
		}
		if left.ModTime().Equal(right.ModTime()) {
			return matches[i] > matches[j]
		}
		return left.ModTime().After(right.ModTime())
	})
	return matches[0], nil
}

// deviceSubresourcePermission maps a per-device sub-resource request to the
// required permission. Reads are available to every authenticated role;
// writes (policy overrides, recovery tokens) require device management.
func deviceSubresourcePermission(r *http.Request) rbac.Permission {
	if r.Method == http.MethodGet {
		return rbac.PermViewDevices
	}
	return rbac.PermManageDevices
}

// enrollmentCommand renders the copy-and-paste installer invocation the portal
// shows for a new or recovering endpoint. There is no `endpoint-agent enroll`
// subcommand: the agent reads its configuration from appsettings.json (written
// by the installer) or the HERTEX_* environment variables (legacy ENDPOINT_*
// names are still accepted).
func enrollmentCommand(orgID, jti string) string {
	return fmt.Sprintf(
		"HertexAgentSetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART "+
			"/CPADDRESS=https://<control-plane>:50051 /ORGID=%s /JTI=%s",
		orgID, jti,
	)
}

// listPoliciesHandler serves the policy inventory for the caller's org.
func listPoliciesHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		policies, err := svc.Policies(r.Context(), assertion.OrgID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": policies})
	}
}

// getPolicyHandler serves a single policy version. The path is
// /v1/admin/policies/{policy_id}[/{version_epoch}].
func getPolicyHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		remainder := trimPrefix(r.URL.Path, "/v1/admin/policies/")
		if remainder == "" {
			writeError(w, http.StatusBadRequest, "invalid_request", "policy_id is required")
			return
		}
		parts := splitPath(remainder)
		policyID := parts[0]

		var epoch uint64
		if len(parts) > 1 {
			parsed, err := parseUint(parts[1])
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "version_epoch must be a non-negative integer")
				return
			}
			epoch = parsed
		}

		policy, err := svc.Policy(r.Context(), assertion.OrgID, policyID, epoch)
		if err != nil {
			if errors.Is(err, inventory.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "policy not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, policy)
	}
}

// listDevicesHandler serves the device inventory for the caller's org.
func listDevicesHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		devices, err := svc.Devices(r.Context(), assertion.OrgID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
	}
}

// listGroupsHandler serves the device-group hierarchy for the caller's org.
// POST creates a new group under an existing parent.
func listGroupsHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}

		switch r.Method {
		case http.MethodGet:
			groups, err := svc.Groups(r.Context(), assertion.OrgID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal", err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"groups": groups})

		case http.MethodPost:
			var req struct {
				ID       string `json:"id"`
				Name     string `json:"name"`
				ParentID string `json:"parent_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
				return
			}
			group, err := svc.CreateGroup(r.Context(), assertion.OrgID, req.ID, req.Name, req.ParentID)
			if err != nil {
				switch {
				case errors.Is(err, devicegroup.ErrDuplicate):
					writeError(w, http.StatusConflict, "invalid_request", err.Error())
				case errors.Is(err, devicegroup.ErrInvalid),
					errors.Is(err, devicegroup.ErrGroupNotFound):
					writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
				default:
					writeError(w, http.StatusInternalServerError, "internal", err.Error())
				}
				return
			}
			writeJSON(w, http.StatusCreated, group)

		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
		}
	}
}

// statsHandler serves the aggregate dashboard figures.
func statsHandler(svc *inventory.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		stats, err := svc.Stats(r.Context(), assertion.OrgID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, stats)
	}
}

// sessionHandler returns the caller's identity and effective permissions so
// the portal can render exactly the actions the server permits.
func sessionHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "")
			return
		}
		assertion := assertionFromContext(r)
		if assertion == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing assertion")
			return
		}
		role := rbac.Role(assertion.Role)
		writeJSON(w, http.StatusOK, map[string]any{
			"org_id":      assertion.OrgID,
			"role":        role,
			"subject":     assertion.Subject,
			"permissions": inventory.Permissions(role),
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}

// trimPrefix removes a known prefix from a path.
func trimPrefix(path, prefix string) string {
	if len(path) >= len(prefix) && path[:len(prefix)] == prefix {
		return path[len(prefix):]
	}
	return path
}

// splitPath splits a cleaned path into its non-empty segments.
func splitPath(path string) []string {
	var segments []string
	current := ""
	for _, char := range path {
		if char == '/' {
			if current != "" {
				segments = append(segments, current)
				current = ""
			}
			continue
		}
		current += string(char)
	}
	if current != "" {
		segments = append(segments, current)
	}
	return segments
}

// parseUint parses a non-negative decimal integer.
func parseUint(value string) (uint64, error) {
	if value == "" {
		return 0, errors.New("empty value")
	}
	var result uint64
	for _, char := range value {
		if char < '0' || char > '9' {
			return 0, fmt.Errorf("invalid digit %q", char)
		}
		result = result*10 + uint64(char-'0')
	}
	return result, nil
}
