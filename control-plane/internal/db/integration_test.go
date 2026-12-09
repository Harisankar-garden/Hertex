package db_test

// Integration tests for CHUNK-0.4. They require a real PostgreSQL instance and
// are skipped unless TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL are set.
//
// Example:
//   createdb endpoint_security_test
//   TEST_ADMIN_DATABASE_URL='postgres://postgres@127.0.0.1:55432/endpoint_security_test?sslmode=disable' \
//   TEST_DATABASE_URL='postgres://endpoint_cp_test:endpoint_cp_test@127.0.0.1:55432/endpoint_security_test?sslmode=disable' \
//   go test ./internal/db -run Integration -v

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	device "contracts.proto"
	"control-plane.pki"
	"control-plane/internal/audit"
	"control-plane/internal/db"
	"control-plane/internal/enrollment"
	"control-plane/internal/envelope"
	"control-plane/internal/policy"
)

const (
	testAppRole = "endpoint_cp_test"
	testAppPass = "endpoint_cp_test"
)

type integrationEnv struct {
	admin *db.DB
	app   *db.DB
	pki   *pki.MockSoftwareHSM
}

func newIntegrationEnv(t *testing.T) *integrationEnv {
	t.Helper()
	adminURL := os.Getenv("TEST_ADMIN_DATABASE_URL")
	appURL := os.Getenv("TEST_DATABASE_URL")
	if adminURL == "" || appURL == "" {
		t.Skip("set TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL to run PostgreSQL integration tests")
	}

	admin, err := db.OpenDBURL(adminURL)
	if err != nil {
		t.Fatalf("open admin db: %v", err)
	}

	if _, err := admin.Exec(`DROP SCHEMA IF EXISTS app CASCADE`); err != nil {
		t.Fatalf("drop app schema: %v", err)
	}
	if _, err := admin.Exec(`DROP TABLE IF EXISTS goose_db_version CASCADE`); err != nil {
		t.Fatalf("drop goose table: %v", err)
	}

	migrationsDir := os.Getenv("TEST_MIGRATIONS_DIR")
	if migrationsDir == "" {
		migrationsDir = filepath.Join("..", "..", "migrations")
	}
	if err := admin.RunMigrations(migrationsDir); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	if _, err := admin.Exec(`
		DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '` + testAppRole + `') THEN
				CREATE ROLE ` + testAppRole + ` LOGIN PASSWORD '` + testAppPass + `';
			ELSE
				ALTER ROLE ` + testAppRole + ` PASSWORD '` + testAppPass + `';
			END IF;
		END;
		$$;
		GRANT endpoint_control_plane TO ` + testAppRole + `;`); err != nil {
		t.Fatalf("create app role: %v", err)
	}

	app, err := db.OpenDBURL(appURL)
	if err != nil {
		t.Fatalf("open app db: %v", err)
	}

	keyDir := t.TempDir()
	pkiImpl := pki.NewMockSoftwareHSM(keyDir)
	if err := pkiImpl.Initialize(context.Background(), &pki.PKIConfig{
		Backend:     "software",
		SoftwareHSM: &pki.SoftwareHSMConfig{KeyDir: keyDir},
		RootCA: &pki.RootCAConfig{
			Subject:       "Integration Root CA",
			KeyAlgorithm:  pki.KeyAlgorithmECDSAP256,
			ValidityYears: 10,
		},
		IntermediateCA: &pki.IntermediateCAConfig{
			KeyAlgorithm:  pki.KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
		PolicySigning: &pki.PolicySigningConfig{KeyIDTemplate: "policy-signing-{org_id}"},
	}); err != nil {
		t.Fatalf("initialize pki: %v", err)
	}

	t.Cleanup(func() {
		_ = pkiImpl.Close()
		_ = app.Close()
		_ = admin.Close()
	})

	return &integrationEnv{admin: admin, app: app, pki: pkiImpl}
}

func (e *integrationEnv) newOrg(t *testing.T, name string) string {
	t.Helper()
	orgID, err := e.app.BootstrapOrg(context.Background(), name)
	if err != nil {
		t.Fatalf("bootstrap org %s: %v", name, err)
	}
	return orgID
}

func makeDeviceCSR(t *testing.T, commonName string) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	return der, key
}

func parsePEMCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("issued certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func TestIntegrationRLSIsolation(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	orgA := env.newOrg(t, "Org A")
	orgB := env.newOrg(t, "Org B")

	insertDevice := func(orgID, deviceID string) {
		t.Helper()
		if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
			return tx.UpsertDevice(ctx, &db.Device{OrgID: orgID, DeviceID: deviceID})
		}); err != nil {
			t.Fatalf("insert device %s: %v", deviceID, err)
		}
	}
	insertDevice(orgA, "device-a")
	insertDevice(orgB, "device-b")

	countDevices := func(orgID string) int {
		t.Helper()
		tx, err := env.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", orgID); err != nil {
			t.Fatalf("set org: %v", err)
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM app.devices").Scan(&count); err != nil {
			t.Fatalf("count devices: %v", err)
		}
		return count
	}

	if got := countDevices(orgA); got != 1 {
		t.Fatalf("org A should see 1 device, saw %d", got)
	}
	if got := countDevices(orgB); got != 1 {
		t.Fatalf("org B should see 1 device, saw %d", got)
	}

	// No tenant context must never return rows.
	var noContext int
	if err := env.app.QueryRowContext(ctx, "SELECT count(*) FROM app.devices").Scan(&noContext); err != nil {
		t.Fatalf("query without context: %v", err)
	}
	if noContext != 0 {
		t.Fatalf("query without tenant context leaked %d rows", noContext)
	}

	// Cross-org write must be blocked by WITH CHECK on the same connection.
	tx, err := env.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin cross-org tx: %v", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", orgA); err != nil {
		t.Fatalf("set org: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO app.devices (org_id, device_id) VALUES ($1, 'cross-org')`, orgB); err == nil {
		t.Fatal("cross-org insert unexpectedly succeeded")
	}
}

func TestIntegrationEnrollmentAndTokenReplay(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	orgID := env.newOrg(t, "Enrollment Org")
	if err := env.app.IssueEnrollmentToken(ctx, orgID, "token-integration", 30*time.Minute, "laptop-int"); err != nil {
		t.Fatalf("issue token: %v", err)
	}

	csr, key := makeDeviceCSR(t, "device-ignored")
	svc := enrollment.NewService(env.app, env.pki)
	resp, err := svc.Enroll(ctx, &device.EnrollmentRequest{
		Jti:   "token-integration",
		OrgId: orgID,
		Csr:   csr,
	}, "")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	cert := parsePEMCert(t, resp.GetDeviceCertificate())
	if cert.Subject.CommonName != "device-laptop-int" {
		t.Fatalf("unexpected CN: %s", cert.Subject.CommonName)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != orgID {
		t.Fatalf("certificate missing org identity: %v", cert.Subject.Organization)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		t.Fatal("certificate is not bound to the CSR public key")
	}

	// Replay must fail.
	if _, err := svc.Enroll(ctx, &device.EnrollmentRequest{
		Jti: "token-integration", OrgId: orgID, Csr: csr,
	}, ""); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatalf("expected replay to be denied, got %v", err)
	}

	// Another org cannot use (or even see) the token.
	otherOrg := env.newOrg(t, "Other Org")
	if _, err := svc.Enroll(ctx, &device.EnrollmentRequest{
		Jti: "token-integration", OrgId: otherOrg, Csr: csr,
	}, ""); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatalf("cross-org token use should be denied, got %v", err)
	}
}

func TestIntegrationFleetTokenEnrollsGroupAndHonoursMaxUses(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	orgID := env.newOrg(t, "Fleet Org")
	groupID := "finance-workstations"
	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.CreateDeviceGroup(ctx, &db.DeviceGroup{
			OrgID:   orgID,
			GroupID: groupID,
			Name:    "Finance Workstations",
		})
	}); err != nil {
		t.Fatalf("create group: %v", err)
	}

	maxUses := 2
	if err := env.app.IssueEnrollmentTokenOptions(ctx, orgID, db.EnrollmentTokenOptions{
		JTI:      "fleet-integration",
		TTL:      time.Hour,
		GroupID:  groupID,
		Reusable: true,
		MaxUses:  &maxUses,
	}); err != nil {
		t.Fatalf("issue fleet token: %v", err)
	}

	status, err := env.app.EnrollmentTokenStatus(ctx, orgID, "fleet-integration")
	if err != nil {
		t.Fatalf("read token status: %v", err)
	}
	if got := status.Status(time.Now().UTC()); got != "active" {
		t.Fatalf("fresh fleet token status = %q, want active", got)
	}
	if !status.Reusable || status.MaxUses == nil || *status.MaxUses != maxUses {
		t.Fatalf("fleet token metadata = %+v", status)
	}

	svc := enrollment.NewService(env.app, env.pki)
	for _, hostname := range []string{"device-fin-01", "device-fin-02"} {
		csr, _ := makeDeviceCSR(t, hostname)
		if _, err := svc.Enroll(ctx, &device.EnrollmentRequest{
			Jti: "fleet-integration", OrgId: orgID, Csr: csr,
		}, ""); err != nil {
			t.Fatalf("enroll %s with fleet token: %v", hostname, err)
		}
	}

	status, err = env.app.EnrollmentTokenStatus(ctx, orgID, "fleet-integration")
	if err != nil {
		t.Fatalf("re-read token status: %v", err)
	}
	if status.Uses != maxUses {
		t.Fatalf("uses = %d, want %d", status.Uses, maxUses)
	}
	if got := status.Status(time.Now().UTC()); got != "exhausted" {
		t.Fatalf("exhausted token status = %q, want exhausted", got)
	}

	// The fleet key's group must be written into every device's metadata so it
	// inherits the group's policy without a second admin call.
	for _, hostname := range []string{"device-fin-01", "device-fin-02"} {
		var metadataGroup string
		if err := env.admin.QueryRowContext(ctx,
			`SELECT COALESCE(metadata->>'group', '') FROM app.devices WHERE org_id = $1 AND common_name = $2`,
			orgID, hostname).Scan(&metadataGroup); err != nil {
			t.Fatalf("read metadata for %s: %v", hostname, err)
		}
		if metadataGroup != groupID {
			t.Fatalf("%s group = %q, want %q", hostname, metadataGroup, groupID)
		}
	}

	// Progress polling links the token to a device it enrolled.
	deviceRecord, err := env.app.DeviceByEnrollmentToken(ctx, orgID, "fleet-integration")
	if err != nil {
		t.Fatalf("find enrolled device: %v", err)
	}
	if deviceRecord.DeviceID != "fin-02" && deviceRecord.DeviceID != "fin-01" {
		t.Fatalf("unexpected enrolled device %q", deviceRecord.DeviceID)
	}

	// The next enrollment is over the limit.
	csr, _ := makeDeviceCSR(t, "device-fin-03")
	if _, err := svc.Enroll(ctx, &device.EnrollmentRequest{
		Jti: "fleet-integration", OrgId: orgID, Csr: csr,
	}, ""); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatalf("enrollment past max_uses should be denied, got %v", err)
	}

	// Revocation retires the key immediately.
	if err := env.app.RevokeEnrollmentToken(ctx, orgID, "fleet-integration"); err != nil {
		t.Fatalf("revoke fleet token: %v", err)
	}
	status, err = env.app.EnrollmentTokenStatus(ctx, orgID, "fleet-integration")
	if err != nil {
		t.Fatalf("read revoked token: %v", err)
	}
	if got := status.Status(time.Now().UTC()); got != "revoked" {
		t.Fatalf("revoked token status = %q, want revoked", got)
	}
}

func TestIntegrationPolicyAtRestEncryptionAndVerification(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	orgID := env.newOrg(t, "Policy Org")
	kms, err := envelope.GenerateLocalKMS()
	if err != nil {
		t.Fatalf("generate kms: %v", err)
	}
	envManager := envelope.NewManager(kms, env.app)
	svc := policy.NewService(env.app, env.pki, envManager)

	bundle, err := svc.Create(ctx, orgID, "baseline", []byte(`{"usb":"block"}`), time.Hour)
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	// Stored payload must be ciphertext, not the canonical plaintext.
	var stored []byte
	if err := env.admin.QueryRowContext(ctx,
		`SELECT payload FROM app.policies WHERE org_id = $1 AND policy_id = 'baseline'`, orgID).Scan(&stored); err != nil {
		t.Fatalf("read stored policy: %v", err)
	}
	if string(stored) == string(bundle.Payload) || len(stored) == 0 {
		t.Fatal("policy payload is not encrypted at rest")
	}

	got, err := svc.Get(ctx, orgID, "baseline", 0)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if got.VersionEpoch != bundle.VersionEpoch {
		t.Fatalf("epoch mismatch: %d vs %d", got.VersionEpoch, bundle.VersionEpoch)
	}

	// Assign the policy globally and verify the device-facing query path.
	tx, err := env.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin assignment tx: %v", err)
	}
	if _, err := tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", orgID); err != nil {
		t.Fatalf("set org: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO app.policy_assignments (org_id, policy_id, device_id)
		SELECT $1, id, NULL
		FROM app.policies
		WHERE org_id = $1 AND policy_id = 'baseline'
		ORDER BY version_epoch DESC
		LIMIT 1`, orgID); err != nil {
		t.Fatalf("assign policy: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit assignment: %v", err)
	}

	assigned, err := svc.GetAssigned(ctx, orgID, "laptop-assigned", "", 0)
	if err != nil {
		t.Fatalf("get assigned policies: %v", err)
	}
	if len(assigned) != 1 || assigned[0].PolicyID != "baseline" {
		t.Fatalf("unexpected assigned policies: %+v", assigned)
	}

	// Cross-org reads must fail closed.
	otherOrg := env.newOrg(t, "Other Policy Org")
	if _, err := svc.Get(ctx, otherOrg, "baseline", 0); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("cross-org policy read should be NotFound, got %v", err)
	}
	if assignedOther, err := svc.GetAssigned(ctx, otherOrg, "laptop-assigned", "", 0); err != nil {
		t.Fatalf("cross-org GetAssigned: %v", err)
	} else if len(assignedOther) != 0 {
		t.Fatalf("cross-org assignment leaked %d policies", len(assignedOther))
	}
}

func TestIntegrationPolicyAssignmentUpsertAndAnchorInsert(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()
	orgID := env.newOrg(t, "Assignment Org")

	kms, err := envelope.GenerateLocalKMS()
	if err != nil {
		t.Fatalf("generate kms: %v", err)
	}
	envManager := envelope.NewManager(kms, env.app)
	policySvc := policy.NewService(env.app, env.pki, envManager)
	if _, err := policySvc.Create(ctx, orgID, "assignment-policy", []byte(`{"usb":"block"}`), time.Hour); err != nil {
		t.Fatalf("create policy: %v", err)
	}

	var policyRowID string
	assignment := &db.PolicyAssignment{OrgID: orgID, Priority: 100}
	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		record, err := tx.GetPolicy(ctx, orgID, "assignment-policy", 0)
		if err != nil {
			return err
		}
		policyRowID = record.ID
		assignment.PolicyID = policyRowID
		if err := tx.AssignPolicy(ctx, assignment); err != nil {
			return err
		}

		// Reassigning the same normalized scope updates the existing row.
		assignment.Priority = 42
		return tx.AssignPolicy(ctx, assignment)
	}); err != nil {
		t.Fatalf("assign policy: %v", err)
	}

	var assignments []*db.PolicyAssignment
	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var err error
		assignments, err = tx.ListAssignments(ctx, orgID, policyRowID)
		return err
	}); err != nil {
		t.Fatalf("list assignments: %v", err)
	}
	if len(assignments) != 1 {
		t.Fatalf("assignment count = %d, want 1", len(assignments))
	}
	if assignments[0].Priority != 42 || assignments[0].DeviceGroup != "" || assignments[0].DeviceID != nil {
		t.Fatalf("unexpected assignment after upsert: %+v", assignments[0])
	}

	// A non-empty group is a distinct logical scope.
	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.AssignPolicy(ctx, &db.PolicyAssignment{
			OrgID:       orgID,
			PolicyID:    policyRowID,
			DeviceGroup: "engineering",
			Priority:    10,
		})
	}); err != nil {
		t.Fatalf("assign policy group: %v", err)
	}
	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.UnassignPolicy(ctx, orgID, policyRowID, nil, "")
	}); err != nil {
		t.Fatalf("unassign global policy: %v", err)
	}
	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		var err error
		assignments, err = tx.ListAssignments(ctx, orgID, policyRowID)
		return err
	}); err != nil {
		t.Fatalf("list assignments after unassign: %v", err)
	}
	if len(assignments) != 1 || assignments[0].DeviceGroup != "engineering" {
		t.Fatalf("unexpected assignments after unassign: %+v", assignments)
	}

	// The application role must be able to persist Merkle anchors.
	root := make([]byte, 32)
	if err := env.app.WithOrgTx(ctx, orgID, func(tx db.Tx) error {
		return tx.InsertAnchor(ctx, orgID, 1, root, []byte("signature"))
	}); err != nil {
		t.Fatalf("insert anchor with application role: %v", err)
	}
	var anchorCount int
	if err := env.admin.QueryRowContext(ctx,
		`SELECT count(*) FROM app.anchors WHERE org_id = $1`, orgID).Scan(&anchorCount); err != nil {
		t.Fatalf("count anchors: %v", err)
	}
	if anchorCount != 1 {
		t.Fatalf("anchor count = %d, want 1", anchorCount)
	}
}

func TestIntegrationAuditAppendOnly(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	orgID := env.newOrg(t, "Audit Org")
	if err := env.app.IssueEnrollmentToken(ctx, orgID, "audit-token", 30*time.Minute, "audit-laptop"); err != nil {
		t.Fatalf("issue token: %v", err)
	}
	csr, _ := makeDeviceCSR(t, "device-audit")
	enrollSvc := enrollment.NewService(env.app, env.pki)
	if _, err := enrollSvc.Enroll(ctx, &device.EnrollmentRequest{
		Jti: "audit-token", OrgId: orgID, Csr: csr,
	}, ""); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	hash := sha256.Sum256([]byte("audit payload"))
	auditSvc := audit.NewService(env.app)
	ack, err := auditSvc.Submit(ctx, orgID, "audit-laptop", &device.AuditEvent{
		EventId:       "evt-integration",
		EventType:     "usb_blocked",
		PayloadHash:   hash[:],
		TimestampUnix: uint64(time.Now().Unix()),
	})
	if err != nil {
		t.Fatalf("submit audit: %v", err)
	}
	if !ack.GetAccepted() {
		t.Fatal("audit event was not accepted")
	}

	// Duplicate delivery is idempotent.
	if _, err := auditSvc.Submit(ctx, orgID, "audit-laptop", &device.AuditEvent{
		EventId:       "evt-integration",
		EventType:     "usb_blocked",
		PayloadHash:   hash[:],
		TimestampUnix: uint64(time.Now().Unix()),
	}); err != nil {
		t.Fatalf("duplicate audit submit: %v", err)
	}

	mutate := func(query string) error {
		tx, err := env.app.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", orgID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, query)
		return err
	}
	if err := mutate(`UPDATE app.audit_events SET event_type = 'tampered'`); err == nil {
		t.Fatal("UPDATE on audit_events unexpectedly succeeded")
	}
	if err := mutate(`DELETE FROM app.audit_events`); err == nil {
		t.Fatal("DELETE on audit_events unexpectedly succeeded")
	}
}
