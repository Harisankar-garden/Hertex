package db_test

// Integration coverage for the violations projection: the enforcement events an
// endpoint agent submits must land in app.violations so the console's
// violations feed, the violations_24h statistic and the per-device report
// stop being empty.
//
// The suite runs against a real PostgreSQL instance because the projection
// depends on the RLS policies, the CHECK constraints on app.violations and the
// ON CONFLICT idempotency of the unique (org_id, violation_id) key.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	device "contracts.proto"
	"control-plane/internal/audit"
	"control-plane/internal/db"
	"control-plane/internal/enrollment"
	"control-plane/internal/eventtypes"
)

func submitEnforcementEvent(
	t *testing.T,
	svc *audit.Service,
	ctx context.Context,
	orgID, deviceID, eventID, eventType string,
	metadata map[string]string,
) {
	t.Helper()

	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatalf("marshal metadata: %v", err)
	}
	hash := sha256.Sum256([]byte(eventID))

	if _, err := svc.Submit(ctx, orgID, deviceID, &device.AuditEvent{
		EventId:       eventID,
		EventType:     eventType,
		PayloadHash:   hash[:],
		TimestampUnix: uint64(time.Now().Unix()),
		MetadataJson:  raw,
	}); err != nil {
		t.Fatalf("submit %s: %v", eventType, err)
	}
}

func listViolations(t *testing.T, env *integrationEnv, orgID, deviceID string) []*db.Violation {
	t.Helper()

	var records []*db.Violation
	if err := env.app.WithOrgTx(context.Background(), orgID, func(tx db.Tx) error {
		var err error
		records, err = tx.ListViolations(context.Background(), orgID, deviceID, 100)
		return err
	}); err != nil {
		t.Fatalf("list violations: %v", err)
	}
	return records
}

func TestIntegrationViolationProjection(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	orgA := env.newOrg(t, "Projection Org A")
	orgB := env.newOrg(t, "Projection Org B")

	enroll := func(orgID, deviceID string) {
		t.Helper()
		if err := env.app.IssueEnrollmentToken(ctx, orgID, deviceID+"-token", 30*time.Minute, deviceID); err != nil {
			t.Fatalf("issue token: %v", err)
		}
		csr, _ := makeDeviceCSR(t, deviceID)
		enrollSvc := enrollment.NewService(env.app, env.pki)
		if _, err := enrollSvc.Enroll(ctx, &device.EnrollmentRequest{
			Jti: deviceID + "-token", OrgId: orgID, Csr: csr,
		}, ""); err != nil {
			t.Fatalf("enroll %s: %v", deviceID, err)
		}
	}

	enroll(orgA, "laptop-a")
	enroll(orgB, "laptop-b")

	auditSvc := audit.NewService(env.app)

	// A blocked domain becomes a violation.
	submitEnforcementEvent(t, auditSvc, ctx, orgA, "laptop-a", "evt-domain-1",
		eventtypes.DomainBlocked, map[string]string{
			"action":    eventtypes.ActionBlocked,
			"target":    "github.com",
			"policy_id": "pol-1",
		})

	// A blocked application becomes a violation.
	submitEnforcementEvent(t, auditSvc, ctx, orgA, "laptop-a", "evt-app-1",
		eventtypes.ApplicationBlocked, map[string]string{
			"action":    eventtypes.ActionBlocked,
			"target":    "evil.exe",
			"policy_id": "pol-1",
		})

	// A storage device that was actually blocked becomes a violation.
	submitEnforcementEvent(t, auditSvc, ctx, orgA, "laptop-a", "evt-usb-1",
		eventtypes.USBStorageDetected, map[string]string{
			"action":        eventtypes.ActionBlocked,
			"target":        "SN-123",
			"serial_number": "SN-123",
			"policy_id":     "pol-2",
		})

	// A storage device the policy merely permitted is a detection, not a
	// violation, and must not be counted as one.
	submitEnforcementEvent(t, auditSvc, ctx, orgA, "laptop-a", "evt-usb-allowed",
		eventtypes.USBStorageDetected, map[string]string{
			"action": eventtypes.ActionAllowed,
			"target": "SN-456",
		})

	// A lifecycle event is telemetry, not a violation.
	submitEnforcementEvent(t, auditSvc, ctx, orgA, "laptop-a", "evt-enrolled",
		eventtypes.AgentEnrolled, map[string]string{
			"action": eventtypes.ActionBlocked,
			"target": "laptop-a",
		})

	violations := listViolations(t, env, orgA, "laptop-a")
	if len(violations) != 3 {
		t.Fatalf("expected three violations, got %d: %+v", len(violations), violations)
	}

	byTarget := make(map[string]*db.Violation, len(violations))
	for _, violation := range violations {
		byTarget[violation.Target] = violation
	}

	domain, ok := byTarget["github.com"]
	if !ok {
		t.Fatal("the blocked domain is missing from the violations feed")
	}
	if domain.Kind != "domain" || domain.Action != eventtypes.ActionBlocked {
		t.Fatalf("unexpected domain violation: %+v", domain)
	}
	if domain.PolicyID != "pol-1" {
		t.Fatalf("expected the policy id to be carried through, got %q", domain.PolicyID)
	}
	if domain.DeviceID != "laptop-a" {
		t.Fatalf("expected the violation to name the device, got %q", domain.DeviceID)
	}

	application, ok := byTarget["evil.exe"]
	if !ok {
		t.Fatal("the blocked application is missing from the violations feed")
	}
	if application.Kind != "application" {
		t.Fatalf("unexpected application violation: %+v", application)
	}

	storage, ok := byTarget["SN-123"]
	if !ok {
		t.Fatal("the blocked storage device is missing from the violations feed")
	}
	if storage.Kind != "external_device" {
		t.Fatalf("unexpected storage violation: %+v", storage)
	}
	if storage.PolicyID != "pol-2" {
		t.Fatalf("expected the policy id to be carried through, got %q", storage.PolicyID)
	}

	if _, ok := byTarget["SN-456"]; ok {
		t.Fatal("a permitted storage device must not appear in the violations feed")
	}
	if _, ok := byTarget["laptop-a"]; ok {
		t.Fatal("a lifecycle event must not appear in the violations feed")
	}

	// The dashboard counters must see the three blocked attempts.
	var counts *db.ViolationCounts
	if err := env.app.WithOrgTx(ctx, orgA, func(tx db.Tx) error {
		var err error
		counts, err = tx.ViolationCounts(ctx, orgA, "laptop-a", time.Now().UTC().Add(-24*time.Hour))
		return err
	}); err != nil {
		t.Fatalf("violation counts: %v", err)
	}
	if counts.Total != 3 || counts.Last24h != 3 {
		t.Fatalf("expected three violations in the last 24 hours, got %+v", counts)
	}
	if counts.Domain != 1 || counts.Application != 1 || counts.ExternalDevice != 1 {
		t.Fatalf("expected one violation per kind, got %+v", counts)
	}

	// Replaying the same event must not duplicate the violation.
	submitEnforcementEvent(t, auditSvc, ctx, orgA, "laptop-a", "evt-domain-1",
		eventtypes.DomainBlocked, map[string]string{
			"action":    eventtypes.ActionBlocked,
			"target":    "github.com",
			"policy_id": "pol-1",
		})
	if replayed := listViolations(t, env, orgA, "laptop-a"); len(replayed) != 3 {
		t.Fatalf("a replayed event created a duplicate violation: %+v", replayed)
	}

	// Another tenant's violations must never leak into this one.
	submitEnforcementEvent(t, auditSvc, ctx, orgB, "laptop-b", "evt-domain-b",
		eventtypes.DomainBlocked, map[string]string{
			"action": eventtypes.ActionBlocked,
			"target": "other.example",
		})
	if leaked := listViolations(t, env, orgA, "laptop-a"); len(leaked) != 3 {
		t.Fatalf("another tenant's violation leaked in: %+v", leaked)
	}
	if other := listViolations(t, env, orgB, "laptop-b"); len(other) != 1 {
		t.Fatalf("expected one violation for the other tenant, got %+v", other)
	}
}
