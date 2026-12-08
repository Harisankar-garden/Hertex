package db_test

// CHUNK-1.1: RLS regression/fuzz harness and migration hardening.
//
// These tests require a real PostgreSQL instance and are skipped unless
// TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL are set (same contract as the
// CHUNK-0.4 integration suite):
//
//	TEST_ADMIN_DATABASE_URL='postgres://postgres@127.0.0.1:5432/endpoint_security_test?sslmode=disable' \
//	TEST_DATABASE_URL='postgres://endpoint_cp_test:endpoint_cp_test@127.0.0.1:5432/endpoint_security_test?sslmode=disable' \
//	go test ./internal/db -run Integration -v
//
// The fuzz workload defaults to 100 organisations x 10,000 requests. Scale it
// down locally with RLS_FUZZ_ORGS / RLS_FUZZ_REQUESTS.

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"control-plane/internal/rlsfuzz"
)

func envInt(t *testing.T, key string, fallback int) int {
	t.Helper()
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		t.Fatalf("%s must be a positive integer, got %q", key, raw)
	}
	return n
}

func TestIntegrationRLSFuzz(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	if err := env.app.CheckRLSEnforcement(ctx); err != nil {
		t.Fatalf("fuzz harness must run as a role that cannot bypass RLS: %v", err)
	}

	cfg := rlsfuzz.Config{
		Orgs:          envInt(t, "RLS_FUZZ_ORGS", rlsfuzz.DefaultOrgs),
		DevicesPerOrg: envInt(t, "RLS_FUZZ_DEVICES_PER_ORG", rlsfuzz.DefaultDevicesPerOrg),
		Requests:      envInt(t, "RLS_FUZZ_REQUESTS", rlsfuzz.DefaultRequests),
		Workers:       envInt(t, "RLS_FUZZ_WORKERS", rlsfuzz.DefaultWorkers),
		Seed:          int64(envInt(t, "RLS_FUZZ_SEED", int(rlsfuzz.DefaultSeed))),
	}

	stats, err := rlsfuzz.Run(ctx, env.admin, env.app, cfg)
	if err != nil {
		t.Fatalf("RLS fuzz harness: %v", err)
	}

	t.Logf("RLS fuzz complete: %s (orgs=%d devices/org=%d workers=%d seed=%d)",
		stats, cfg.Orgs, cfg.DevicesPerOrg, cfg.Workers, cfg.Seed)

	if stats.Requests != int64(cfg.Requests) {
		t.Fatalf("executed %d requests, want %d", stats.Requests, cfg.Requests)
	}
	if stats.PoolProbes == 0 {
		t.Fatal("pool context-leak checks did not run")
	}
	if !stats.OK() {
		t.Fatalf("RLS fuzz found isolation violations: %s\nsamples:\n%s",
			stats, strings.Join(stats.Samples, "\n"))
	}
}

func TestIntegrationRLSHardening(t *testing.T) {
	env := newIntegrationEnv(t)
	ctx := context.Background()

	// No table in the app schema may be missing RLS/FORCE/policies.
	gaps, err := rlsfuzz.EnforcementGaps(ctx, env.app)
	if err != nil {
		t.Fatalf("enforcement gaps: %v", err)
	}
	if len(gaps) != 0 {
		t.Fatalf("RLS enforcement gaps: %s", strings.Join(gaps, "; "))
	}

	// The application role must not be able to bypass RLS.
	if err := env.app.CheckRLSEnforcement(ctx); err != nil {
		t.Fatalf("application role can bypass RLS: %v", err)
	}

	// The login role must actually receive the pinned session settings. Role
	// settings on endpoint_control_plane do not apply to login roles that only
	// inherit it, so migration 0003 also sets them at database scope.
	var effectiveSearchPath, effectiveRowSecurity string
	if err := env.app.QueryRowContext(ctx, `
		SELECT current_setting('search_path'), current_setting('row_security')`).
		Scan(&effectiveSearchPath, &effectiveRowSecurity); err != nil {
		t.Fatalf("read effective session settings: %v", err)
	}
	if !strings.Contains(effectiveSearchPath, "app") {
		t.Fatalf("login role is missing the app schema in search_path: %q", effectiveSearchPath)
	}
	if effectiveRowSecurity != "on" {
		t.Fatalf("login role has row_security=%q, want on", effectiveRowSecurity)
	}

	// Role-level settings are pinned by migration 0003.
	var roleSettings string
	if err := env.app.QueryRowContext(ctx, `
		SELECT coalesce(string_agg(array_to_string(s.setconfig, ','), ';'), '')
		FROM pg_db_role_setting s
		JOIN pg_roles r ON r.oid = s.setrole
		WHERE r.rolname = 'endpoint_control_plane'`).Scan(&roleSettings); err != nil {
		t.Fatalf("read role settings: %v", err)
	}
	if !strings.Contains(roleSettings, "row_security=on") {
		t.Fatalf("endpoint_control_plane is missing row_security=on (settings: %q)", roleSettings)
	}
	if !strings.Contains(roleSettings, "pg_catalog") {
		t.Fatalf("endpoint_control_plane is missing a pinned search_path (settings: %q)", roleSettings)
	}

	// New sessions must start without tenant context.
	var databaseSettings string
	if err := env.app.QueryRowContext(ctx, `
		SELECT coalesce(array_to_string(s.setconfig, ','), '')
		FROM pg_db_role_setting s
		WHERE s.setrole = 0
		  AND s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database())`).
		Scan(&databaseSettings); err != nil {
		t.Fatalf("read database settings: %v", err)
	}
	if !strings.Contains(databaseSettings, "app.current_org_id=") {
		t.Fatalf("database is missing the empty app.current_org_id default (settings: %q)", databaseSettings)
	}

	// A malformed context must fail closed (zero rows), not raise a cast error.
	tx, err := env.app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		"SELECT set_config('app.current_org_id', 'not-a-uuid', true)"); err != nil {
		t.Fatalf("set malformed context: %v", err)
	}
	var rows int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM app.devices").Scan(&rows); err != nil {
		t.Fatalf("malformed context should fail closed without an error: %v", err)
	}
	if rows != 0 {
		t.Fatalf("malformed context returned %d device rows", rows)
	}
}
