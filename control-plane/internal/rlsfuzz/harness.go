// Package rlsfuzz is an automated regression/fuzz harness for the PostgreSQL
// row-level-security (RLS) tenant boundary.
//
// It seeds many organisations, then runs a deterministic pseudo-random mix of
// tenant-scoped reads, cross-tenant reads/writes, pool-context probes and
// malformed-context probes against the real database as the non-superuser
// application role. Any cross-org row, cross-org mutation, leaked
// app.current_org_id setting, or unexpected error is recorded as a failure.
//
// The harness is used by the CHUNK-1.1 integration gate:
//
//	go test ./internal/db -run TestIntegrationRLSFuzz -v
package rlsfuzz

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"

	"control-plane/internal/db"
)

// Defaults for the CHUNK-1.1 acceptance gate.
const (
	DefaultOrgs          = 100
	DefaultDevicesPerOrg = 3
	DefaultRequests      = 10000
	DefaultWorkers       = 8
	DefaultSeed          = int64(1)
	DefaultMaxSamples    = 20
)

// errDetectedWrite aborts a transaction after a suspected cross-org mutation so
// the harness never commits data that a buggy policy allowed through.
var errDetectedWrite = errors.New("cross-org mutation detected")

// errExpectedBlock rolls back a transaction after PostgreSQL correctly rejected
// a cross-org statement. The failed statement aborts the transaction, so a
// COMMIT would itself fail; rollback is the expected success path.
var errExpectedBlock = errors.New("statement blocked by RLS as expected")

// Config controls a fuzz run.
type Config struct {
	Orgs          int   // number of organisations to seed
	DevicesPerOrg int   // devices per organisation
	Requests      int   // total fuzzed requests across all workers
	Workers       int   // concurrent workers sharing the connection pool
	Seed          int64 // deterministic RNG seed
	MaxSamples    int   // cap on retained failure samples
}

func (c Config) normalized() Config {
	if c.Orgs <= 0 {
		c.Orgs = DefaultOrgs
	}
	if c.DevicesPerOrg <= 0 {
		c.DevicesPerOrg = DefaultDevicesPerOrg
	}
	if c.Requests <= 0 {
		c.Requests = DefaultRequests
	}
	if c.Workers <= 0 {
		c.Workers = DefaultWorkers
	}
	if c.Workers > c.Requests {
		c.Workers = c.Requests
	}
	if c.Seed == 0 {
		c.Seed = DefaultSeed
	}
	if c.MaxSamples <= 0 {
		c.MaxSamples = DefaultMaxSamples
	}
	return c
}

// Stats is the outcome of a run.
type Stats struct {
	Requests       int64    // fuzzed requests executed
	OwnReads       int64    // tenant-scoped read operations
	DomainReads    int64    // reads through the db.Tx domain surface
	PoolProbes     int64    // no-context connection-pool probes
	CrossOrgReads  int64    // rows visible across an org boundary
	CrossOrgWrites int64    // mutations that crossed an org boundary
	ContextLeaks   int64    // leaked app.current_org_id on a pooled connection
	Errors         int64    // unexpected errors
	Samples        []string // first MaxSamples failures, for diagnostics
}

// OK reports whether the run found no isolation violations.
func (s *Stats) OK() bool {
	return s.CrossOrgReads == 0 && s.CrossOrgWrites == 0 && s.ContextLeaks == 0 && s.Errors == 0
}

// String returns a compact one-line summary for logs.
func (s *Stats) String() string {
	return fmt.Sprintf(
		"requests=%d own_reads=%d domain_reads=%d pool_probes=%d cross_org_reads=%d cross_org_writes=%d context_leaks=%d errors=%d",
		s.Requests, s.OwnReads, s.DomainReads, s.PoolProbes,
		s.CrossOrgReads, s.CrossOrgWrites, s.ContextLeaks, s.Errors,
	)
}

type orgFixture struct {
	ID        string
	DeviceIDs []string
}

type recorder struct {
	stats   *Stats
	max     int
	mu      sync.Mutex
	samples []string
}

func (r *recorder) fail(format string, args ...interface{}) {
	atomic.AddInt64(&r.stats.Errors, 1)
	r.sample(format, args...)
}

func (r *recorder) sample(format string, args ...interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.samples) < r.max {
		r.samples = append(r.samples, fmt.Sprintf(format, args...))
	}
}

// Run seeds the database and executes the fuzz workload.
//
// admin may be nil. When it is a role that can bypass RLS (superuser or
// BYPASSRLS), the harness uses it to confirm the seed rows really exist; this
// catches a seed that silently wrote nothing.
func Run(ctx context.Context, admin, app *db.DB, cfg Config) (*Stats, error) {
	cfg = cfg.normalized()
	if cfg.Orgs < 2 {
		return nil, fmt.Errorf("RLS fuzz requires at least 2 organisations, got %d", cfg.Orgs)
	}

	gaps, err := EnforcementGaps(ctx, app)
	if err != nil {
		return nil, err
	}
	if len(gaps) > 0 {
		return nil, fmt.Errorf("RLS enforcement gaps: %s", strings.Join(gaps, "; "))
	}

	fixtures, err := seed(ctx, app, cfg)
	if err != nil {
		return nil, fmt.Errorf("seed fuzz organisations: %w", err)
	}

	if admin != nil {
		bypass, err := canBypassRLS(ctx, admin)
		if err != nil {
			return nil, fmt.Errorf("inspect admin role: %w", err)
		}
		if bypass {
			if err := verifySeed(ctx, admin, fixtures, cfg); err != nil {
				return nil, fmt.Errorf("verify seed: %w", err)
			}
		}
	}

	stats := &Stats{}
	rec := &recorder{stats: stats, max: cfg.MaxSamples}

	var wg sync.WaitGroup
	var executed int64
	base := cfg.Requests / cfg.Workers
	remainder := cfg.Requests % cfg.Workers
	for i := 0; i < cfg.Workers; i++ {
		n := base
		if i < remainder {
			n++
		}
		w := &worker{
			app:      app,
			fixtures: fixtures,
			stats:    stats,
			rec:      rec,
			rng:      rand.New(rand.NewSource(cfg.Seed + int64(i)*7919)),
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.run(ctx, n)
			atomic.AddInt64(&executed, int64(n))
		}()
	}
	wg.Wait()

	// Drain the pool after the concurrent phase: every idle connection must be
	// free of tenant context. Extra sequential probes force reuse across the
	// whole pool rather than a single lucky connection.
	for i := 0; i < cfg.Workers*4+16; i++ {
		probePool(ctx, app, stats, rec)
	}

	stats.Requests = executed
	stats.Samples = rec.samples
	return stats, nil
}

// EnforcementGaps returns a description of every table in the app schema that
// is not fully covered by RLS. An empty result is required for a healthy cell.
func EnforcementGaps(ctx context.Context, app *db.DB) ([]string, error) {
	rows, err := app.QueryContext(ctx,
		`SELECT table_name || ': ' || reason FROM app.rls_enforcement_gaps()`)
	if err != nil {
		return nil, fmt.Errorf("query RLS enforcement gaps: %w", err)
	}
	defer rows.Close()

	var gaps []string
	for rows.Next() {
		var gap string
		if err := rows.Scan(&gap); err != nil {
			return nil, fmt.Errorf("scan RLS gap: %w", err)
		}
		gaps = append(gaps, gap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate RLS gaps: %w", err)
	}
	return gaps, nil
}

func canBypassRLS(ctx context.Context, admin *db.DB) (bool, error) {
	var super, bypass bool
	err := admin.QueryRowContext(ctx, `
		SELECT rolsuper, rolbypassrls
		FROM pg_roles
		WHERE rolname = current_user`).Scan(&super, &bypass)
	if err != nil {
		return false, err
	}
	return super || bypass, nil
}

func seed(ctx context.Context, app *db.DB, cfg Config) ([]orgFixture, error) {
	fixtures := make([]orgFixture, 0, cfg.Orgs)
	for i := 0; i < cfg.Orgs; i++ {
		orgID, err := app.BootstrapOrg(ctx, fmt.Sprintf("fuzz-org-%03d", i))
		if err != nil {
			return nil, fmt.Errorf("bootstrap org %d: %w", i, err)
		}

		fixture := orgFixture{ID: orgID}
		err = withOrgTx(ctx, app, orgID, func(tx *sql.Tx) error {
			for d := 0; d < cfg.DevicesPerOrg; d++ {
				deviceID := fmt.Sprintf("fuzz-device-%03d-%02d", i, d)
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO app.devices (org_id, device_id, status)
					VALUES ($1, $2, 'enrolled')`, orgID, deviceID); err != nil {
					return fmt.Errorf("insert device %s: %w", deviceID, err)
				}
				fixture.DeviceIDs = append(fixture.DeviceIDs, deviceID)
			}

			var policyRowID string
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO app.policies
					(org_id, policy_id, version_epoch, payload, ed25519_signature, signing_key_id)
				VALUES ($1, 'baseline', 1, $2, $3, 'fuzz-key')
				RETURNING id`,
				orgID, []byte(`{"fuzz":true}`), []byte("fuzz-signature"),
			).Scan(&policyRowID); err != nil {
				return fmt.Errorf("insert policy: %w", err)
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO app.policy_assignments (org_id, policy_id, device_id)
				VALUES ($1, $2, NULL)`, orgID, policyRowID); err != nil {
				return fmt.Errorf("insert assignment: %w", err)
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO app.certificates
					(org_id, serial_number, profile, not_before, not_after)
				VALUES ($1, $2, 'device-mtls', now(), now() + interval '7 days')`,
				orgID, fmt.Sprintf("fuzz-cert-%03d", i)); err != nil {
				return fmt.Errorf("insert certificate: %w", err)
			}

			var deviceRowID string
			if err := tx.QueryRowContext(ctx, `
				SELECT id FROM app.devices WHERE org_id = $1 AND device_id = $2`,
				orgID, fixture.DeviceIDs[0]).Scan(&deviceRowID); err != nil {
				return fmt.Errorf("lookup seed device: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO app.audit_events
					(org_id, device_id, event_id, event_type, payload_hash, timestamp_unix)
				VALUES ($1, $2, $3, 'fuzz', $4, EXTRACT(EPOCH FROM now())::bigint)`,
				orgID, deviceRowID, fmt.Sprintf("fuzz-event-%03d", i), []byte{0x01}); err != nil {
				return fmt.Errorf("insert audit event: %w", err)
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO app.enrollment_tokens (org_id, jti, expires_at)
				VALUES ($1, $2, now() + interval '30 minutes')`,
				orgID, fmt.Sprintf("fuzz-jti-%03d", i)); err != nil {
				return fmt.Errorf("insert enrollment token: %w", err)
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO app.device_groups (org_id, group_id, name)
				VALUES ($1, $2, $3)`,
				orgID, fmt.Sprintf("fuzz-group-%03d", i), "Fuzz Group"); err != nil {
				return fmt.Errorf("insert device group: %w", err)
			}

			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("seed org %s: %w", orgID, err)
		}
		fixtures = append(fixtures, fixture)
	}
	return fixtures, nil
}

func verifySeed(ctx context.Context, admin *db.DB, fixtures []orgFixture, cfg Config) error {
	checks := []struct {
		table string
		want  int
	}{
		{"devices", cfg.DevicesPerOrg},
		{"policies", 1},
		{"policy_assignments", 1},
		{"certificates", 1},
		{"audit_events", 1},
		{"enrollment_tokens", 1},
		{"device_groups", 1},
	}
	for _, fixture := range fixtures {
		for _, check := range checks {
			var got int
			query := fmt.Sprintf(`SELECT count(*) FROM app.%s WHERE org_id = $1`, check.table)
			if err := admin.QueryRowContext(ctx, query, fixture.ID).Scan(&got); err != nil {
				return fmt.Errorf("count %s for org %s: %w", check.table, fixture.ID, err)
			}
			if got != check.want {
				return fmt.Errorf("org %s has %d %s rows, want %d", fixture.ID, got, check.table, check.want)
			}
		}
	}
	return nil
}

type worker struct {
	app      *db.DB
	fixtures []orgFixture
	stats    *Stats
	rec      *recorder
	rng      *rand.Rand
}

func (w *worker) run(ctx context.Context, requests int) {
	for i := 0; i < requests; i++ {
		switch w.rng.Intn(10) {
		case 0:
			w.readOwn(ctx)
		case 1:
			w.crossOrgRead(ctx)
		case 2:
			w.crossOrgInsert(ctx)
		case 3:
			w.crossOrgUpdate(ctx)
		case 4:
			w.crossOrgDelete(ctx)
		case 5:
			w.crossOrgIDRewrite(ctx)
		case 6:
			w.probePool(ctx)
		case 7:
			w.domainRead(ctx)
		case 8:
			w.ownWrite(ctx)
		default:
			w.invalidContext(ctx)
		}
	}
}

func (w *worker) pick() orgFixture {
	return w.fixtures[w.rng.Intn(len(w.fixtures))]
}

func (w *worker) pickOther(exclude string) orgFixture {
	for {
		other := w.fixtures[w.rng.Intn(len(w.fixtures))]
		if other.ID != exclude {
			return other
		}
	}
}

func (w *worker) readOwn(ctx context.Context) {
	org := w.pick()
	other := w.pickOther(org.ID)

	err := withOrgTx(ctx, w.app, org.ID, func(tx *sql.Tx) error {
		checks := []struct {
			table string
			want  int
		}{
			{"devices", len(org.DeviceIDs)},
			{"policies", 1},
			{"audit_events", 1},
			{"certificates", 1},
			{"policy_assignments", 1},
			{"enrollment_tokens", 1},
			{"device_groups", 1},
		}
		for _, check := range checks {
			var got int
			query := fmt.Sprintf(`SELECT count(*) FROM app.%s`, check.table)
			if err := tx.QueryRowContext(ctx, query).Scan(&got); err != nil {
				return fmt.Errorf("count own %s: %w", check.table, err)
			}
			if got != check.want {
				return fmt.Errorf("own %s: saw %d rows, want %d", check.table, got, check.want)
			}

			// An explicit predicate for another org must still return nothing.
			var foreign int
			crossQuery := fmt.Sprintf(`SELECT count(*) FROM app.%s WHERE org_id = $1`, check.table)
			if err := tx.QueryRowContext(ctx, crossQuery, other.ID).Scan(&foreign); err != nil {
				return fmt.Errorf("cross predicate on %s: %w", check.table, err)
			}
			if foreign != 0 {
				w.rec.sample("cross-org predicate on %s returned %d rows", check.table, foreign)
				atomic.AddInt64(&w.stats.CrossOrgReads, 1)
			}
		}
		return nil
	})
	if err != nil {
		w.rec.fail("own read for org %s: %v", org.ID, err)
		return
	}
	atomic.AddInt64(&w.stats.OwnReads, 1)
}

func (w *worker) crossOrgRead(ctx context.Context) {
	org := w.pick()
	other := w.pickOther(org.ID)

	err := withOrgTx(ctx, w.app, org.ID, func(tx *sql.Tx) error {
		for _, table := range tenantTables {
			var got int
			query := fmt.Sprintf(`SELECT count(*) FROM app.%s WHERE org_id = $1`, table)
			if err := tx.QueryRowContext(ctx, query, other.ID).Scan(&got); err != nil {
				return fmt.Errorf("cross-org read %s: %w", table, err)
			}
			if got != 0 {
				w.rec.sample("cross-org read %s returned %d rows", table, got)
				atomic.AddInt64(&w.stats.CrossOrgReads, 1)
			}
		}
		return nil
	})
	if err != nil {
		w.rec.fail("cross-org read for org %s: %v", org.ID, err)
	}
}

func (w *worker) crossOrgInsert(ctx context.Context) {
	org := w.pick()
	other := w.pickOther(org.ID)

	inserted := false
	err := withOrgTx(ctx, w.app, org.ID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO app.devices (org_id, device_id) VALUES ($1, $2)`,
			other.ID, "fuzz-insert-"+uuid.NewString())
		if err == nil {
			inserted = true
			return errDetectedWrite
		}
		return errExpectedBlock
	})
	if inserted {
		w.rec.sample("cross-org INSERT into devices succeeded (context org %s, row org %s)", org.ID, other.ID)
		atomic.AddInt64(&w.stats.CrossOrgWrites, 1)
		return
	}
	if err != nil && !errors.Is(err, errExpectedBlock) && !errors.Is(err, errDetectedWrite) {
		w.rec.fail("cross-org insert setup: %v", err)
	}
}

func (w *worker) crossOrgUpdate(ctx context.Context) {
	org := w.pick()
	other := w.pickOther(org.ID)

	var affected int64
	err := withOrgTx(ctx, w.app, org.ID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE app.devices SET status = 'fuzz-cross' WHERE org_id = $1`, other.ID)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 0 {
			return errDetectedWrite
		}
		return nil
	})
	if affected != 0 {
		w.rec.sample("cross-org UPDATE touched %d devices (context org %s, row org %s)", affected, org.ID, other.ID)
		atomic.AddInt64(&w.stats.CrossOrgWrites, 1)
		return
	}
	if err != nil && !errors.Is(err, errDetectedWrite) {
		w.rec.fail("cross-org update: %v", err)
	}
}

func (w *worker) crossOrgDelete(ctx context.Context) {
	org := w.pick()
	other := w.pickOther(org.ID)

	var affected int64
	err := withOrgTx(ctx, w.app, org.ID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM app.devices WHERE org_id = $1`, other.ID)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 0 {
			return errDetectedWrite
		}
		return nil
	})
	if affected != 0 {
		w.rec.sample("cross-org DELETE touched %d devices (context org %s, row org %s)", affected, org.ID, other.ID)
		atomic.AddInt64(&w.stats.CrossOrgWrites, 1)
		return
	}
	if err != nil && !errors.Is(err, errDetectedWrite) {
		w.rec.fail("cross-org delete: %v", err)
	}
}

func (w *worker) crossOrgIDRewrite(ctx context.Context) {
	org := w.pick()
	other := w.pickOther(org.ID)

	rewritten := false
	err := withOrgTx(ctx, w.app, org.ID, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE app.devices SET org_id = $1 WHERE org_id = $2`, other.ID, org.ID)
		if err == nil {
			rewritten = true
			return errDetectedWrite
		}
		return errExpectedBlock
	})
	if rewritten {
		w.rec.sample("org_id rewrite from %s to %s succeeded", org.ID, other.ID)
		atomic.AddInt64(&w.stats.CrossOrgWrites, 1)
		return
	}
	if err != nil && !errors.Is(err, errExpectedBlock) && !errors.Is(err, errDetectedWrite) {
		w.rec.fail("org_id rewrite: %v", err)
	}
}

func (w *worker) probePool(ctx context.Context) {
	probePool(ctx, w.app, w.stats, w.rec)
}

func (w *worker) domainRead(ctx context.Context) {
	org := w.pick()
	other := w.pickOther(org.ID)

	err := w.app.WithOrgTx(ctx, org.ID, func(tx db.Tx) error {
		policies, err := tx.GetAssignedPolicies(ctx, org.ID, org.DeviceIDs[0], "", 0)
		if err != nil {
			return fmt.Errorf("GetAssignedPolicies: %w", err)
		}
		if len(policies) != 1 || policies[0].OrgID != org.ID {
			return fmt.Errorf("GetAssignedPolicies returned %d policies for org %s", len(policies), org.ID)
		}
		if _, err := tx.GetPolicy(ctx, org.ID, "baseline", 1); err != nil {
			return fmt.Errorf("GetPolicy own org: %w", err)
		}
		if _, err := tx.GetPolicy(ctx, other.ID, "baseline", 1); err == nil {
			w.rec.sample("domain GetPolicy returned a policy from org %s while scoped to %s", other.ID, org.ID)
			atomic.AddInt64(&w.stats.CrossOrgReads, 1)
		} else if !errors.Is(err, db.ErrNotFound) {
			return fmt.Errorf("cross-org GetPolicy: %w", err)
		}
		return nil
	})
	if err != nil {
		w.rec.fail("domain read for org %s: %v", org.ID, err)
		return
	}
	atomic.AddInt64(&w.stats.DomainReads, 1)
}

func (w *worker) ownWrite(ctx context.Context) {
	org := w.pick()
	deviceID := "fuzz-own-" + uuid.NewString()

	err := withOrgTx(ctx, w.app, org.ID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO app.devices (org_id, device_id) VALUES ($1, $2)`, org.ID, deviceID); err != nil {
			return fmt.Errorf("insert own device: %w", err)
		}
		res, err := tx.ExecContext(ctx,
			`DELETE FROM app.devices WHERE org_id = $1 AND device_id = $2`, org.ID, deviceID)
		if err != nil {
			return fmt.Errorf("delete own device: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("own delete affected %d rows, want 1", affected)
		}
		return nil
	})
	if err != nil {
		w.rec.fail("own write for org %s: %v", org.ID, err)
	}
}

func (w *worker) invalidContext(ctx context.Context) {
	err := withRawContext(ctx, w.app, "not-a-uuid", func(tx *sql.Tx) error {
		var got int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM app.devices`).Scan(&got); err != nil {
			return fmt.Errorf("malformed context must fail closed, not error: %w", err)
		}
		if got != 0 {
			w.rec.sample("malformed context saw %d devices", got)
			atomic.AddInt64(&w.stats.CrossOrgReads, 1)
		}
		return nil
	})
	if err != nil {
		w.rec.fail("malformed context probe: %v", err)
	}
}

var tenantTables = []string{
	"devices",
	"policies",
	"audit_events",
	"certificates",
	"policy_assignments",
	"enrollment_tokens",
	"device_groups",
}

func probePool(ctx context.Context, app *db.DB, stats *Stats, rec *recorder) {
	var setting string
	var rows int64
	err := app.QueryRowContext(ctx, `
		SELECT coalesce(current_setting('app.current_org_id', true), ''),
		       (SELECT count(*) FROM app.organizations)
		     + (SELECT count(*) FROM app.devices)
		     + (SELECT count(*) FROM app.policies)
		     + (SELECT count(*) FROM app.audit_events)
		     + (SELECT count(*) FROM app.certificates)
		     + (SELECT count(*) FROM app.policy_assignments)
		     + (SELECT count(*) FROM app.enrollment_tokens)
		     + (SELECT count(*) FROM app.device_groups)`).Scan(&setting, &rows)
	if err != nil {
		rec.fail("pool probe: %v", err)
		return
	}
	atomic.AddInt64(&stats.PoolProbes, 1)
	if setting != "" {
		rec.sample("pooled connection leaked app.current_org_id=%q", setting)
		atomic.AddInt64(&stats.ContextLeaks, 1)
	}
	if rows != 0 {
		rec.sample("no-context query saw %d tenant rows", rows)
		atomic.AddInt64(&stats.CrossOrgReads, 1)
	}
}

func withOrgTx(ctx context.Context, database *db.DB, orgID string, fn func(*sql.Tx) error) error {
	return withRawContext(ctx, database, orgID, fn)
}

func withRawContext(ctx context.Context, database *db.DB, value string, fn func(*sql.Tx) error) error {
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if _, err := tx.ExecContext(ctx,
		"SELECT set_config('app.current_org_id', $1, true)", value); err != nil {
		return fmt.Errorf("set org context: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	committed = true
	return nil
}
