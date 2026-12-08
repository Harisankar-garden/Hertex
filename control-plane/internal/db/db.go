// Package db provides PostgreSQL access for the control plane.
//
// Every tenant-scoped query MUST run inside WithOrgTx so that the
// transaction-local app.current_org_id setting is present and the
// FORCE ROW LEVEL SECURITY policies can enforce tenant isolation.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// DBConfig holds PostgreSQL connection configuration.
type DBConfig struct {
	Host     string
	Port     int
	User     string
	Password string
	DBName   string
	SSLMode  string
}

// DSN returns the PostgreSQL connection string.
func (c *DBConfig) DSN() string {
	return fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=%s",
		c.User, c.Password, c.Host, c.Port, c.DBName, c.SSLMode)
}

// DB wraps *sql.DB with RLS-aware transaction helpers.
type DB struct {
	*sql.DB
}

// OpenDB opens and verifies a PostgreSQL connection pool.
func OpenDB(cfg *DBConfig) (*DB, error) {
	return OpenDBURL(cfg.DSN())
}

// OpenDBURL opens and verifies a PostgreSQL connection pool from a DSN.
func OpenDBURL(dsn string) (*DB, error) {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	sqlDB.SetMaxOpenConns(25)
	sqlDB.SetMaxIdleConns(5)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}

	return &DB{DB: sqlDB}, nil
}

// RunMigrations applies all pending goose migrations from dir.
func (d *DB) RunMigrations(dir string) error {
	goose.SetBaseFS(nil)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("set dialect: %w", err)
	}
	if err := goose.Up(d.DB, dir); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	return nil
}

// CheckRLSEnforcement returns an error when the connected role can bypass RLS.
// Superusers and roles with BYPASSRLS would silently defeat tenant isolation.
func (d *DB) CheckRLSEnforcement(ctx context.Context) error {
	var super, bypass bool
	err := d.QueryRowContext(ctx, `
		SELECT rolsuper, rolbypassrls
		FROM pg_roles
		WHERE rolname = current_user`).Scan(&super, &bypass)
	if err != nil {
		return fmt.Errorf("inspect current role: %w", err)
	}
	if super || bypass {
		return fmt.Errorf("database role %q can bypass RLS (superuser=%t, bypassrls=%t); connect as a non-superuser role such as endpoint_control_plane", currentUser(ctx, d), super, bypass)
	}
	return nil
}

func currentUser(ctx context.Context, d *DB) string {
	var user string
	if err := d.QueryRowContext(ctx, "SELECT current_user").Scan(&user); err != nil {
		return "unknown"
	}
	return user
}

// WithOrgTx runs fn inside a transaction scoped to orgID.
//
// The org id is set with set_config(..., is_local => true), which is the only
// safe way to parameterise the RLS GUC. The setting is automatically cleared
// when the transaction ends, so pooled connections cannot leak tenant context.
func (d *DB) WithOrgTx(ctx context.Context, orgID string, fn func(Tx) error) (err error) {
	if _, parseErr := uuid.Parse(orgID); parseErr != nil {
		return fmt.Errorf("%w: invalid org id %q", ErrInvalidArgument, orgID)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if _, err = tx.ExecContext(ctx, "SELECT set_config('app.current_org_id', $1, true)", orgID); err != nil {
		return fmt.Errorf("set org context: %w", err)
	}

	if err = fn(&sqlTx{tx: tx, orgID: orgID}); err != nil {
		return err
	}

	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	committed = true
	return nil
}

// BootstrapOrg creates an organisation and returns its generated id.
//
// The insert is performed with app.current_org_id already set to the new id so
// that the organisations RLS policy allows the row to be created.
func (d *DB) BootstrapOrg(ctx context.Context, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: organisation name is required", ErrInvalidArgument)
	}
	orgID := uuid.NewString()
	err := d.WithOrgTx(ctx, orgID, func(tx Tx) error {
		return tx.CreateOrganization(ctx, orgID, name)
	})
	if err != nil {
		return "", err
	}
	return orgID, nil
}

// IssueEnrollmentToken creates a single-use enrollment token for orgID.
func (d *DB) IssueEnrollmentToken(ctx context.Context, orgID, jti string, ttl time.Duration, deviceHint string) error {
	if jti == "" {
		return fmt.Errorf("%w: token id is required", ErrInvalidArgument)
	}
	if ttl <= 0 {
		return fmt.Errorf("%w: token ttl must be positive", ErrInvalidArgument)
	}
	return d.WithOrgTx(ctx, orgID, func(tx Tx) error {
		return tx.InsertEnrollmentToken(ctx, &EnrollmentToken{
			OrgID:        orgID,
			JTI:          jti,
			DeviceIDHint: deviceHint,
			ExpiresAt:    time.Now().Add(ttl),
		})
	})
}

// ListPolicies returns every policy version for the org, newest first.
//
// The read runs inside WithOrgTx so the RLS policies apply and a pooled
// connection cannot leak tenant context between calls.
func (d *DB) ListPolicies(ctx context.Context, orgID string) ([]*Policy, error) {
	var policies []*Policy
	err := d.WithOrgTx(ctx, orgID, func(tx Tx) error {
		var txErr error
		policies, txErr = tx.ListPolicies(ctx, orgID)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return policies, nil
}

// ListDevices returns every enrolled device for the org.
func (d *DB) ListDevices(ctx context.Context, orgID string) ([]*Device, error) {
	var devices []*Device
	err := d.WithOrgTx(ctx, orgID, func(tx Tx) error {
		var txErr error
		devices, txErr = tx.ListDevices(ctx, orgID)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return devices, nil
}

// TouchDevice records a device heartbeat for the org.
func (d *DB) TouchDevice(ctx context.Context, orgID, deviceID string, seenAt time.Time) error {
	return d.WithOrgTx(ctx, orgID, func(tx Tx) error {
		return tx.TouchDevice(ctx, orgID, deviceID, seenAt)
	})
}

// GetOrgDEK returns the wrapped per-org DEK, or sql.ErrNoRows when unset.
func (d *DB) GetOrgDEK(ctx context.Context, orgID string) ([]byte, error) {
	var wrapped []byte
	err := d.WithOrgTx(ctx, orgID, func(tx Tx) error {
		var txErr error
		wrapped, txErr = tx.GetOrgDEK(ctx, orgID)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return wrapped, nil
}

// SetOrgDEK stores candidate as the org DEK only when no DEK exists yet.
// It returns the wrapped DEK that is authoritative in the database, which may
// belong to a concurrent writer.
func (d *DB) SetOrgDEK(ctx context.Context, orgID string, candidate []byte, keyID string) ([]byte, error) {
	var stored []byte
	err := d.WithOrgTx(ctx, orgID, func(tx Tx) error {
		var txErr error
		stored, txErr = tx.SetOrgDEK(ctx, orgID, candidate, keyID)
		return txErr
	})
	if err != nil {
		return nil, err
	}
	return stored, nil
}
