package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"control-plane/internal/merkle"
)

// Tx is the tenant-scoped database surface used by the control-plane services.
// All implementations must already have app.current_org_id set for orgID.
type Tx interface {
	CreateOrganization(ctx context.Context, orgID, name string) error
	InsertEnrollmentToken(ctx context.Context, token *EnrollmentToken) error
	ConsumeEnrollmentToken(ctx context.Context, orgID, jti string) (*EnrollmentToken, error)
	// GetEnrollmentToken reads a token without redeeming it, for the console's
	// enrollment-progress poll.
	GetEnrollmentToken(ctx context.Context, orgID, jti string) (*EnrollmentToken, error)
	// RevokeEnrollmentToken permanently disables a token (idempotent).
	RevokeEnrollmentToken(ctx context.Context, orgID, jti string) error
	// DeviceByEnrollmentJTI returns the newest device enrolled with a token.
	DeviceByEnrollmentJTI(ctx context.Context, orgID, jti string) (*Device, error)
	UpsertDevice(ctx context.Context, device *Device) error
	// TouchDevice records a device heartbeat. It is a no-op for unknown
	// devices so a stale stream cannot resurrect a decommissioned endpoint.
	TouchDevice(ctx context.Context, orgID, deviceID string, seenAt time.Time) error
	InsertCertificate(ctx context.Context, cert *Certificate) error
	InsertPolicy(ctx context.Context, policy *Policy) error
	GetPolicy(ctx context.Context, orgID, policyID string, versionEpoch uint64) (*Policy, error)
	GetAssignedPolicies(ctx context.Context, orgID, deviceID, deviceGroup string, sinceEpoch uint64) ([]*Policy, error)
	// ListPolicies returns every policy version for the org, newest first.
	// Used by the admin API to render the policy inventory.
	ListPolicies(ctx context.Context, orgID string) ([]*Policy, error)
	// ListDevices returns every enrolled device for the org.
	// Used by the admin API to render the device inventory.
	ListDevices(ctx context.Context, orgID string) ([]*Device, error)
	// GetDevice returns one device by its external identifier.
	GetDevice(ctx context.Context, orgID, deviceID string) (*Device, error)
	// Policy rule sets (the plaintext document edited in the portal).
	GetPolicyRuleSet(ctx context.Context, orgID, scope string) (*PolicyRuleSet, error)
	UpsertPolicyRuleSet(ctx context.Context, ruleSet *PolicyRuleSet) (*PolicyRuleSet, error)
	// USB and external-storage approval registry.
	ListUSBDevices(ctx context.Context, orgID string) ([]*USBDevice, error)
	GetUSBDevice(ctx context.Context, orgID, id string) (*USBDevice, error)
	CreateUSBDevice(ctx context.Context, device *USBDevice) error
	SetUSBDeviceStatus(ctx context.Context, orgID, id, status, accessMode, scope, scopeTarget, decidedBy string) (*USBDevice, error)
	// Peripheral-class rules used by the USB approval workflow.
	UpsertPeripheralRules(ctx context.Context, rules []*PeripheralRule) ([]*PeripheralRule, error)
	ListPeripheralRules(ctx context.Context, orgID string) ([]*PeripheralRule, error)
	// Per-device exemptions and domain overrides.
	GetDevicePolicy(ctx context.Context, orgID, deviceID string) (*DevicePolicyOverride, error)
	UpsertDevicePolicy(ctx context.Context, override *DevicePolicyOverride) (*DevicePolicyOverride, error)
	// Device-group hierarchy.
	CreateDeviceGroup(ctx context.Context, group *DeviceGroup) error
	GetDeviceGroup(ctx context.Context, orgID, groupID string) (*DeviceGroup, error)
	ListDeviceGroups(ctx context.Context, orgID string) ([]*DeviceGroup, error)
	// GetDeviceGroupAncestors returns the group followed by its ancestors,
	// nearest first. An unknown group resolves to an empty list so a policy
	// scope can fall back to the org default.
	GetDeviceGroupAncestors(ctx context.Context, orgID, groupID string) ([]string, error)
	DeleteDeviceGroup(ctx context.Context, orgID, groupID string) error
	// Violations reported by endpoint agents.
	InsertViolation(ctx context.Context, violation *Violation) error
	ListViolations(ctx context.Context, orgID, deviceID string, limit int) ([]*Violation, error)
	ListDeviceProtection(ctx context.Context, orgID string) (map[string]*DeviceProtection, error)
	ViolationCounts(ctx context.Context, orgID, deviceID string, since time.Time) (*ViolationCounts, error)
	// Audit trail reads for the admin console.
	ListAuditEvents(ctx context.Context, orgID string, limit int) ([]*AuditEvent, error)
	LatestAnchor(ctx context.Context, orgID string) (*Anchor, error)
	NextPolicyEpoch(ctx context.Context) (uint64, error)
	CurrentPolicyEpoch(ctx context.Context, orgID string) (uint64, error)
	// NextPolicyRevision advances the org's editable-rules revision. Unlike
	// policy epochs (assigned only to stored bundles), every rule or override
	// edit bumps this so distributed compiled bundles are never stale.
	NextPolicyRevision(ctx context.Context, orgID string) (uint64, error)
	// CurrentPolicyRevision returns the last revision, or 0 before any edit.
	CurrentPolicyRevision(ctx context.Context, orgID string) (uint64, error)
	InsertAuditEvent(ctx context.Context, event *AuditEvent) (bool, error)
	GetOrgDEK(ctx context.Context, orgID string) ([]byte, error)
	SetOrgDEK(ctx context.Context, orgID string, candidate []byte, keyID string) ([]byte, error)
	// Assignment management
	AssignPolicy(ctx context.Context, assignment *PolicyAssignment) error
	UnassignPolicy(ctx context.Context, orgID, policyID string, deviceID *string, deviceGroup string) error
	ListAssignments(ctx context.Context, orgID, policyID string) ([]*PolicyAssignment, error)
	// Anchor management
	InsertAnchor(ctx context.Context, orgID string, seq uint64, root []byte, signature []byte) error
}

// Store opens org-scoped transactions. *DB implements it.
type Store interface {
	WithOrgTx(ctx context.Context, orgID string, fn func(Tx) error) error
}

type sqlTx struct {
	tx    *sql.Tx
	orgID string
}

func (t *sqlTx) CreateOrganization(ctx context.Context, orgID, name string) error {
	_, err := t.tx.ExecContext(ctx,
		`INSERT INTO app.organizations (id, name, display_name) VALUES ($1, $2, $2)`,
		orgID, name)
	if err != nil {
		if isUniqueViolation(err) {
			return fmtErr(ErrConflict, "organisation %s already exists", orgID)
		}
		return fmt.Errorf("create organisation: %w", err)
	}
	return nil
}

func (t *sqlTx) InsertEnrollmentToken(ctx context.Context, token *EnrollmentToken) error {
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.enrollment_tokens
			(org_id, jti, device_id_hint, group_id, reusable, max_uses, expires_at)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), $5, $6, $7)
		RETURNING id, created_at`,
		token.OrgID, token.JTI, token.DeviceIDHint, token.GroupID,
		token.Reusable, token.MaxUses, token.ExpiresAt,
	).Scan(&token.ID, &token.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return fmtErr(ErrConflict, "enrollment token already exists")
		}
		return fmt.Errorf("insert enrollment token: %w", err)
	}
	return nil
}

func (t *sqlTx) ConsumeEnrollmentToken(ctx context.Context, orgID, jti string) (*EnrollmentToken, error) {
	token := &EnrollmentToken{OrgID: orgID, JTI: jti}
	var (
		hint      sql.NullString
		group     sql.NullString
		maxUses   sql.NullInt32
		usedAt    sql.NullTime
		lastUsed  sql.NullTime
		revokedAt sql.NullTime
	)
	// One statement enforces every admission rule and does the bookkeeping, so
	// two racing enrollments cannot both consume the last use of a key:
	//   * the token exists in this organisation;
	//   * it neither expired nor was revoked;
	//   * a single-use token has never been used;
	//   * a reusable token has uses left.
	// used_at is only set for single-use tokens so the reusable key's row keeps
	// a first-consumption timestamp separate from last_used_at.
	err := t.tx.QueryRowContext(ctx, `
		UPDATE app.enrollment_tokens
		SET uses = uses + 1,
		    used_at = CASE WHEN reusable THEN used_at ELSE now() END,
		    last_used_at = now()
		WHERE org_id = $1
		  AND jti = $2
		  AND expires_at > now()
		  AND revoked_at IS NULL
		  AND (reusable OR used_at IS NULL)
		  AND (max_uses IS NULL OR uses < max_uses)
		RETURNING id, device_id_hint, group_id, reusable, max_uses, uses,
		          expires_at, created_at, used_at, last_used_at, revoked_at`,
		orgID, jti,
	).Scan(
		&token.ID, &hint, &group, &token.Reusable, &maxUses, &token.Uses,
		&token.ExpiresAt, &token.CreatedAt, &usedAt, &lastUsed, &revokedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTokenInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("consume enrollment token: %w", err)
	}
	token.DeviceIDHint = hint.String
	token.GroupID = group.String
	if maxUses.Valid {
		value := int(maxUses.Int32)
		token.MaxUses = &value
	}
	token.UsedAt = nullTimePtr(usedAt)
	token.LastUsedAt = nullTimePtr(lastUsed)
	token.RevokedAt = nullTimePtr(revokedAt)
	return token, nil
}

func (t *sqlTx) GetEnrollmentToken(ctx context.Context, orgID, jti string) (*EnrollmentToken, error) {
	token := &EnrollmentToken{OrgID: orgID, JTI: jti}
	var (
		hint      sql.NullString
		group     sql.NullString
		maxUses   sql.NullInt32
		usedAt    sql.NullTime
		lastUsed  sql.NullTime
		revokedAt sql.NullTime
	)
	err := t.tx.QueryRowContext(ctx, `
		SELECT id, device_id_hint, group_id, reusable, max_uses, uses,
		       expires_at, created_at, used_at, last_used_at, revoked_at
		FROM app.enrollment_tokens
		WHERE org_id = $1 AND jti = $2`,
		orgID, jti,
	).Scan(
		&token.ID, &hint, &group, &token.Reusable, &maxUses, &token.Uses,
		&token.ExpiresAt, &token.CreatedAt, &usedAt, &lastUsed, &revokedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get enrollment token: %w", err)
	}
	token.DeviceIDHint = hint.String
	token.GroupID = group.String
	if maxUses.Valid {
		value := int(maxUses.Int32)
		token.MaxUses = &value
	}
	token.UsedAt = nullTimePtr(usedAt)
	token.LastUsedAt = nullTimePtr(lastUsed)
	token.RevokedAt = nullTimePtr(revokedAt)
	return token, nil
}

func (t *sqlTx) RevokeEnrollmentToken(ctx context.Context, orgID, jti string) error {
	result, err := t.tx.ExecContext(ctx, `
		UPDATE app.enrollment_tokens
		SET revoked_at = COALESCE(revoked_at, now())
		WHERE org_id = $1 AND jti = $2`,
		orgID, jti)
	if err != nil {
		return fmt.Errorf("revoke enrollment token: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke enrollment token: %w", err)
	}
	if rows == 0 {
		return fmtErr(ErrNotFound, "enrollment token %s", jti)
	}
	return nil
}

// DeviceByEnrollmentJTI returns the newest device enrolled with jti. Reusable
// keys can have many devices; the console only needs one to prove progress and
// a link to the inventory.
func (t *sqlTx) DeviceByEnrollmentJTI(ctx context.Context, orgID, jti string) (*Device, error) {
	device := &Device{OrgID: orgID}
	var (
		enrolledAt   sql.NullTime
		lastSeenAt   sql.NullTime
		certNotAfter sql.NullTime
	)
	err := t.tx.QueryRowContext(ctx, `
		SELECT id, org_id, device_id, COALESCE(serial_number, ''),
		       COALESCE(common_name, ''), status, enrolled_at,
		       last_seen_at, cert_not_after, COALESCE(metadata, '{}'::jsonb)
		FROM app.devices
		WHERE org_id = $1 AND metadata->>'enrollment_jti' = $2
		ORDER BY enrolled_at DESC
		LIMIT 1`,
		orgID, jti,
	).Scan(
		&device.ID, &device.OrgID, &device.DeviceID, &device.Serial,
		&device.CommonName, &device.Status, &enrolledAt,
		&lastSeenAt, &certNotAfter, &device.Metadata,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("find device by enrollment token: %w", err)
	}
	device.EnrolledAt = enrolledAt.Time.UTC()
	device.LastSeenAt = lastSeenAt.Time.UTC()
	device.CertNotAfter = certNotAfter.Time.UTC()
	return device, nil
}

func nullTimePtr(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	t := value.Time
	return &t
}

func (t *sqlTx) UpsertDevice(ctx context.Context, device *Device) error {
	metadata := device.Metadata
	if len(metadata) == 0 {
		metadata = []byte("{}")
	}
	status := device.Status
	if status == "" {
		status = "enrolled"
	}
	enrolledAt := device.EnrolledAt
	if enrolledAt.IsZero() {
		enrolledAt = time.Now().UTC()
	}

	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.devices AS d
			(org_id, device_id, serial_number, common_name, status, enrolled_at, cert_not_after, metadata)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), $5, $6, NULLIF($7, '0001-01-01'::timestamptz), $8)
		ON CONFLICT (org_id, device_id) DO UPDATE
		SET serial_number = COALESCE(EXCLUDED.serial_number, d.serial_number),
		    common_name   = COALESCE(EXCLUDED.common_name, d.common_name),
		    status        = EXCLUDED.status,
		    enrolled_at   = COALESCE(d.enrolled_at, EXCLUDED.enrolled_at),
		    cert_not_after = COALESCE(EXCLUDED.cert_not_after, d.cert_not_after),
		    metadata      = EXCLUDED.metadata,
		    updated_at    = now()
		RETURNING id, enrolled_at`,
		device.OrgID, device.DeviceID, device.Serial, device.CommonName, status, enrolledAt,
		nullTime(device.CertNotAfter), metadata,
	).Scan(&device.ID, &device.EnrolledAt)
	if err != nil {
		return fmt.Errorf("upsert device: %w", err)
	}
	device.Status = status
	return nil
}

// TouchDevice records a device heartbeat by updating last_seen_at.
// The UPDATE is deliberately scoped to a single row and never inserts, so a
// heartbeat for a device that was removed cannot recreate it.
func (t *sqlTx) TouchDevice(ctx context.Context, orgID, deviceID string, seenAt time.Time) error {
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	result, err := t.tx.ExecContext(ctx, `
		UPDATE app.devices
		SET last_seen_at = $3, updated_at = now()
		WHERE org_id = $1 AND device_id = $2`,
		orgID, deviceID, seenAt)
	if err != nil {
		return fmt.Errorf("touch device: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("touch device: %w", err)
	}
	if rows == 0 {
		return fmtErr(ErrDeviceNotFound, "device %s", deviceID)
	}
	return nil
}

func (t *sqlTx) InsertCertificate(ctx context.Context, cert *Certificate) error {
	status := cert.Status
	if status == "" {
		status = "valid"
	}
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.certificates
			(org_id, device_id, serial_number, profile, subject, not_before, not_after, issuer_serial, status)
		VALUES ($1, NULLIF($2, '')::uuid, $3, $4, NULLIF($5, ''), $6, $7, NULLIF($8, ''), $9)
		RETURNING id`,
		cert.OrgID, nullableString(cert.DeviceRowID), cert.SerialNumber, cert.Profile,
		cert.Subject, cert.NotBefore, cert.NotAfter, cert.IssuerSerial, status,
	).Scan(&cert.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return fmtErr(ErrConflict, "certificate %s already recorded", cert.SerialNumber)
		}
		return fmt.Errorf("insert certificate: %w", err)
	}
	cert.Status = status
	return nil
}

func (t *sqlTx) InsertPolicy(ctx context.Context, policy *Policy) error {
	if policy.VersionEpoch == 0 {
		epoch, err := t.NextPolicyEpoch(ctx)
		if err != nil {
			return err
		}
		policy.VersionEpoch = epoch
	}
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.policies
			(org_id, policy_id, version_epoch, payload, ed25519_signature, signing_key_id, description, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), NULLIF($8, ''))
		RETURNING id`,
		policy.OrgID, policy.PolicyID, policy.VersionEpoch, policy.Payload, policy.Signature,
		policy.SigningKeyID, policy.Description, policy.CreatedBy,
	).Scan(&policy.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return fmtErr(ErrConflict, "policy %s epoch %d already exists", policy.PolicyID, policy.VersionEpoch)
		}
		return fmt.Errorf("insert policy: %w", err)
	}
	return nil
}

func (t *sqlTx) GetPolicy(ctx context.Context, orgID, policyID string, versionEpoch uint64) (*Policy, error) {
	query := `
		SELECT id, org_id, policy_id, version_epoch, payload, ed25519_signature, signing_key_id,
		       COALESCE(description, ''), COALESCE(created_by, '')
		FROM app.policies
		WHERE org_id = $1 AND policy_id = $2`
	args := []interface{}{orgID, policyID}
	if versionEpoch == 0 {
		query += ` ORDER BY version_epoch DESC LIMIT 1`
	} else {
		query += ` AND version_epoch = $3`
		args = append(args, versionEpoch)
	}

	p := &Policy{}
	err := t.tx.QueryRowContext(ctx, query, args...).Scan(
		&p.ID, &p.OrgID, &p.PolicyID, &p.VersionEpoch, &p.Payload, &p.Signature,
		&p.SigningKeyID, &p.Description, &p.CreatedBy,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmtErr(ErrNotFound, "policy %s", policyID)
	}
	if err != nil {
		return nil, fmt.Errorf("get policy: %w", err)
	}
	return p, nil
}

func (t *sqlTx) GetAssignedPolicies(ctx context.Context, orgID, deviceID, deviceGroup string, sinceEpoch uint64) ([]*Policy, error) {
	// Resolve the device row id first so we can match device-specific assignments.
	var deviceRowID string
	err := t.tx.QueryRowContext(ctx, `
		SELECT id FROM app.devices WHERE org_id = $1 AND device_id = $2`,
		orgID, deviceID).Scan(&deviceRowID)
	if err != nil && err != sql.ErrNoRows {
		return nil, fmt.Errorf("lookup device: %w", err)
	}

	// Policies assigned to this device (device-specific or org-wide). An
	// assignment scoped to a group applies to the device's own group plus every
	// ancestor, so a policy attached to "engineering" reaches "eng-laptops".
	//
	// The device's group is the explicit argument when given, otherwise the
	// metadata tag. An empty group matches only org-wide assignments; it must
	// not pull in every group-scoped policy in the organisation.
	query := `
		WITH RECURSIVE device AS (
			SELECT id,
			       COALESCE(NULLIF($5, ''), NULLIF(metadata->>'group', '')) AS group_id
			FROM app.devices WHERE org_id = $1 AND device_id = $2
		),
		ancestry AS (
			SELECT g.group_id, g.parent_group_id, 0 AS depth
			FROM app.device_groups g
			JOIN device d ON d.group_id = g.group_id
			WHERE g.org_id = $1
			UNION ALL
			SELECT parent.group_id, parent.parent_group_id, child.depth + 1
			FROM app.device_groups parent
			JOIN ancestry child ON parent.group_id = child.parent_group_id
			WHERE parent.org_id = $1 AND child.depth < 64
		)
		SELECT DISTINCT ON (p.policy_id)
		       p.id, p.org_id, p.policy_id, p.version_epoch, p.payload, p.ed25519_signature,
		       p.signing_key_id, COALESCE(p.description, ''), COALESCE(p.created_by, '')
		FROM app.policies p
		JOIN app.policy_assignments a
		  ON a.policy_id = p.id AND a.org_id = p.org_id
		WHERE p.org_id = $3
		  AND p.version_epoch > $4
		  AND (
				-- Device-specific assignment
				(a.device_id IS NOT NULL AND a.device_id = COALESCE((SELECT id FROM device), '00000000-0000-0000-0000-000000000000'::uuid))
				-- Org-wide assignment, or a group scope on the device's path
				OR (a.device_id IS NULL AND (
					a.device_group IS NULL
					OR a.device_group = ''
					OR a.device_group IN (SELECT group_id FROM ancestry)
				))
			)
		ORDER BY p.policy_id, p.version_epoch DESC, a.priority ASC`
	args := []interface{}{orgID, deviceID, orgID, sinceEpoch, deviceGroup}

	rows, err := t.tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("get assigned policies: %w", err)
	}
	defer rows.Close()

	var policies []*Policy
	for rows.Next() {
		p := &Policy{}
		if err := rows.Scan(
			&p.ID, &p.OrgID, &p.PolicyID, &p.VersionEpoch, &p.Payload, &p.Signature,
			&p.SigningKeyID, &p.Description, &p.CreatedBy,
		); err != nil {
			return nil, fmt.Errorf("scan assigned policy: %w", err)
		}
		policies = append(policies, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate assigned policies: %w", err)
	}
	return policies, nil
}

// ListPolicies returns every policy version for the org, newest first.
// The query is RLS-scoped by org_id as well as the current_org_id setting,
// so a caller can never see another tenant's policies.
func (t *sqlTx) ListPolicies(ctx context.Context, orgID string) ([]*Policy, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT id, org_id, policy_id, version_epoch, payload, ed25519_signature, signing_key_id,
		       COALESCE(description, ''), COALESCE(created_by, '')
		FROM app.policies
		WHERE org_id = $1
		ORDER BY policy_id ASC, version_epoch DESC`,
		orgID)
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	defer rows.Close()

	var policies []*Policy
	for rows.Next() {
		p := &Policy{}
		if err := rows.Scan(
			&p.ID, &p.OrgID, &p.PolicyID, &p.VersionEpoch, &p.Payload, &p.Signature,
			&p.SigningKeyID, &p.Description, &p.CreatedBy,
		); err != nil {
			return nil, fmt.Errorf("scan policy: %w", err)
		}
		policies = append(policies, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate policies: %w", err)
	}
	return policies, nil
}

// ListDevices returns every enrolled device for the org, newest enrollment first.
func (t *sqlTx) ListDevices(ctx context.Context, orgID string) ([]*Device, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT id, org_id, device_id, COALESCE(serial_number, ''), COALESCE(common_name, ''),
		       status, enrolled_at, last_seen_at, cert_not_after, metadata
		FROM app.devices
		WHERE org_id = $1
		ORDER BY enrolled_at DESC NULLS LAST, device_id ASC`,
		orgID)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()

	var devices []*Device
	for rows.Next() {
		d := &Device{}
		var enrolledAt, lastSeenAt, certNotAfter sql.NullTime
		if err := rows.Scan(
			&d.ID, &d.OrgID, &d.DeviceID, &d.Serial, &d.CommonName,
			&d.Status, &enrolledAt, &lastSeenAt, &certNotAfter, &d.Metadata,
		); err != nil {
			return nil, fmt.Errorf("scan device: %w", err)
		}
		d.EnrolledAt = enrolledAt.Time.UTC()
		d.LastSeenAt = lastSeenAt.Time.UTC()
		d.CertNotAfter = certNotAfter.Time.UTC()
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate devices: %w", err)
	}
	return devices, nil
}

// ListUSBDevices returns every registered removable-storage serial for the
// organisation, newest detection first.
func (t *sqlTx) ListUSBDevices(ctx context.Context, orgID string) ([]*USBDevice, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT u.id, u.org_id, u.serial_number, u.vendor, u.model, u.capacity,
		       u.label, u.access_mode, u.scope, u.scope_target, u.status,
		       COALESCE(d.device_id, ''), u.detected_at, u.decided_at, u.decided_by,
		       u.metadata, u.created_at, u.updated_at
		FROM app.usb_registry u
		LEFT JOIN app.devices d ON d.id = u.detected_device_id AND d.org_id = u.org_id
		WHERE u.org_id = $1
		ORDER BY u.detected_at DESC, u.serial_number ASC`,
		orgID)
	if err != nil {
		return nil, fmt.Errorf("list USB devices: %w", err)
	}
	defer rows.Close()

	devices := make([]*USBDevice, 0)
	for rows.Next() {
		device, err := scanUSBDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("scan USB device: %w", err)
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate USB devices: %w", err)
	}
	return devices, nil
}

// GetUSBDevice returns one registered removable-storage serial by id.
func (t *sqlTx) GetUSBDevice(ctx context.Context, orgID, id string) (*USBDevice, error) {
	row := t.tx.QueryRowContext(ctx, `
		SELECT u.id, u.org_id, u.serial_number, u.vendor, u.model, u.capacity,
		       u.label, u.access_mode, u.scope, u.scope_target, u.status,
		       COALESCE(d.device_id, ''), u.detected_at, u.decided_at, u.decided_by,
		       u.metadata, u.created_at, u.updated_at
		FROM app.usb_registry u
		LEFT JOIN app.devices d ON d.id = u.detected_device_id AND d.org_id = u.org_id
		WHERE u.org_id = $1 AND u.id::text = $2`,
		orgID, id)
	device, err := scanUSBDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmtErr(ErrNotFound, "USB device %s", id)
	}
	if err != nil {
		return nil, fmt.Errorf("get USB device: %w", err)
	}
	return device, nil
}

// CreateUSBDevice registers one removable-storage serial for the organisation.
func (t *sqlTx) CreateUSBDevice(ctx context.Context, device *USBDevice) error {
	metadata := device.Metadata
	if len(metadata) == 0 {
		metadata = []byte("{}")
	}
	accessMode := device.AccessMode
	if accessMode == "" {
		accessMode = "read_write"
	}
	scope := device.Scope
	if scope == "" {
		scope = "global"
	}
	status := device.Status
	if status == "" {
		status = "pending"
	}

	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.usb_registry
			(org_id, serial_number, vendor, model, capacity, label, access_mode,
			 scope, scope_target, status, detected_device_id, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
		        (SELECT id FROM app.devices WHERE org_id = $1 AND device_id = NULLIF($11, '')),
		        $12::jsonb)
		RETURNING id`,
		device.OrgID, device.SerialNumber, device.Vendor, device.Model, device.Capacity,
		device.Label, accessMode, scope, device.ScopeTarget, status,
		device.DetectedDeviceID, string(metadata),
	).Scan(&device.ID)
	if err != nil {
		if isUniqueViolation(err) {
			return fmtErr(ErrConflict, "USB serial number %s already exists", device.SerialNumber)
		}
		return fmt.Errorf("create USB device: %w", err)
	}

	stored, err := t.GetUSBDevice(ctx, device.OrgID, device.ID)
	if err != nil {
		return err
	}
	*device = *stored
	return nil
}

// SetUSBDeviceStatus updates an approval decision and returns the stored row.
// Empty accessMode or scope leaves the current value unchanged. A pending
// status clears the decision fields because the serial is undecided again.
func (t *sqlTx) SetUSBDeviceStatus(
	ctx context.Context,
	orgID, id, status, accessMode, scope, scopeTarget, decidedBy string,
) (*USBDevice, error) {
	result, err := t.tx.ExecContext(ctx, `
		UPDATE app.usb_registry
		SET access_mode = COALESCE(NULLIF($4, ''), access_mode),
		    scope = COALESCE(NULLIF($5, ''), scope),
		    scope_target = CASE
		        WHEN $5 = 'global' THEN ''
		        WHEN NULLIF($6, '') IS NOT NULL THEN $6
		        ELSE scope_target
		    END,
		    status = $3,
		    decided_at = CASE WHEN $3 = 'pending' THEN NULL ELSE now() END,
		    decided_by = CASE
		        WHEN $3 = 'pending' THEN ''
		        ELSE COALESCE(NULLIF($7, ''), decided_by)
		    END,
		    updated_at = now()
		WHERE org_id = $1 AND id::text = $2`,
		orgID, id, status, accessMode, scope, scopeTarget, decidedBy)
	if err != nil {
		return nil, fmt.Errorf("set USB device status: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("set USB device status: %w", err)
	}
	if rows == 0 {
		return nil, fmtErr(ErrNotFound, "USB device %s", id)
	}
	return t.GetUSBDevice(ctx, orgID, id)
}

// ListPeripheralRules returns the organisation's peripheral-class rules.
func (t *sqlTx) ListPeripheralRules(ctx context.Context, orgID string) ([]*PeripheralRule, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT org_id, id, name, description, enabled, updated_at
		FROM app.peripheral_rules
		WHERE org_id = $1
		ORDER BY id ASC`,
		orgID)
	if err != nil {
		return nil, fmt.Errorf("list peripheral rules: %w", err)
	}
	defer rows.Close()

	rules := make([]*PeripheralRule, 0)
	for rows.Next() {
		rule := &PeripheralRule{}
		if err := rows.Scan(
			&rule.OrgID, &rule.ID, &rule.Name, &rule.Description, &rule.Enabled, &rule.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan peripheral rule: %w", err)
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate peripheral rules: %w", err)
	}
	return rules, nil
}

// UpsertPeripheralRules replaces the organisation's rules with the supplied
// set. Rules already present by id are updated in place.
func (t *sqlTx) UpsertPeripheralRules(ctx context.Context, rules []*PeripheralRule) ([]*PeripheralRule, error) {
	if len(rules) == 0 {
		return []*PeripheralRule{}, nil
	}
	orgID := rules[0].OrgID
	if orgID == "" {
		return nil, fmtErr(ErrInvalidArgument, "peripheral rule organisation is required")
	}
	incoming := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if rule.OrgID != orgID {
			return nil, fmtErr(ErrInvalidArgument, "peripheral rules must belong to one organisation")
		}
		if rule.ID == "" {
			return nil, fmtErr(ErrInvalidArgument, "peripheral rule id is required")
		}
		incoming[rule.ID] = true
	}

	existing, err := t.ListPeripheralRules(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, rule := range existing {
		if incoming[rule.ID] {
			continue
		}
		if _, err := t.tx.ExecContext(ctx,
			`DELETE FROM app.peripheral_rules WHERE org_id = $1 AND id = $2`,
			orgID, rule.ID,
		); err != nil {
			return nil, fmt.Errorf("delete peripheral rule: %w", err)
		}
	}

	for _, rule := range rules {
		err := t.tx.QueryRowContext(ctx, `
			INSERT INTO app.peripheral_rules
				(org_id, id, name, description, enabled)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (org_id, id) DO UPDATE
			SET name = EXCLUDED.name,
			    description = EXCLUDED.description,
			    enabled = EXCLUDED.enabled,
			    updated_at = now()
			RETURNING updated_at`,
			orgID, rule.ID, rule.Name, rule.Description, rule.Enabled,
		).Scan(&rule.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("upsert peripheral rule: %w", err)
		}
	}
	return t.ListPeripheralRules(ctx, orgID)
}

// rowScanner is implemented by sql.Row and sql.Rows.
type rowScanner interface {
	Scan(dest ...interface{}) error
}

// scanUSBDevice reads one registry row using the shared column order.
func scanUSBDevice(scanner rowScanner) (*USBDevice, error) {
	device := &USBDevice{}
	var decidedAt sql.NullTime
	if err := scanner.Scan(
		&device.ID, &device.OrgID, &device.SerialNumber, &device.Vendor, &device.Model,
		&device.Capacity, &device.Label, &device.AccessMode, &device.Scope, &device.ScopeTarget,
		&device.Status, &device.DetectedDeviceID, &device.DetectedAt, &decidedAt,
		&device.DecidedBy, &device.Metadata, &device.CreatedAt, &device.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if decidedAt.Valid {
		device.DecidedAt = decidedAt.Time.UTC()
	}
	device.DetectedAt = device.DetectedAt.UTC()
	device.CreatedAt = device.CreatedAt.UTC()
	device.UpdatedAt = device.UpdatedAt.UTC()
	return device, nil
}

func (t *sqlTx) NextPolicyEpoch(ctx context.Context) (uint64, error) {
	var epoch uint64
	if err := t.tx.QueryRowContext(ctx,
		`SELECT nextval('app.policy_version_epoch_seq')`).Scan(&epoch); err != nil {
		return 0, fmt.Errorf("next policy epoch: %w", err)
	}
	return epoch, nil
}

func (t *sqlTx) CurrentPolicyEpoch(ctx context.Context, orgID string) (uint64, error) {
	var epoch uint64
	if err := t.tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version_epoch), 0) FROM app.policies WHERE org_id = $1`,
		orgID).Scan(&epoch); err != nil {
		return 0, fmt.Errorf("current policy epoch: %w", err)
	}
	return epoch, nil
}

func (t *sqlTx) NextPolicyRevision(ctx context.Context, orgID string) (uint64, error) {
	var revision uint64
	if err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.policy_revisions (org_id, revision)
		VALUES ($1, 1)
		ON CONFLICT (org_id) DO UPDATE
			SET revision = app.policy_revisions.revision + 1,
			    updated_at = now()
		RETURNING revision`,
		orgID).Scan(&revision); err != nil {
		return 0, fmt.Errorf("next policy revision: %w", err)
	}
	return revision, nil
}

func (t *sqlTx) CurrentPolicyRevision(ctx context.Context, orgID string) (uint64, error) {
	var revision uint64
	err := t.tx.QueryRowContext(ctx,
		`SELECT revision FROM app.policy_revisions WHERE org_id = $1`,
		orgID).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("current policy revision: %w", err)
	}
	return revision, nil
}

func (t *sqlTx) InsertAuditEvent(ctx context.Context, event *AuditEvent) (bool, error) {
	// Device-scoped events resolve the external device id to its row id.
	// Organisation-scoped events leave device_id NULL and deliberately skip
	// the lookup so they do not depend on an endpoint being enrolled.
	var deviceRowID interface{}
	if event.DeviceID != "" {
		var id string
		err := t.tx.QueryRowContext(ctx,
			`SELECT id FROM app.devices WHERE org_id = $1 AND device_id = $2`,
			event.OrgID, event.DeviceID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmtErr(ErrDeviceNotFound, "device %s is not enrolled", event.DeviceID)
		}
		if err != nil {
			return false, fmt.Errorf("lookup audit device: %w", err)
		}
		deviceRowID = id
	}

	metadata := "{}"
	if len(event.Metadata) > 0 {
		metadata = string(event.Metadata)
	}
	var id string
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.audit_events
			(org_id, device_id, event_id, event_type, payload_hash, payload_encrypted, timestamp_unix, metadata)
		VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8::jsonb)
		ON CONFLICT (org_id, event_id) DO NOTHING
		RETURNING id`,
		event.OrgID, deviceRowID, event.EventID, event.EventType,
		event.PayloadHash, event.PayloadEncrypted, event.TimestampUnix, metadata,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		// Duplicate event id: idempotent success.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("insert audit event: %w", err)
	}
	event.ID = id
	return true, nil
}

func (t *sqlTx) GetOrgDEK(ctx context.Context, orgID string) ([]byte, error) {
	var wrapped []byte
	err := t.tx.QueryRowContext(ctx,
		`SELECT dek_wrapped FROM app.organizations WHERE id = $1`, orgID).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmtErr(ErrOrgNotFound, "organisation %s", orgID)
	}
	if err != nil {
		return nil, fmt.Errorf("get org dek: %w", err)
	}
	if len(wrapped) == 0 {
		return nil, sql.ErrNoRows
	}
	return wrapped, nil
}

func (t *sqlTx) SetOrgDEK(ctx context.Context, orgID string, candidate []byte, keyID string) ([]byte, error) {
	_, err := t.tx.ExecContext(ctx, `
		UPDATE app.organizations
		SET dek_wrapped = $2, dek_key_id = NULLIF($3, ''), updated_at = now()
		WHERE id = $1 AND dek_wrapped IS NULL`,
		orgID, candidate, keyID)
	if err != nil {
		return nil, fmt.Errorf("set org dek: %w", err)
	}

	var stored []byte
	if err := t.tx.QueryRowContext(ctx,
		`SELECT dek_wrapped FROM app.organizations WHERE id = $1`, orgID).Scan(&stored); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmtErr(ErrOrgNotFound, "organisation %s", orgID)
		}
		return nil, fmt.Errorf("read org dek: %w", err)
	}
	if len(stored) == 0 {
		return nil, errors.New("organisation DEK was not persisted")
	}
	return stored, nil
}

func (t *sqlTx) AssignPolicy(ctx context.Context, assignment *PolicyAssignment) error {
	if assignment.DeviceID != nil && *assignment.DeviceID == "" {
		assignment.DeviceID = nil
	}
	if assignment.Priority == 0 {
		assignment.Priority = 100
	}
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.policy_assignments
			(org_id, policy_id, device_id, device_group, priority)
		VALUES ($1, $2, CASE WHEN $3::text = '' THEN NULL ELSE $3::text::uuid END, NULLIF($4, ''), $5)
		ON CONFLICT (
			org_id,
			policy_id,
			COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid),
			COALESCE(device_group, '')
		) DO UPDATE
			SET priority = EXCLUDED.priority,
			    updated_at = now()
		RETURNING id, created_at, updated_at`,
		assignment.OrgID, assignment.PolicyID, nullableStringPtr(assignment.DeviceID),
		assignment.DeviceGroup, assignment.Priority,
	).Scan(&assignment.ID, &assignment.CreatedAt, &assignment.UpdatedAt)
	if err != nil {
		return fmt.Errorf("assign policy: %w", err)
	}
	return nil
}

func (t *sqlTx) UnassignPolicy(ctx context.Context, orgID, policyID string, deviceID *string, deviceGroup string) error {
	if deviceID != nil && *deviceID == "" {
		deviceID = nil
	}
	result, err := t.tx.ExecContext(ctx, `
		DELETE FROM app.policy_assignments
		WHERE org_id = $1
		  AND policy_id = $2
		  AND device_id IS NOT DISTINCT FROM CASE WHEN $3::text = '' THEN NULL ELSE $3::text::uuid END
		  AND device_group IS NOT DISTINCT FROM NULLIF($4, '')`,
		orgID, policyID, nullableStringPtr(deviceID), deviceGroup)
	if err != nil {
		return fmt.Errorf("unassign policy: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("unassign policy: %w", err)
	}
	if rows == 0 {
		return fmtErr(ErrNotFound, "policy assignment not found")
	}
	return nil
}

func (t *sqlTx) ListAssignments(ctx context.Context, orgID, policyID string) ([]*PolicyAssignment, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT id, policy_id, device_id, device_group, priority, created_at, updated_at
		FROM app.policy_assignments
		WHERE org_id = $1
		  AND ($2::text = '' OR policy_id = $2::uuid)
		ORDER BY priority ASC, created_at ASC`,
		orgID, policyID)
	if err != nil {
		return nil, fmt.Errorf("list assignments: %w", err)
	}
	defer rows.Close()

	var assignments []*PolicyAssignment
	for rows.Next() {
		var a PolicyAssignment
		var deviceID sql.NullString
		var deviceGroup sql.NullString
		if err := rows.Scan(&a.ID, &a.PolicyID, &deviceID, &deviceGroup, &a.Priority,
			&a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan assignment: %w", err)
		}
		a.OrgID = orgID
		a.DeviceGroup = deviceGroup.String
		if deviceID.Valid {
			a.DeviceID = &deviceID.String
		}
		assignments = append(assignments, &a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate assignments: %w", err)
	}
	return assignments, nil
}

func (t *sqlTx) InsertAnchor(ctx context.Context, orgID string, seq uint64, root []byte, signature []byte) error {
	if len(root) != merkle.HashSize {
		return fmt.Errorf("%w: merkle root must be %d bytes", ErrInvalidArgument, merkle.HashSize)
	}
	_, err := t.tx.ExecContext(ctx, `
		INSERT INTO app.anchors
			(org_id, seq, root, signature)
		VALUES ($1, $2, $3, $4)`,
		orgID, seq, root, signature,
	)
	if err != nil {
		return fmt.Errorf("insert anchor: %w", err)
	}
	return nil
}

func nullTime(t time.Time) interface{} {
	if t.IsZero() {
		return nil
	}
	return t
}

func nullableString(s *string) interface{} {
	if s == nil || *s == "" {
		return nil
	}
	return *s
}

func nullableStringPtr(s *string) interface{} {
	if s == nil || *s == "" {
		return nil
	}
	return *s
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// GetPolicyRuleSet returns the editable rule document for one scope. It
// returns ErrNotFound when the org has never saved a document for that scope;
// callers fall back to the global document or the built-in starter document.
func (t *sqlTx) GetPolicyRuleSet(ctx context.Context, orgID, scope string) (*PolicyRuleSet, error) {
	ruleSet := &PolicyRuleSet{OrgID: orgID, Scope: scope}
	err := t.tx.QueryRowContext(ctx, `
		SELECT revision, default_domain_action, audit_only, applications, external_devices, domains,
		       updated_at, COALESCE(updated_by, '')
		FROM app.policy_rule_sets
		WHERE org_id = $1 AND scope = $2`,
		orgID, scope,
	).Scan(
		&ruleSet.Revision, &ruleSet.DefaultDomainAction, &ruleSet.AuditOnly, &ruleSet.Applications,
		&ruleSet.ExternalDevices, &ruleSet.Domains, &ruleSet.UpdatedAt, &ruleSet.UpdatedBy,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmtErr(ErrNotFound, "policy rule set for org %s scope %s", orgID, scope)
		}
		return nil, fmt.Errorf("get policy rule set: %w", err)
	}
	return ruleSet, nil
}

// UpsertPolicyRuleSet stores the document and advances the revision
// atomically. Revision 0 is never stored: the first save becomes revision 1.
func (t *sqlTx) UpsertPolicyRuleSet(ctx context.Context, ruleSet *PolicyRuleSet) (*PolicyRuleSet, error) {
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.policy_rule_sets
			(org_id, scope, revision, default_domain_action, audit_only, applications, external_devices, domains, updated_by)
		VALUES ($1, $2, 1, $3, $4, $5, $6, $7, NULLIF($8, ''))
		ON CONFLICT (org_id, scope) DO UPDATE
			SET revision = app.policy_rule_sets.revision + 1,
			    default_domain_action = EXCLUDED.default_domain_action,
			    audit_only = EXCLUDED.audit_only,
			    applications = EXCLUDED.applications,
			    external_devices = EXCLUDED.external_devices,
			    domains = EXCLUDED.domains,
			    updated_at = now(),
			    updated_by = EXCLUDED.updated_by
		RETURNING revision, updated_at`,
		ruleSet.OrgID, ruleSet.Scope, ruleSet.DefaultDomainAction, ruleSet.AuditOnly,
		ruleSet.Applications, ruleSet.ExternalDevices, ruleSet.Domains, ruleSet.UpdatedBy,
	).Scan(&ruleSet.Revision, &ruleSet.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("upsert policy rule set: %w", err)
	}
	return ruleSet, nil
}

// GetDevicePolicy returns the per-device overrides. Devices without a row get
// the zero value (enforced, no overrides), not ErrNotFound.
func (t *sqlTx) GetDevicePolicy(ctx context.Context, orgID, deviceID string) (*DevicePolicyOverride, error) {
	override := &DevicePolicyOverride{
		OrgID:           orgID,
		DeviceID:        deviceID,
		DomainOverrides: map[string]bool{},
	}
	var raw []byte
	err := t.tx.QueryRowContext(ctx, `
		SELECT d.id, COALESCE(o.exempt, false), COALESCE(o.exempt_reason, ''),
		       COALESCE(o.domain_overrides, '{}'::jsonb), COALESCE(o.updated_at, now())
		FROM app.devices d
		LEFT JOIN app.device_policy_overrides o
		       ON o.device_id = d.id AND o.org_id = d.org_id
		WHERE d.org_id = $1 AND d.device_id = $2`,
		orgID, deviceID,
	).Scan(&override.DeviceRowID, &override.Exempt, &override.ExemptReason, &raw, &override.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmtErr(ErrDeviceNotFound, "device %s", deviceID)
		}
		return nil, fmt.Errorf("get device policy: %w", err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &override.DomainOverrides); err != nil {
			return nil, fmt.Errorf("decode device domain overrides: %w", err)
		}
	}
	return override, nil
}

// UpsertDevicePolicy creates or updates the per-device overrides. It resolves
// the external device_id to the row id inside the same tenant-scoped query so
// a caller cannot write an override for another organisation's device.
func (t *sqlTx) UpsertDevicePolicy(ctx context.Context, override *DevicePolicyOverride) (*DevicePolicyOverride, error) {
	overrides, err := json.Marshal(override.DomainOverrides)
	if err != nil {
		return nil, fmt.Errorf("encode device domain overrides: %w", err)
	}
	err = t.tx.QueryRowContext(ctx, `
		INSERT INTO app.device_policy_overrides
			(org_id, device_id, exempt, exempt_reason, domain_overrides)
		SELECT $1, d.id, $3, $4, $5
		FROM app.devices d
		WHERE d.org_id = $1 AND d.device_id = $2
		ON CONFLICT (org_id, device_id) DO UPDATE
			SET exempt = EXCLUDED.exempt,
			    exempt_reason = EXCLUDED.exempt_reason,
			    domain_overrides = EXCLUDED.domain_overrides,
			    updated_at = now()
		RETURNING device_id, updated_at`,
		override.OrgID, override.DeviceID, override.Exempt, override.ExemptReason, overrides,
	).Scan(&override.DeviceRowID, &override.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmtErr(ErrDeviceNotFound, "device %s", override.DeviceID)
		}
		return nil, fmt.Errorf("upsert device policy: %w", err)
	}
	return override, nil
}

// ListViolations returns recent blocked attempts, newest first. An empty
// deviceID returns violations for the whole organisation.
func (t *sqlTx) ListViolations(ctx context.Context, orgID, deviceID string, limit int) ([]*Violation, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := t.tx.QueryContext(ctx, `
		SELECT v.id, v.org_id, d.device_id, v.violation_id, v.kind, v.target,
		       v.action, COALESCE(v.policy_id, ''), v.occurred_at, v.received_at
		FROM app.violations v
		JOIN app.devices d ON d.id = v.device_id AND d.org_id = v.org_id
		WHERE v.org_id = $1 AND ($2::text = '' OR d.device_id = $2)
		ORDER BY v.occurred_at DESC
		LIMIT $3`,
		orgID, deviceID, limit)
	if err != nil {
		return nil, fmt.Errorf("list violations: %w", err)
	}
	defer rows.Close()

	violations := make([]*Violation, 0, limit)
	for rows.Next() {
		item := &Violation{}
		if err := rows.Scan(
			&item.ID, &item.OrgID, &item.DeviceID, &item.ViolationID, &item.Kind,
			&item.Target, &item.Action, &item.PolicyID, &item.OccurredAt, &item.ReceivedAt,
		); err != nil {
			return nil, fmt.Errorf("scan violation: %w", err)
		}
		violations = append(violations, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate violations: %w", err)
	}
	return violations, nil
}

// ListDeviceProtection returns exemption state and blocked-attempt counts for
// every device, keyed by the external device id.
func (t *sqlTx) ListDeviceProtection(ctx context.Context, orgID string) (map[string]*DeviceProtection, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT d.device_id, COALESCE(o.exempt, false), COALESCE(o.exempt_reason, ''),
		       COUNT(v.id) FILTER (WHERE v.action = 'blocked')
		FROM app.devices d
		LEFT JOIN app.device_policy_overrides o
		       ON o.device_id = d.id AND o.org_id = d.org_id
		LEFT JOIN app.violations v
		       ON v.device_id = d.id AND v.org_id = d.org_id
		WHERE d.org_id = $1
		GROUP BY d.device_id, o.exempt, o.exempt_reason`,
		orgID)
	if err != nil {
		return nil, fmt.Errorf("list device protection: %w", err)
	}
	defer rows.Close()

	protection := make(map[string]*DeviceProtection)
	for rows.Next() {
		item := &DeviceProtection{}
		if err := rows.Scan(
			&item.DeviceID, &item.Exempt, &item.ExemptReason, &item.ViolationCount,
		); err != nil {
			return nil, fmt.Errorf("scan device protection: %w", err)
		}
		protection[item.DeviceID] = item
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate device protection: %w", err)
	}
	return protection, nil
}

// ViolationCounts aggregates organisation-wide violation totals, including
// the last-24-hours figure shown on the dashboard.
func (t *sqlTx) ViolationCounts(ctx context.Context, orgID, deviceID string, since time.Time) (*ViolationCounts, error) {
	counts := &ViolationCounts{}
	err := t.tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FILTER (WHERE v.action = 'blocked'),
		       COUNT(*) FILTER (WHERE v.action = 'blocked' AND v.occurred_at >= $2),
		       COUNT(*) FILTER (WHERE v.action = 'blocked' AND v.kind = 'domain'),
		       COUNT(*) FILTER (WHERE v.action = 'blocked' AND v.kind = 'application'),
		       COUNT(*) FILTER (WHERE v.action = 'blocked' AND v.kind = 'external_device')
		FROM app.violations v
		JOIN app.devices d ON d.id = v.device_id AND d.org_id = v.org_id
		WHERE v.org_id = $1 AND ($3::text = '' OR d.device_id = $3)`,
		orgID, since, deviceID,
	).Scan(&counts.Total, &counts.Last24h, &counts.Domain, &counts.Application, &counts.ExternalDevice)
	if err != nil {
		return nil, fmt.Errorf("violation counts: %w", err)
	}
	return counts, nil
}

// ListAuditEvents returns the organisation's audit trail, newest first.
//
// The previous hash of each event is resolved with a window function over the
// chain order (timestamp, then id) so the console can show the link that
// makes the log tamper-evident.
func (t *sqlTx) ListAuditEvents(ctx context.Context, orgID string, limit int) ([]*AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := t.tx.QueryContext(ctx, `
		SELECT a.event_id, a.event_type, a.payload_hash, a.timestamp_unix,
		       COALESCE(d.device_id, ''), a.metadata,
		       COALESCE(
		           LAG(a.payload_hash) OVER (ORDER BY a.timestamp_unix, a.id),
		           decode(repeat('00', 32), 'hex')
		       )
		FROM app.audit_events a
		LEFT JOIN app.devices d ON d.id = a.device_id AND d.org_id = a.org_id
		WHERE a.org_id = $1
		ORDER BY a.timestamp_unix DESC, a.id DESC
		LIMIT $2`,
		orgID, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	events := make([]*AuditEvent, 0, limit)
	for rows.Next() {
		event := &AuditEvent{OrgID: orgID}
		if err := rows.Scan(
			&event.EventID, &event.EventType, &event.PayloadHash, &event.TimestampUnix,
			&event.DeviceID, &event.Metadata, &event.PreviousHash,
		); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	return events, nil
}

// LatestAnchor returns the newest signed Merkle root for the organisation.
// It returns ErrNotFound when nothing has been anchored yet.
func (t *sqlTx) LatestAnchor(ctx context.Context, orgID string) (*Anchor, error) {
	anchor := &Anchor{OrgID: orgID}
	err := t.tx.QueryRowContext(ctx, `
		SELECT seq, root, signature, created_at
		FROM app.anchors
		WHERE org_id = $1
		ORDER BY seq DESC
		LIMIT 1`,
		orgID,
	).Scan(&anchor.Seq, &anchor.Root, &anchor.Signature, &anchor.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmtErr(ErrNotFound, "anchor for org %s", orgID)
		}
		return nil, fmt.Errorf("latest anchor: %w", err)
	}
	return anchor, nil
}

// GetDevice returns a single device by its external identifier.
func (t *sqlTx) GetDevice(ctx context.Context, orgID, deviceID string) (*Device, error) {
	device := &Device{}
	var enrolledAt, lastSeenAt, certNotAfter sql.NullTime
	err := t.tx.QueryRowContext(ctx, `
		SELECT id, org_id, device_id, COALESCE(serial_number, ''), COALESCE(common_name, ''),
		       status, enrolled_at, last_seen_at, cert_not_after, metadata
		FROM app.devices
		WHERE org_id = $1 AND device_id = $2`,
		orgID, deviceID,
	).Scan(
		&device.ID, &device.OrgID, &device.DeviceID, &device.Serial, &device.CommonName,
		&device.Status, &enrolledAt, &lastSeenAt, &certNotAfter, &device.Metadata,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmtErr(ErrDeviceNotFound, "device %s", deviceID)
		}
		return nil, fmt.Errorf("get device: %w", err)
	}
	device.EnrolledAt = enrolledAt.Time.UTC()
	device.LastSeenAt = lastSeenAt.Time.UTC()
	device.CertNotAfter = certNotAfter.Time.UTC()
	return device, nil
}

// InsertViolation records one blocked attempt reported by an endpoint agent.
// The external violation id is idempotent: re-reporting the same attempt does
// not create a duplicate row.
func (t *sqlTx) InsertViolation(ctx context.Context, violation *Violation) error {
	if violation.OccurredAt.IsZero() {
		violation.OccurredAt = time.Now().UTC()
	}
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.violations
			(org_id, device_id, violation_id, kind, target, action, policy_id, occurred_at)
		SELECT $1, d.id, $3, $4, $5, $6, NULLIF($7, ''), $8
		FROM app.devices d
		WHERE d.org_id = $1 AND d.device_id = $2
		ON CONFLICT (org_id, violation_id) DO NOTHING
		RETURNING id, received_at`,
		violation.OrgID, violation.DeviceID, violation.ViolationID, violation.Kind,
		violation.Target, violation.Action, violation.PolicyID, violation.OccurredAt,
	).Scan(&violation.ID, &violation.ReceivedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// The device does not exist in this org, or the violation was a
			// duplicate. Neither is a hard failure for the reporter.
			return nil
		}
		return fmt.Errorf("insert violation: %w", err)
	}
	return nil
}
