package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

// CreateDeviceGroup adds a group to the organisation's hierarchy.
//
// The parent is validated by the database: the self-referencing foreign key
// only accepts a parent from the same organisation, so a group can never be
// attached to another tenant's tree. A duplicate id is a conflict and a
// missing parent is "not found".
func (t *sqlTx) CreateDeviceGroup(ctx context.Context, group *DeviceGroup) error {
	err := t.tx.QueryRowContext(ctx, `
		INSERT INTO app.device_groups (org_id, group_id, name, parent_group_id)
		VALUES ($1, $2, $3, NULLIF($4, ''))
		RETURNING id, created_at, updated_at`,
		group.OrgID, group.GroupID, group.Name, group.ParentGroupID,
	).Scan(&group.ID, &group.CreatedAt, &group.UpdatedAt)
	if err != nil {
		switch {
		case isUniqueViolation(err):
			return fmtErr(ErrConflict, "device group %s already exists", group.GroupID)
		case isForeignKeyViolation(err):
			// Either the organisation or the parent group does not exist.
			if group.ParentGroupID == "" {
				return fmtErr(ErrNotFound, "organisation %s", group.OrgID)
			}
			return fmtErr(ErrNotFound, "parent device group %s", group.ParentGroupID)
		case isCheckViolation(err):
			return fmtErr(ErrInvalidArgument, "device group %s cannot be its own parent", group.GroupID)
		}
		return fmt.Errorf("create device group: %w", err)
	}
	return nil
}

// GetDeviceGroup returns one group by its external identifier.
func (t *sqlTx) GetDeviceGroup(ctx context.Context, orgID, groupID string) (*DeviceGroup, error) {
	group := &DeviceGroup{}
	err := t.tx.QueryRowContext(ctx, `
		SELECT id, org_id, group_id, name, COALESCE(parent_group_id, ''), created_at, updated_at
		FROM app.device_groups
		WHERE org_id = $1 AND group_id = $2`,
		orgID, groupID,
	).Scan(
		&group.ID, &group.OrgID, &group.GroupID, &group.Name,
		&group.ParentGroupID, &group.CreatedAt, &group.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmtErr(ErrNotFound, "device group %s", groupID)
	}
	if err != nil {
		return nil, fmt.Errorf("get device group: %w", err)
	}
	return group, nil
}

// ListDeviceGroups returns every group in the organisation.
func (t *sqlTx) ListDeviceGroups(ctx context.Context, orgID string) ([]*DeviceGroup, error) {
	rows, err := t.tx.QueryContext(ctx, `
		SELECT id, org_id, group_id, name, COALESCE(parent_group_id, ''), created_at, updated_at
		FROM app.device_groups
		WHERE org_id = $1
		ORDER BY group_id ASC`,
		orgID)
	if err != nil {
		return nil, fmt.Errorf("list device groups: %w", err)
	}
	defer rows.Close()

	groups := make([]*DeviceGroup, 0)
	for rows.Next() {
		group := &DeviceGroup{}
		if err := rows.Scan(
			&group.ID, &group.OrgID, &group.GroupID, &group.Name,
			&group.ParentGroupID, &group.CreatedAt, &group.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan device group: %w", err)
		}
		groups = append(groups, group)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate device groups: %w", err)
	}
	return groups, nil
}

// GetDeviceGroupAncestors returns groupID followed by its ancestors, nearest
// first (so index 0 is groupID itself and the last element is the root).
//
// A group that is not in the hierarchy resolves to an empty list rather than
// an error: device metadata may still carry a legacy group label that predates
// the hierarchy, and the policy scope should then fall back to the org
// default. A corrupt cycle is bounded so it cannot spin forever.
func (t *sqlTx) GetDeviceGroupAncestors(ctx context.Context, orgID, groupID string) ([]string, error) {
	if groupID == "" {
		return nil, nil
	}

	rows, err := t.tx.QueryContext(ctx, `
		WITH RECURSIVE ancestry AS (
			SELECT group_id, parent_group_id, 0 AS depth
			FROM app.device_groups
			WHERE org_id = $1 AND group_id = $2
			UNION ALL
			SELECT parent.group_id, parent.parent_group_id, child.depth + 1
			FROM app.device_groups parent
			JOIN ancestry child ON parent.group_id = child.parent_group_id
			WHERE parent.org_id = $1 AND child.depth < 64
		)
		SELECT group_id FROM ancestry ORDER BY depth ASC`,
		orgID, groupID)
	if err != nil {
		return nil, fmt.Errorf("get device group ancestors: %w", err)
	}
	defer rows.Close()

	var chain []string
	seen := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan device group ancestor: %w", err)
		}
		// UNION ALL can repeat a node if a cycle exists; keep the nearest
		// occurrence only.
		if seen[id] {
			continue
		}
		seen[id] = true
		chain = append(chain, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate device group ancestors: %w", err)
	}
	return chain, nil
}

// DeleteDeviceGroup removes a leaf group.
//
// A group that still has children is refused: removing it would orphan the
// subtree, and a policy scoped to a parent would silently stop reaching the
// devices underneath it.
func (t *sqlTx) DeleteDeviceGroup(ctx context.Context, orgID, groupID string) error {
	var children int
	err := t.tx.QueryRowContext(ctx, `
		SELECT count(*) FROM app.device_groups
		WHERE org_id = $1 AND parent_group_id = $2`,
		orgID, groupID).Scan(&children)
	if err != nil {
		return fmt.Errorf("count device group children: %w", err)
	}
	if children > 0 {
		return fmtErr(ErrConflict, "device group %s still has %d child group(s)", groupID, children)
	}

	result, err := t.tx.ExecContext(ctx, `
		DELETE FROM app.device_groups
		WHERE org_id = $1 AND group_id = $2`,
		orgID, groupID)
	if err != nil {
		if isForeignKeyViolation(err) {
			// A child was inserted between the check and the delete.
			return fmtErr(ErrConflict, "device group %s still has child group(s)", groupID)
		}
		return fmt.Errorf("delete device group: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete device group: %w", err)
	}
	if rows == 0 {
		return fmtErr(ErrNotFound, "device group %s", groupID)
	}
	return nil
}

func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

func isCheckViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23514"
}
