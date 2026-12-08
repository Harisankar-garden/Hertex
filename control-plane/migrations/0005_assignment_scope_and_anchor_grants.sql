-- +goose Up
-- +goose StatementBegin

-- CHUNK-1.5/2.1 carry-forward repair:
-- 1. PostgreSQL treats NULL as distinct in a regular UNIQUE constraint. The
--    assignment upsert therefore needs an expression index that normalizes the
--    nullable device and group scope.
-- 2. app.anchors was created after the broad CHUNK-0.4 table grant and needs
--    explicit INSERT permission for Merkle anchor persistence.

-- Remove duplicate rows that may have been inserted before the scope was
-- uniquely constrained. Keep one physical row for each logical assignment.
DELETE FROM app.policy_assignments AS duplicate
USING app.policy_assignments AS keeper
WHERE duplicate.ctid > keeper.ctid
  AND duplicate.org_id = keeper.org_id
  AND duplicate.policy_id = keeper.policy_id
  AND COALESCE(duplicate.device_id, '00000000-0000-0000-0000-000000000000'::uuid)
      = COALESCE(keeper.device_id, '00000000-0000-0000-0000-000000000000'::uuid)
  AND COALESCE(duplicate.device_group, '') = COALESCE(keeper.device_group, '');

CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_assignments_scope
    ON app.policy_assignments (
        org_id,
        policy_id,
        COALESCE(device_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(device_group, '')
    );

-- Anchors are append-only from the application role's perspective.
GRANT SELECT, INSERT ON app.anchors TO endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

REVOKE INSERT ON app.anchors FROM endpoint_control_plane;
DROP INDEX IF EXISTS uq_policy_assignments_scope;

-- +goose StatementEnd
