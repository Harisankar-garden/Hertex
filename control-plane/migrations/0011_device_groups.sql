-- +goose Up
-- +goose StatementBegin

-- Hierarchical device groups.
--
-- The group tree used to live in the control plane's memory, so a fresh
-- deployment started with an empty hierarchy and every scoped policy looked
-- broken. The tree is now a tenant-scoped table: a policy scope (a group id)
-- refers to a row that outlives the process that created it.
--
-- group_id is the external identifier the admin API and the policy scope use.
-- The parent is a self-reference on (org_id, parent_group_id), so a group can
-- never be attached to a parent in another organisation, and the database
-- refuses to delete a group that still has children (NO ACTION is checked at
-- the end of the statement, which still lets an organisation be deleted with
-- ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS app.device_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES app.organizations(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL,
    name TEXT NOT NULL,
    parent_group_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT device_groups_org_id_group_id_key UNIQUE (org_id, group_id),
    CONSTRAINT device_groups_not_self_parent
        CHECK (parent_group_id IS NULL OR parent_group_id <> group_id),
    CONSTRAINT device_groups_parent_fk
        FOREIGN KEY (org_id, parent_group_id)
        REFERENCES app.device_groups (org_id, group_id)
);

ALTER TABLE app.device_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.device_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY device_group_isolation ON app.device_groups
    USING (org_id = app.current_org_uuid())
    WITH CHECK (org_id = app.current_org_uuid());

CREATE INDEX IF NOT EXISTS idx_device_groups_org_id ON app.device_groups(org_id);
CREATE INDEX IF NOT EXISTS idx_device_groups_parent
    ON app.device_groups(org_id, parent_group_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON app.device_groups TO endpoint_control_plane;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

REVOKE SELECT, INSERT, UPDATE, DELETE ON app.device_groups FROM endpoint_control_plane;

DROP INDEX IF EXISTS idx_device_groups_parent;
DROP INDEX IF EXISTS idx_device_groups_org_id;

DROP TABLE IF EXISTS app.device_groups;

-- +goose StatementEnd
