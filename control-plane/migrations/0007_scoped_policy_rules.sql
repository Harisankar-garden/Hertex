-- +goose Up
-- +goose StatementBegin

-- Scoped policy documents.
--
-- The portal edits one rule document per scope: the organisation default
-- ("global") or a device group. A group scope inherits the global document
-- until an administrator saves its own copy, which keeps the default-deny
-- behaviour intact while allowing per-team exceptions.

ALTER TABLE app.policy_rule_sets
    ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'global';

-- The original primary key was (org_id); it becomes (org_id, scope).
ALTER TABLE app.policy_rule_sets DROP CONSTRAINT IF EXISTS policy_rule_sets_pkey;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'policy_rule_sets_pkey' AND conrelid = 'app.policy_rule_sets'::regclass
    ) THEN
        ALTER TABLE app.policy_rule_sets ADD PRIMARY KEY (org_id, scope);
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'policy_rule_sets_scope_check' AND conrelid = 'app.policy_rule_sets'::regclass
    ) THEN
        ALTER TABLE app.policy_rule_sets
            ADD CONSTRAINT policy_rule_sets_scope_check
            CHECK (scope ~ '^[a-z0-9][a-z0-9_-]{0,63}$');
    END IF;
END $$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE app.policy_rule_sets DROP CONSTRAINT IF EXISTS policy_rule_sets_scope_check;

-- Keep only the global document when collapsing the scopes again.
DELETE FROM app.policy_rule_sets WHERE scope <> 'global';

ALTER TABLE app.policy_rule_sets DROP CONSTRAINT IF EXISTS policy_rule_sets_pkey;
ALTER TABLE app.policy_rule_sets ADD PRIMARY KEY (org_id);
ALTER TABLE app.policy_rule_sets DROP COLUMN IF EXISTS scope;

-- +goose StatementEnd
