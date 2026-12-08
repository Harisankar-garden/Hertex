-- +goose Up
-- +goose StatementBegin

-- Application-control attributes.
--
-- Publisher and hash rules are stored inside the applications JSONB column
-- and need no column of their own. Audit mode does: it applies to the whole
-- document rather than to one rule, and it decides whether the endpoint
-- blocks anything at all.
--
-- The default is false (enforcing), which keeps every existing document
-- behaving exactly as before.

ALTER TABLE app.policy_rule_sets
    ADD COLUMN IF NOT EXISTS audit_only BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE app.policy_rule_sets DROP COLUMN IF EXISTS audit_only;

-- +goose StatementEnd
