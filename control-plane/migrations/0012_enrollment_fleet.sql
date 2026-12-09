-- +goose Up
-- +goose StatementBegin

-- Fleet enrollment and token observability.
--
-- A token used to be single-use and carried nothing but a device-id hint, so a
-- fleet rollout needed one token (and one command) per PC and the console had
-- no way to tell whether a token had been redeemed. These columns add the
-- reusable "group deployment key" mode, the target group the device joins, and
-- the bookkeeping the console polls to report enrollment progress.
--
-- Existing rows keep their old behaviour: reusable defaults to false, so a
-- token that predates this migration is still single-use.

ALTER TABLE app.enrollment_tokens
    ADD COLUMN IF NOT EXISTS group_id TEXT,
    ADD COLUMN IF NOT EXISTS reusable BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS max_uses INTEGER,
    ADD COLUMN IF NOT EXISTS uses INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

-- A reusable key is either unlimited (max_uses NULL) or bounded. A non-positive
-- bound is always a mistake, never "unlimited".
ALTER TABLE app.enrollment_tokens
    DROP CONSTRAINT IF EXISTS enrollment_tokens_max_uses_positive;
ALTER TABLE app.enrollment_tokens
    ADD CONSTRAINT enrollment_tokens_max_uses_positive
    CHECK (max_uses IS NULL OR max_uses > 0);

-- The console looks tokens up by JTI to render status; the existing index is
-- (org_id, jti) via the unique constraint, which is enough. This index helps
-- the device lookup that joins a token to the device it enrolled.
CREATE INDEX IF NOT EXISTS idx_devices_enrollment_jti
    ON app.devices ((metadata->>'enrollment_jti'));

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_devices_enrollment_jti;

ALTER TABLE app.enrollment_tokens
    DROP CONSTRAINT IF EXISTS enrollment_tokens_max_uses_positive;

ALTER TABLE app.enrollment_tokens
    DROP COLUMN IF EXISTS last_used_at,
    DROP COLUMN IF EXISTS revoked_at,
    DROP COLUMN IF EXISTS uses,
    DROP COLUMN IF EXISTS max_uses,
    DROP COLUMN IF EXISTS reusable,
    DROP COLUMN IF EXISTS group_id;

-- +goose StatementEnd
