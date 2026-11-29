DROP INDEX IF EXISTS audit_outbox_retry_idx;

ALTER TABLE audit_outbox
    DROP COLUMN IF EXISTS last_error,
    DROP COLUMN IF EXISTS attempts;
