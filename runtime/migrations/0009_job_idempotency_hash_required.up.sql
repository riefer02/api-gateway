-- A key without a request hash cannot distinguish a replay from a different
-- request, so it would return the original job for any body.
ALTER TABLE jobs
    ADD CONSTRAINT jobs_idempotency_requires_hash
    CHECK (idempotency_key IS NULL OR request_hash IS NOT NULL);

-- Retention deletes terminal rows by age; without this it scans the whole
-- table on every replica.
CREATE INDEX jobs_terminal_updated_idx
    ON jobs (updated_at)
    WHERE state IN ('succeeded', 'failed', 'cancelled', 'expired');
