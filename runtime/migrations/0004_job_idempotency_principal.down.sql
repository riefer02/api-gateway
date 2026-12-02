-- The old index cannot represent two principals sharing a key. If such rows
-- exist, this migration fails loudly rather than silently merging them.
DROP INDEX jobs_tenant_principal_idempotency_idx;
ALTER TABLE jobs DROP CONSTRAINT jobs_idempotency_requires_subject;

CREATE UNIQUE INDEX jobs_tenant_idempotency_idx
    ON jobs (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
