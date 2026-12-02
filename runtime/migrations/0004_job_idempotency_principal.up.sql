-- An idempotency key is scoped to the caller, not just the tenant. Two users
-- in one tenant must not collide on the same key.
DROP INDEX jobs_tenant_idempotency_idx;

ALTER TABLE jobs
    ADD CONSTRAINT jobs_idempotency_requires_subject
    CHECK (idempotency_key IS NULL OR subject IS NOT NULL);

CREATE UNIQUE INDEX jobs_tenant_principal_idempotency_idx
    ON jobs (tenant_id, subject, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

COMMENT ON COLUMN jobs.idempotency_key IS
    'Caller-chosen key scoped to (tenant, subject); a replay returns the original job.';
