-- Replaying an admission must not start a second job. The key is scoped to the
-- tenant; the request hash distinguishes a true replay from a different body.
ALTER TABLE jobs
    ADD COLUMN idempotency_key TEXT
    CHECK (idempotency_key IS NULL OR length(idempotency_key) BETWEEN 1 AND 128);

ALTER TABLE jobs
    ADD COLUMN request_hash BYTEA
    CHECK (request_hash IS NULL OR octet_length(request_hash) = 32);

CREATE UNIQUE INDEX jobs_tenant_idempotency_idx
    ON jobs (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

COMMENT ON COLUMN jobs.idempotency_key IS
    'Caller-chosen key scoped to the tenant; a replay returns the original job.';
COMMENT ON COLUMN jobs.request_hash IS
    'sha256 of the admission request; a replay with a different request is a conflict.';
