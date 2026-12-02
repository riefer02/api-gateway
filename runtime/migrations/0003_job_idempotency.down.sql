DROP INDEX jobs_tenant_idempotency_idx;

ALTER TABLE jobs DROP COLUMN request_hash;
ALTER TABLE jobs DROP COLUMN idempotency_key;
