ALTER TABLE jobs DROP CONSTRAINT jobs_idempotency_requires_hash;

DROP INDEX jobs_terminal_updated_idx;
