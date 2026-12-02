-- A fencing token for claims. `state = 'running'` is not enough to prove the
-- writer still owns the attempt: a stalled worker can resume after the lease
-- lapsed, see `running` again, and overwrite the live worker's result.
--
-- `lease_id` increments on every claim. A worker writes with its own token;
-- the store rejects the write when the token is no longer current.
ALTER TABLE jobs
    ADD COLUMN lease_id BIGINT NOT NULL DEFAULT 0 CHECK (lease_id >= 0);

COMMENT ON COLUMN jobs.lease_id IS
    'Fencing token incremented on every claim; a stale worker cannot write its result.';
