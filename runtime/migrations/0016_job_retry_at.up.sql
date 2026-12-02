-- A transient connector failure requeues the job with a short backoff instead
-- of burning it as terminal. `retry_at` is a durable claim gate.
ALTER TABLE jobs
    ADD COLUMN retry_at TIMESTAMPTZ;

CREATE INDEX jobs_claimable_idx
    ON jobs (state, retry_at, created_at, id);
