-- A worker claims a job with a lease. If the process dies, the job returns to
-- the queue when the lease expires instead of staying `running` forever.
--
-- The lease is infrastructure, not domain state: it never appears in the job
-- API or in evidence. The worker timeout is kept below the lease so a hung
-- connector fails before another worker can claim the same job.

ALTER TABLE jobs
    ADD COLUMN claimed_by TEXT
    CHECK (claimed_by IS NULL OR length(claimed_by) BETWEEN 1 AND 128);

ALTER TABLE jobs
    ADD COLUMN lease_expires_at TIMESTAMPTZ;

CREATE INDEX jobs_expired_lease_idx
    ON jobs (lease_expires_at)
    WHERE state = 'running';

COMMENT ON COLUMN jobs.claimed_by IS
    'The worker instance that holds the lease. Identifiers only.';
COMMENT ON COLUMN jobs.lease_expires_at IS
    'When an un-renewed lease returns the job to the queue.';
