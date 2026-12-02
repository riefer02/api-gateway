-- Count claims so a poison job cannot be retried forever. The lease requeue
-- does not increment; the next claim does.
ALTER TABLE jobs
    ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0);

COMMENT ON COLUMN jobs.attempts IS
    'Claims so far. A job above the configured cap fails instead of running again.';
