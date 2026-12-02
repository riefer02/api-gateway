-- A job can pause for a human decision without holding a worker or a lease.
-- `awaiting_approval` is non-terminal; approval moves it back to queued, a denial
-- moves it to failed.
ALTER TABLE jobs DROP CONSTRAINT jobs_state_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_state_check CHECK (
    state IN (
        'queued', 'running', 'awaiting_approval',
        'succeeded', 'failed', 'cancelled', 'expired'
    )
);
