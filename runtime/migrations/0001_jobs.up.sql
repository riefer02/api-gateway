-- Durable job state. The runtime owns every transition; the gateway proxies
-- the job API and never reads this table.
--
-- The table is the minimum the first read-only slice needs. Steps, approvals,
-- and connectors get their own migrations when they land; adding them here
-- before the slice would be a schema guess.

CREATE TABLE jobs (
    id                UUID PRIMARY KEY,
    tenant_id         TEXT NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 128),
    job_type          TEXT NOT NULL CHECK (length(job_type) BETWEEN 1 AND 128),
    state             TEXT NOT NULL CHECK (
                          state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled', 'expired')
                      ),
    customer_id       TEXT CHECK (customer_id IS NULL OR length(customer_id) BETWEEN 1 AND 128),
    subject           TEXT CHECK (subject IS NULL OR length(subject) <= 512),
    actor             JSONB CHECK (actor IS NULL OR jsonb_typeof(actor) = 'object'),
    parent_request_id TEXT CHECK (parent_request_id IS NULL OR length(parent_request_id) <= 128),
    input             JSONB NOT NULL,
    outcome           TEXT CHECK (outcome IS NULL OR length(outcome) <= 128),
    error_code        TEXT CHECK (error_code IS NULL OR length(error_code) <= 128),
    error_message     TEXT CHECK (error_message IS NULL OR length(error_message) <= 1024),
    progress          JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Claiming is the worker hot path: oldest queued job first, and only queued.
CREATE INDEX jobs_claim_idx ON jobs (created_at) WHERE state = 'queued';
-- The admin/read path is tenant-scoped, newest first.
CREATE INDEX jobs_tenant_idx ON jobs (tenant_id, created_at DESC);

COMMENT ON TABLE jobs IS
    'Durable job state. The runtime owns every transition; the gateway never reads this table.';
COMMENT ON COLUMN jobs.input IS
    'Job-specific input. Never exported in the evidence envelope.';
COMMENT ON COLUMN jobs.actor IS
    'The delegation chain from the token (`sub`, `iss`). Identifiers only.';
COMMENT ON COLUMN jobs.progress IS
    'Cursor for resumable execution; the shape is job-type specific.';
