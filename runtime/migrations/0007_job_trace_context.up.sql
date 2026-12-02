-- The gateway forwards W3C trace context on the admission request. Persisting
-- it lets runtime evidence join the gateway span that admitted the job.
ALTER TABLE jobs
    ADD COLUMN parent_trace_id TEXT
    CHECK (parent_trace_id IS NULL OR parent_trace_id ~ '^[0-9a-f]{32}$');

ALTER TABLE jobs
    ADD COLUMN parent_span_id TEXT
    CHECK (parent_span_id IS NULL OR parent_span_id ~ '^[0-9a-f]{16}$');

COMMENT ON COLUMN jobs.parent_trace_id IS
    'W3C trace id from the admission request, if present.';
COMMENT ON COLUMN jobs.parent_span_id IS
    'W3C span id from the admission request, if present.';
