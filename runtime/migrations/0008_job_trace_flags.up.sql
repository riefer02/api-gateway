-- W3C trace flags from the admission `traceparent`. They carry the gateway's
-- sampling decision; the runtime must not sample a new trace on its own.
ALTER TABLE jobs
    ADD COLUMN parent_trace_flags SMALLINT
    CHECK (parent_trace_flags IS NULL OR parent_trace_flags BETWEEN 0 AND 255);

COMMENT ON COLUMN jobs.parent_trace_flags IS
    'W3C trace flags (the last field of traceparent), if present.';
