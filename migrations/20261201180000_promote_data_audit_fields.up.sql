-- Promote the fields that are used to join and investigate calls out of the
-- free-form `detail` document: the caller's run id, the trace/span pair, and
-- the sequence rule. They remain nullable because each is optional.
--
-- The backfill is one pass over the table. It runs after the columns are added
-- and before the indexes; a deployment with a very large audit table should
-- expect that work once.

ALTER TABLE data_audit_events
    ADD COLUMN run_id TEXT,
    ADD COLUMN sequence_rule TEXT,
    ADD COLUMN trace_id TEXT,
    ADD COLUMN span_id TEXT;

UPDATE data_audit_events
SET run_id = detail->>'run_id',
    sequence_rule = detail->>'sequence_rule',
    trace_id = detail->>'trace_id',
    span_id = detail->>'span_id'
WHERE detail ?| ARRAY['run_id', 'sequence_rule', 'trace_id', 'span_id'];

UPDATE data_audit_events
SET detail = detail - ARRAY['run_id', 'sequence_rule', 'trace_id', 'span_id']
WHERE detail ?| ARRAY['run_id', 'sequence_rule', 'trace_id', 'span_id'];

ALTER TABLE data_audit_events
    ADD CONSTRAINT data_audit_events_run_id_length
    CHECK (run_id IS NULL OR length(run_id) BETWEEN 1 AND 128) NOT VALID,
    ADD CONSTRAINT data_audit_events_sequence_rule_length
    CHECK (sequence_rule IS NULL OR length(sequence_rule) BETWEEN 1 AND 128) NOT VALID,
    ADD CONSTRAINT data_audit_events_trace_id_shape
    CHECK (trace_id IS NULL OR trace_id ~ '^[0-9a-f]{32}$') NOT VALID,
    ADD CONSTRAINT data_audit_events_span_id_shape
    CHECK (span_id IS NULL OR span_id ~ '^[0-9a-f]{16}$') NOT VALID;

CREATE INDEX data_audit_events_run_idx
    ON data_audit_events (tenant_id, run_id)
    WHERE run_id IS NOT NULL;

CREATE INDEX data_audit_events_trace_idx
    ON data_audit_events (trace_id)
    WHERE trace_id IS NOT NULL;
