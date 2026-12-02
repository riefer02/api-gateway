DROP INDEX IF EXISTS data_audit_events_trace_idx;
DROP INDEX IF EXISTS data_audit_events_run_idx;

ALTER TABLE data_audit_events
    DROP CONSTRAINT IF EXISTS data_audit_events_span_id_shape,
    DROP CONSTRAINT IF EXISTS data_audit_events_trace_id_shape,
    DROP CONSTRAINT IF EXISTS data_audit_events_sequence_rule_length,
    DROP CONSTRAINT IF EXISTS data_audit_events_run_id_length;

UPDATE data_audit_events
SET detail = detail || jsonb_strip_nulls(jsonb_build_object(
    'run_id', run_id,
    'sequence_rule', sequence_rule,
    'trace_id', trace_id,
    'span_id', span_id
));

ALTER TABLE data_audit_events
    DROP COLUMN IF EXISTS span_id,
    DROP COLUMN IF EXISTS trace_id,
    DROP COLUMN IF EXISTS sequence_rule,
    DROP COLUMN IF EXISTS run_id;
