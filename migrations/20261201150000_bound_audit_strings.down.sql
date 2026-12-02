ALTER TABLE data_audit_events
    DROP CONSTRAINT IF EXISTS data_audit_events_mcp_method_length,
    DROP CONSTRAINT IF EXISTS data_audit_events_auth_method_length;

ALTER TABLE audit_outbox
    DROP CONSTRAINT IF EXISTS audit_outbox_request_id_length,
    DROP CONSTRAINT IF EXISTS audit_outbox_subject_length,
    DROP CONSTRAINT IF EXISTS audit_outbox_action_length,
    DROP CONSTRAINT IF EXISTS audit_outbox_actor_length;

ALTER TABLE audit_events
    DROP CONSTRAINT IF EXISTS audit_events_request_id_length,
    DROP CONSTRAINT IF EXISTS audit_events_subject_length,
    DROP CONSTRAINT IF EXISTS audit_events_action_length,
    DROP CONSTRAINT IF EXISTS audit_events_actor_length;
