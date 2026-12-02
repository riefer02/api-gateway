-- Bound the control-plane and data-plane audit strings that are otherwise free
-- text. Identifiers come from validated entities, admin token names are bounded
-- by config, and the event fields are fixed vocabulary. These are NOT VALID so
-- existing rows do not block the deploy; new writes, including the outbox
-- drain, are checked immediately.

ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_actor_length
    CHECK (length(actor) BETWEEN 1 AND 128) NOT VALID,
    ADD CONSTRAINT audit_events_action_length
    CHECK (length(action) BETWEEN 1 AND 64) NOT VALID,
    ADD CONSTRAINT audit_events_subject_length
    CHECK (length(subject) <= 128) NOT VALID,
    ADD CONSTRAINT audit_events_request_id_length
    CHECK (request_id IS NULL OR length(request_id) <= 128) NOT VALID;

ALTER TABLE audit_outbox
    ADD CONSTRAINT audit_outbox_actor_length
    CHECK (length(actor) BETWEEN 1 AND 128) NOT VALID,
    ADD CONSTRAINT audit_outbox_action_length
    CHECK (length(action) BETWEEN 1 AND 64) NOT VALID,
    ADD CONSTRAINT audit_outbox_subject_length
    CHECK (length(subject) <= 128) NOT VALID,
    ADD CONSTRAINT audit_outbox_request_id_length
    CHECK (request_id IS NULL OR length(request_id) <= 128) NOT VALID;

ALTER TABLE data_audit_events
    ADD CONSTRAINT data_audit_events_auth_method_length
    CHECK (length(auth_method) BETWEEN 1 AND 32) NOT VALID,
    ADD CONSTRAINT data_audit_events_mcp_method_length
    CHECK (mcp_method IS NULL OR length(mcp_method) <= 256) NOT VALID;
