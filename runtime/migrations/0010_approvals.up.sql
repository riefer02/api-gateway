-- One immutable action intent per thing an agent wants to do. An approval
-- request covers one or more intents; a single-action approval and a manifest
-- use the same rows.
CREATE TABLE action_intents (
    id            TEXT PRIMARY KEY,
    job_id        UUID NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    step_id       TEXT NOT NULL CHECK (length(step_id) BETWEEN 1 AND 128),
    action_index  INTEGER NOT NULL CHECK (action_index >= 0),
    tool_name     TEXT NOT NULL CHECK (length(tool_name) BETWEEN 1 AND 128),
    arguments     JSONB NOT NULL,
    target        TEXT CHECK (target IS NULL OR length(target) BETWEEN 1 AND 128),
    risk_classes  TEXT[] NOT NULL CHECK (
        cardinality(risk_classes) >= 1
        AND risk_classes <@ ARRAY['read', 'artifact_write', 'external_cost', 'sensitive']::TEXT[]
    ),
    payload_hash  BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    policy_version TEXT NOT NULL CHECK (length(policy_version) BETWEEN 1 AND 64),
    created_at    TIMESTAMPTZ NOT NULL,
    -- The id includes the payload hash, so a re-planned action is a new row.
    UNIQUE (id)
);

CREATE INDEX action_intents_job_idx ON action_intents (job_id);

CREATE TABLE approval_requests (
    id            UUID PRIMARY KEY,
    job_id        UUID NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    tenant_id     TEXT NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 128),
    customer_id   TEXT CHECK (customer_id IS NULL OR length(customer_id) BETWEEN 1 AND 128),
    mode          TEXT NOT NULL CHECK (mode IN ('single', 'manifest')),
    manifest_hash BYTEA NOT NULL CHECK (octet_length(manifest_hash) = 32),
    request_hash  BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    requested_by_sub TEXT NOT NULL CHECK (length(requested_by_sub) BETWEEN 1 AND 512),
    requested_by_iss TEXT CHECK (requested_by_iss IS NULL OR length(requested_by_iss) BETWEEN 1 AND 512),
    created_at    TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX approval_requests_job_idx ON approval_requests (job_id);
CREATE INDEX approval_requests_pending_idx
    ON approval_requests (tenant_id, created_at);

CREATE TABLE approval_request_items (
    approval_id UUID NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
    action_id   TEXT NOT NULL REFERENCES action_intents(id) ON DELETE CASCADE,
    item_index  INTEGER NOT NULL CHECK (item_index >= 0),
    PRIMARY KEY (approval_id, action_id),
    UNIQUE (approval_id, item_index)
);

CREATE INDEX approval_request_items_action_idx
    ON approval_request_items (action_id);

CREATE TABLE approval_decisions (
    id            UUID PRIMARY KEY,
    approval_id   UUID NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
    approver_sub  TEXT NOT NULL CHECK (length(approver_sub) BETWEEN 1 AND 512),
    approver_iss  TEXT CHECK (approver_iss IS NULL OR length(approver_iss) BETWEEN 1 AND 512),
    kind          TEXT NOT NULL DEFAULT 'decision' CHECK (kind IN ('decision', 'revoked', 'superseded')),
    decision      TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason        TEXT CHECK (reason IS NULL OR length(reason) BETWEEN 1 AND 1024),
    decided_at    TIMESTAMPTZ NOT NULL,
    decision_hash BYTEA NOT NULL CHECK (octet_length(decision_hash) = 32)
);

CREATE UNIQUE INDEX approval_decisions_decision_idx
    ON approval_decisions (approval_id)
    WHERE kind = 'decision';

CREATE TABLE approval_consumptions (
    approval_id UUID NOT NULL,
    action_id   TEXT NOT NULL,
    attempt     INTEGER NOT NULL CHECK (attempt >= 0),
    consumed_at TIMESTAMPTZ NOT NULL,
    outcome     TEXT CHECK (outcome IS NULL OR length(outcome) <= 128),
    PRIMARY KEY (approval_id, action_id, attempt),
    FOREIGN KEY (approval_id, action_id)
        REFERENCES approval_request_items (approval_id, action_id) ON DELETE CASCADE,
    UNIQUE (action_id, attempt)
);

-- The application must never update an approval record. Retention deletes whole
-- jobs; that cascade is the only DELETE and is recorded as retention.
CREATE FUNCTION runtime_approval_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'approval records are append-only';
END;
$$;

CREATE TRIGGER action_intents_append_only
    BEFORE UPDATE ON action_intents
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();
CREATE TRIGGER approval_requests_append_only
    BEFORE UPDATE ON approval_requests
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();
CREATE TRIGGER approval_request_items_append_only
    BEFORE UPDATE ON approval_request_items
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();
CREATE TRIGGER approval_decisions_append_only
    BEFORE UPDATE ON approval_decisions
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();
CREATE TRIGGER approval_consumptions_append_only
    BEFORE UPDATE ON approval_consumptions
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();

COMMENT ON TABLE action_intents IS
    'Immutable action intents. The payload hash is part of the id; arguments are never copied into evidence.';
COMMENT ON TABLE approval_requests IS
    'Append-only approval requests; a single action and a manifest are the same rows with a different item count.';
COMMENT ON TABLE approval_decisions IS
    'Append-only decisions. A revocation or correction is a new row, never an update.';
COMMENT ON TABLE approval_consumptions IS
    'One row per action attempt; an approval cannot be spent twice for the same attempt.';
