-- A manifest can carry per-item decisions. The request decision remains the
-- default; an item decision refines one action and never edits the request.
CREATE TABLE approval_item_decisions (
    id            UUID PRIMARY KEY,
    approval_id   UUID NOT NULL,
    action_id     TEXT NOT NULL,
    approver_sub  TEXT NOT NULL CHECK (length(approver_sub) BETWEEN 1 AND 512),
    approver_iss  TEXT CHECK (approver_iss IS NULL OR length(approver_iss) BETWEEN 1 AND 512),
    decision      TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason        TEXT CHECK (reason IS NULL OR length(reason) BETWEEN 1 AND 1024),
    decided_at    TIMESTAMPTZ NOT NULL,
    decision_hash BYTEA NOT NULL CHECK (octet_length(decision_hash) = 32),
    UNIQUE (approval_id, action_id),
    FOREIGN KEY (approval_id, action_id)
        REFERENCES approval_request_items (approval_id, action_id) ON DELETE CASCADE
);

CREATE TRIGGER approval_item_decisions_append_only
    BEFORE UPDATE ON approval_item_decisions
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();

COMMENT ON TABLE approval_item_decisions IS
    'Append-only per-action decisions for manifests. The request decision is the default; an item decision refines one action.';
