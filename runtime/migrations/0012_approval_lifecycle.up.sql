-- Expiry, revocation, and execution outcomes are separate append-only events.
-- They never update a request, decision, or consumption row.
CREATE TABLE approval_events (
    id            UUID PRIMARY KEY,
    approval_id   UUID NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
    action_id     TEXT REFERENCES action_intents(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (
        kind IN ('expired', 'revoked', 'outcome_succeeded', 'outcome_failed')
    ),
    actor_sub     TEXT CHECK (actor_sub IS NULL OR length(actor_sub) BETWEEN 1 AND 512),
    actor_iss     TEXT CHECK (actor_iss IS NULL OR length(actor_iss) BETWEEN 1 AND 512),
    reason        TEXT CHECK (reason IS NULL OR length(reason) BETWEEN 1 AND 1024),
    error_code    TEXT CHECK (error_code IS NULL OR length(error_code) BETWEEN 1 AND 128),
    attempt       INTEGER CHECK (attempt IS NULL OR attempt >= 0),
    happened_at   TIMESTAMPTZ NOT NULL,
    event_hash    BYTEA NOT NULL CHECK (octet_length(event_hash) = 32),
    CHECK (kind IN ('expired', 'revoked') OR action_id IS NOT NULL),
    CHECK (kind IN ('expired', 'revoked') OR attempt IS NOT NULL)
);

CREATE INDEX approval_events_approval_idx
    ON approval_events (approval_id, happened_at);

-- One revocation per request, one expiry per request, and one outcome per
-- consumed action attempt.
CREATE UNIQUE INDEX approval_events_revoked_once
    ON approval_events (approval_id) WHERE kind = 'revoked';
CREATE UNIQUE INDEX approval_events_expired_once
    ON approval_events (approval_id) WHERE kind = 'expired';
CREATE UNIQUE INDEX approval_events_outcome_once
    ON approval_events (action_id, attempt)
    WHERE kind IN ('outcome_succeeded', 'outcome_failed');

CREATE TRIGGER approval_events_append_only
    BEFORE UPDATE ON approval_events
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();

COMMENT ON TABLE approval_events IS
    'Append-only expiry, revocation, and execution outcome events. A correction is a new row, never an update.';
