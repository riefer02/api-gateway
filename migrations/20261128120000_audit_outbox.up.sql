-- Durable hand-off for control-plane events whose mutation commits inside the
-- credential store.
--
-- Key issuance, rotation, and revocation own their own transaction in
-- `src/auth/store/`, so the audit row cannot be written by the admin service
-- afterwards without a window where a committed credential has no audit event.
-- The store writes an outbox row in the same transaction; the chain writer
-- drains it. A crash between the two leaves an outbox row, not a silent gap.
CREATE TABLE audit_outbox (
    id          BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor       TEXT NOT NULL CHECK (length(btrim(actor)) > 0),
    action      TEXT NOT NULL CHECK (length(btrim(action)) > 0),
    subject     TEXT NOT NULL DEFAULT '',
    source_ip   TEXT,
    request_id  TEXT,
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_outbox_id_idx ON audit_outbox (id);
