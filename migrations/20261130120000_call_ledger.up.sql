-- Sequence-aware run policy and a tamper-evident call ledger.
--
-- The ledger is deliberately separate from `data_audit_events`. The audit
-- writer is bounded and drops under load by design; a chain over rows that can
-- disappear cannot be verified. Ledger rows are written synchronously for
-- routes that opt in, so every retained chain starts at seq 1 and every deny
-- has a rule name. The per-call audit keeps its existing contract.
--
-- The chain is per `(tenant_id, run_id)`. `prev_hash` and `chain_hash` are
-- 32-byte SHA-256 values. The first row of a run uses a 32-byte zero genesis.
-- Retention removes whole runs, never individual rows, so a retained chain is
-- internally complete.

CREATE TABLE run_state (
    tenant_id             TEXT NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 128),
    run_id                TEXT NOT NULL CHECK (length(run_id) BETWEEN 1 AND 128),
    last_seq              BIGINT NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    last_hash             BYTEA NOT NULL CHECK (octet_length(last_hash) = 32),
    units                 BIGINT NOT NULL DEFAULT 0 CHECK (units >= 0),
    calls                 BIGINT NOT NULL DEFAULT 0 CHECK (calls >= 0),
    distinct_tools        BIGINT NOT NULL DEFAULT 0 CHECK (distinct_tools >= 0),
    cumulative_cost_micros BIGINT NOT NULL DEFAULT 0 CHECK (cumulative_cost_micros >= 0),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, run_id),
    -- Every allowed call consumes one seq and one unit; denied calls consume a
    -- seq but no unit. Both relations are invariants the writer relies on.
    CHECK (units = calls),
    CHECK (last_seq >= calls),
    CHECK (distinct_tools <= calls)
);

-- Membership, not just a count: `max_distinct_tools` and `deny_after` need to
-- know which tools this run has actually used. Rows are inserted only for
-- allowed calls, so a denied tool never widens the run.
CREATE TABLE run_tools (
    tenant_id  TEXT NOT NULL,
    run_id     TEXT NOT NULL,
    tool_name  TEXT NOT NULL CHECK (length(tool_name) BETWEEN 1 AND 256),
    first_seq  BIGINT NOT NULL CHECK (first_seq > 0),
    PRIMARY KEY (tenant_id, run_id, tool_name),
    FOREIGN KEY (tenant_id, run_id)
        REFERENCES run_state (tenant_id, run_id) ON DELETE CASCADE
);

CREATE TABLE call_ledger (
    id                     BIGSERIAL PRIMARY KEY,
    occurred_at            TIMESTAMPTZ NOT NULL,
    tenant_id              TEXT NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 128),
    run_id                 TEXT NOT NULL CHECK (length(run_id) BETWEEN 1 AND 128),
    seq                    BIGINT NOT NULL CHECK (seq > 0),
    prev_hash              BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    chain_hash             BYTEA NOT NULL CHECK (octet_length(chain_hash) = 32),
    subject                TEXT CHECK (subject IS NULL OR length(subject) <= 512),
    assistant              TEXT CHECK (assistant IS NULL OR length(assistant) <= 256),
    auth_method            TEXT NOT NULL CHECK (length(auth_method) BETWEEN 1 AND 32),
    mcp_method             TEXT NOT NULL CHECK (mcp_method = 'tools/call'),
    route_id               TEXT NOT NULL CHECK (length(route_id) BETWEEN 1 AND 256),
    tool_name              TEXT NOT NULL CHECK (length(tool_name) BETWEEN 1 AND 256),
    decision               TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    rule                   TEXT CHECK (
                               rule IS NULL
                               OR rule IN (
                                   'max_calls',
                                   'max_distinct_tools',
                                   'max_units',
                                   'deny_after',
                                   'sequence_approval_required'
                               )
                           ),
    units                  BIGINT NOT NULL CHECK (units >= 0),
    unit_kind              TEXT NOT NULL CHECK (unit_kind = 'call'),
    cumulative_units       BIGINT NOT NULL CHECK (cumulative_units >= 0),
    cost_micros            BIGINT NOT NULL CHECK (cost_micros >= 0),
    cumulative_cost_micros BIGINT NOT NULL CHECK (cumulative_cost_micros >= 0),
    -- Informational only. request_bytes is the MCP request body; response_bytes
    -- is null in v1 because the row is written before the response exists.
    request_bytes          BIGINT CHECK (request_bytes IS NULL OR request_bytes >= 0),
    response_bytes         BIGINT CHECK (response_bytes IS NULL OR response_bytes >= 0),
    request_id             TEXT CHECK (request_id IS NULL OR length(request_id) <= 256),
    token_id               TEXT CHECK (token_id IS NULL OR length(token_id) <= 256),
    detail                 JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- v1 units are calls: an allowed call consumes one, a denial consumes none.
    CHECK (
        (decision = 'allow' AND units = 1 AND rule IS NULL)
        OR (decision = 'deny' AND units = 0 AND rule IS NOT NULL)
    ),
    CHECK (cost_micros = 0 OR decision = 'allow'),
    CHECK (cumulative_units >= units),
    CHECK (cumulative_cost_micros >= cost_micros)
);

-- Gap-free by construction (the writer claims the next seq in the same
-- transaction), and enforced here so a bug cannot create a duplicate.
CREATE UNIQUE INDEX call_ledger_run_seq_idx
    ON call_ledger (tenant_id, run_id, seq);

-- The ledger is read one run at a time, newest page first for the admin
-- surface, and verified oldest first. The unique index covers both directions.

COMMENT ON TABLE call_ledger IS
    'Synchronous, per-run, tamper-evident record of MCP tool calls on opted-in routes.';
COMMENT ON COLUMN call_ledger.chain_hash IS
    'sha256(prev_hash || canonical JSON of the row fields); first row links to a 32-byte zero genesis.';
COMMENT ON TABLE run_state IS
    'Per-run sequence counters and chain head. One row per (tenant_id, run_id); contended only by its own run.';
COMMENT ON TABLE run_tools IS
    'Distinct tools a run has actually called, for max_distinct_tools and deny_after.';
