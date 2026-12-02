-- Principal-scoped runs.
--
-- A run id is caller-chosen and unique only inside one authenticated principal.
-- The old key `(tenant_id, run_id)` let two users in one tenant share a run,
-- and so share its budget and its evidence chain. The key becomes
-- `(tenant_id, principal, run_id)`.
--
-- Rows written before this migration are grouped under the sentinel principal
-- `legacy`; they were created under the old namespace and cannot be attributed
-- to a single principal after the fact.

ALTER TABLE run_tools DROP CONSTRAINT run_tools_tenant_id_run_id_fkey;
ALTER TABLE run_tools DROP CONSTRAINT run_tools_pkey;
ALTER TABLE run_state DROP CONSTRAINT run_state_pkey;
DROP INDEX call_ledger_run_seq_idx;

ALTER TABLE run_state
    ADD COLUMN principal TEXT NOT NULL DEFAULT 'legacy'
    CHECK (length(principal) BETWEEN 1 AND 128);
ALTER TABLE run_tools
    ADD COLUMN principal TEXT NOT NULL DEFAULT 'legacy'
    CHECK (length(principal) BETWEEN 1 AND 128);
ALTER TABLE call_ledger
    ADD COLUMN principal TEXT NOT NULL DEFAULT 'legacy'
    CHECK (length(principal) BETWEEN 1 AND 128);

-- A forgotten bind must fail, not silently inherit the sentinel.
ALTER TABLE run_state ALTER COLUMN principal DROP DEFAULT;
ALTER TABLE run_tools ALTER COLUMN principal DROP DEFAULT;
ALTER TABLE call_ledger ALTER COLUMN principal DROP DEFAULT;

ALTER TABLE run_state ADD PRIMARY KEY (tenant_id, principal, run_id);
ALTER TABLE run_tools ADD PRIMARY KEY (tenant_id, principal, run_id, tool_name);
ALTER TABLE run_tools
    ADD FOREIGN KEY (tenant_id, principal, run_id)
    REFERENCES run_state (tenant_id, principal, run_id) ON DELETE CASCADE;

CREATE UNIQUE INDEX call_ledger_run_seq_idx
    ON call_ledger (tenant_id, principal, run_id, seq);

COMMENT ON COLUMN run_state.principal IS
    'The authenticated principal that owns the run: the OAuth subject, or the client id for an API key. Pre-migration runs use the sentinel `legacy`.';
