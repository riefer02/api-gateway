-- Reverses the principal scoping.
--
-- Destructive by nature: the old key `(tenant_id, run_id)` cannot represent
-- two principals that shared a run id. Runs written after the up migration
-- under any principal other than `legacy` are deleted rather than silently
-- merged into one chain.

DELETE FROM call_ledger WHERE principal <> 'legacy';
DELETE FROM run_state WHERE principal <> 'legacy';

DROP INDEX call_ledger_run_seq_idx;
ALTER TABLE run_tools DROP CONSTRAINT run_tools_tenant_id_principal_run_id_fkey;
ALTER TABLE run_tools DROP CONSTRAINT run_tools_pkey;
ALTER TABLE run_state DROP CONSTRAINT run_state_pkey;

ALTER TABLE run_state DROP COLUMN principal;
ALTER TABLE run_tools DROP COLUMN principal;
ALTER TABLE call_ledger DROP COLUMN principal;

ALTER TABLE run_state ADD PRIMARY KEY (tenant_id, run_id);
ALTER TABLE run_tools ADD PRIMARY KEY (tenant_id, run_id, tool_name);
ALTER TABLE run_tools
    ADD FOREIGN KEY (tenant_id, run_id)
    REFERENCES run_state (tenant_id, run_id) ON DELETE CASCADE;
CREATE UNIQUE INDEX call_ledger_run_seq_idx
    ON call_ledger (tenant_id, run_id, seq);
