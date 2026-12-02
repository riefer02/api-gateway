-- The previous widening used `length` (characters). OAuth subjects are bounded
-- at 256 bytes and API-key client ids at 128, so the principal column should
-- bound bytes, not characters. 512 leaves room for the `oauth:`/`key:` prefix.
ALTER TABLE run_state DROP CONSTRAINT run_state_principal_check;
ALTER TABLE run_state
    ADD CONSTRAINT run_state_principal_check
    CHECK (octet_length(principal) BETWEEN 1 AND 512);

ALTER TABLE run_tools DROP CONSTRAINT run_tools_principal_check;
ALTER TABLE run_tools
    ADD CONSTRAINT run_tools_principal_check
    CHECK (octet_length(principal) BETWEEN 1 AND 512);

ALTER TABLE call_ledger DROP CONSTRAINT call_ledger_principal_check;
ALTER TABLE call_ledger
    ADD CONSTRAINT call_ledger_principal_check
    CHECK (octet_length(principal) BETWEEN 1 AND 512);
