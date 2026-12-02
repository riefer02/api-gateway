-- The principal is the OAuth subject or an API-key client id. Subjects are
-- bounded at 512 bytes elsewhere; the principal must accept the same range or
-- a long subject turns every ledger write into a fail-closed denial.
ALTER TABLE run_state DROP CONSTRAINT run_state_principal_check;
ALTER TABLE run_state
    ADD CONSTRAINT run_state_principal_check
    CHECK (length(principal) BETWEEN 1 AND 512);

ALTER TABLE run_tools DROP CONSTRAINT run_tools_principal_check;
ALTER TABLE run_tools
    ADD CONSTRAINT run_tools_principal_check
    CHECK (length(principal) BETWEEN 1 AND 512);

ALTER TABLE call_ledger DROP CONSTRAINT call_ledger_principal_check;
ALTER TABLE call_ledger
    ADD CONSTRAINT call_ledger_principal_check
    CHECK (length(principal) BETWEEN 1 AND 512);
