-- Destructive by nature: a principal longer than the old 128-byte limit cannot
-- be represented, so those runs are deleted rather than silently merged.
DELETE FROM call_ledger WHERE length(principal) > 128;
DELETE FROM run_state WHERE length(principal) > 128;

ALTER TABLE run_state DROP CONSTRAINT run_state_principal_check;
ALTER TABLE run_state
    ADD CONSTRAINT run_state_principal_check
    CHECK (length(principal) BETWEEN 1 AND 128);

ALTER TABLE run_tools DROP CONSTRAINT run_tools_principal_check;
ALTER TABLE run_tools
    ADD CONSTRAINT run_tools_principal_check
    CHECK (length(principal) BETWEEN 1 AND 128);

ALTER TABLE call_ledger DROP CONSTRAINT call_ledger_principal_check;
ALTER TABLE call_ledger
    ADD CONSTRAINT call_ledger_principal_check
    CHECK (length(principal) BETWEEN 1 AND 128);
