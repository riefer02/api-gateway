-- Preserve historical cost denials and their chain hashes when rolling back.
ALTER TABLE call_ledger DROP CONSTRAINT call_ledger_rule_check;
ALTER TABLE call_ledger ADD CONSTRAINT call_ledger_rule_check
    CHECK (rule IS NULL OR rule IN ('max_calls', 'max_distinct_tools', 'deny_after'))
    NOT VALID;
