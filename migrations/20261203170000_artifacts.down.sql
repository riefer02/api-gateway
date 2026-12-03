DROP VIEW artifact_batch_totals;
DROP VIEW artifact_costs;
DROP TABLE artifact_attempts;
DROP TABLE artifacts;
ALTER TABLE call_ledger DROP CONSTRAINT call_ledger_unit_kind_check;
ALTER TABLE call_ledger ADD CONSTRAINT call_ledger_unit_kind_check CHECK (unit_kind = 'call');
