DROP VIEW unresolved_approval_consumptions;
DROP INDEX approval_reconciliation_once;
-- Older binaries cannot read these kinds. The archived feed retains the
-- reconciliation, while its consumption becomes unresolved on rollback.
DELETE FROM approval_events WHERE kind IN ('reconciled_executed', 'reconciled_not_executed');
ALTER TABLE approval_events DROP CONSTRAINT approval_reconciliation_requires_actor;
ALTER TABLE approval_events DROP CONSTRAINT approval_events_kind_check;
ALTER TABLE approval_events ADD CONSTRAINT approval_events_kind_check
    CHECK (kind IN ('expired', 'revoked', 'outcome_succeeded', 'outcome_failed', 'outcome_unknown'));
