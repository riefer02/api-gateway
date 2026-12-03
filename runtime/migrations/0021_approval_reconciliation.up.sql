ALTER TABLE approval_events DROP CONSTRAINT approval_events_kind_check;
ALTER TABLE approval_events ADD CONSTRAINT approval_events_kind_check
    CHECK (kind IN (
        'expired', 'revoked', 'outcome_succeeded', 'outcome_failed', 'outcome_unknown',
        'reconciled_executed', 'reconciled_not_executed'
    ));
ALTER TABLE approval_events ADD CONSTRAINT approval_reconciliation_requires_actor
    CHECK (kind NOT IN ('reconciled_executed', 'reconciled_not_executed')
           OR (actor_sub IS NOT NULL AND reason IS NOT NULL));

CREATE UNIQUE INDEX approval_reconciliation_once
    ON approval_events (approval_id, action_id, attempt)
    WHERE kind IN ('reconciled_executed', 'reconciled_not_executed');

-- Terminal jobs can have unmatched consumptions after cancellation or worker
-- loss. Old retry failures and explicit unknown receipts still need an answer.
-- The operator queue and retention use the same definition of unresolved.
CREATE VIEW unresolved_approval_consumptions AS
SELECT r.tenant_id, r.job_id, c.approval_id, c.action_id, c.attempt, c.consumed_at
FROM approval_consumptions c
JOIN approval_requests r ON r.id = c.approval_id
WHERE NOT EXISTS (
    SELECT 1
    FROM approval_events e
    WHERE e.approval_id = c.approval_id
      AND e.action_id = c.action_id
      AND e.attempt = c.attempt
      AND (e.kind IN ('outcome_succeeded', 'reconciled_executed', 'reconciled_not_executed')
           OR (e.kind = 'outcome_failed' AND e.error_code = 'connector_failed'))
);
