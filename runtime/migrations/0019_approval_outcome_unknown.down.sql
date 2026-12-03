-- The previous schema cannot represent uncertainty. Leave the underlying
-- consumption unmatched so a rollback does not fabricate an outcome.
DELETE FROM approval_events WHERE kind = 'outcome_unknown';
DROP INDEX approval_events_outcome_once;
CREATE UNIQUE INDEX approval_events_outcome_once
    ON approval_events (action_id, attempt)
    WHERE kind IN ('outcome_succeeded', 'outcome_failed');

ALTER TABLE approval_events DROP CONSTRAINT approval_events_kind_check;
ALTER TABLE approval_events ADD CONSTRAINT approval_events_kind_check
    CHECK (kind IN ('expired', 'revoked', 'outcome_succeeded', 'outcome_failed'));
