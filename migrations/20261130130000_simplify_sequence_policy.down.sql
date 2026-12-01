-- Restore the previous policy shape. `max_units` is set to `max_calls` because
-- units were calls; the original value is not recoverable and was equivalent.
-- `created_at` is restored as a column, but its historical values were unused.

UPDATE routes
SET tool_policy = jsonb_set(tool_policy, '{sequence,window}', '"run"'::jsonb, true)
WHERE jsonb_typeof(tool_policy -> 'sequence') = 'object';

UPDATE routes
SET tool_policy = jsonb_set(
        tool_policy,
        '{sequence,max_units}',
        tool_policy #> '{sequence,max_calls}',
        true
    )
WHERE jsonb_typeof(tool_policy -> 'sequence') = 'object'
  AND jsonb_typeof(tool_policy #> '{sequence,max_calls}') = 'number';

ALTER TABLE run_state
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();

ALTER TABLE call_ledger DROP CONSTRAINT IF EXISTS call_ledger_rule_check;
ALTER TABLE call_ledger
    ADD CONSTRAINT call_ledger_rule_check
    CHECK (
        rule IS NULL
        OR rule IN (
            'max_calls',
            'max_distinct_tools',
            'max_units',
            'deny_after',
            'sequence_approval_required'
        )
    );
