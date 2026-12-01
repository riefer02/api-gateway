-- Reduce the sequence policy to the surface that has distinct behaviour in v1.
--
-- `window` only ever accepted `run`. `max_units` and `max_calls` were two caps
-- on the same quantity (an allowed call is one unit). The old evaluator checked
-- `max_calls` first and `max_units` after it, so the effective limit was the
-- smaller of the two. Rewrite stored policies to that effective limit before
-- the deserializer starts rejecting the removed field; copying `max_units`
-- blindly would loosen a route where it was the tighter cap.
--
-- `run_state.created_at` was never read; retention uses `updated_at`.
--
-- The rule vocabulary is evidence. Rows written before this migration stay
-- readable, including `max_units` and the never-emitted approval value, but the
-- new constraint is NOT VALID so it only rejects new rows that this build
-- cannot emit. Re-validating it is safe once those runs have been pruned.
-- The route UPDATE bumps route_table_state through the existing trigger, so a
-- running replica reloads the rewritten policy instead of keeping the alias in
-- memory. An old replica that already read a policy with `max_units` can still
-- lose the race and have one call denied by the new constraint; a denial is the
-- safe outcome, and it cannot write a row this build cannot verify.

UPDATE routes
SET tool_policy = jsonb_set(
        tool_policy,
        '{sequence,max_calls}',
        CASE
            WHEN jsonb_typeof(tool_policy #> '{sequence,max_calls}') = 'number'
            THEN to_jsonb(LEAST(
                (tool_policy #>> '{sequence,max_calls}')::numeric,
                (tool_policy #>> '{sequence,max_units}')::numeric
            ))
            ELSE tool_policy #> '{sequence,max_units}'
        END,
        true
    )
WHERE jsonb_typeof(tool_policy -> 'sequence') = 'object'
  AND jsonb_typeof(tool_policy #> '{sequence,max_units}') = 'number';

UPDATE routes
SET tool_policy = tool_policy #- '{sequence,max_units}'
WHERE jsonb_typeof(tool_policy -> 'sequence') = 'object';

UPDATE routes
SET tool_policy = tool_policy #- '{sequence,window}'
WHERE jsonb_typeof(tool_policy -> 'sequence') = 'object';

ALTER TABLE run_state DROP COLUMN IF EXISTS created_at;

ALTER TABLE call_ledger DROP CONSTRAINT IF EXISTS call_ledger_rule_check;
ALTER TABLE call_ledger
    ADD CONSTRAINT call_ledger_rule_check
    CHECK (
        rule IS NULL
        OR rule IN ('max_calls', 'max_distinct_tools', 'deny_after')
    ) NOT VALID;
