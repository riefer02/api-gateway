-- Apply after migration 0017. This exercises the approval feed backfill
-- with a mix of retained jobs, including an interrupted external attempt.
BEGIN;
CREATE TEMP TABLE fixture ON COMMIT DROP AS
SELECT n % 4 AS scenario, gen_random_uuid() AS job_id, gen_random_uuid() AS approval_id,
       'fixture-action-' || n AS action_id, decode(repeat('00', 32), 'hex') AS hash,
       now() - interval '1 day' AS created
FROM generate_series(1, :fixture_rows) AS n;

INSERT INTO jobs (id, tenant_id, job_type, state, subject, input, attempts, created_at, updated_at)
SELECT job_id, 'lifecycle-fixture', 'records.read',
       (ARRAY['queued', 'awaiting_approval', 'cancelled', 'succeeded'])[scenario + 1],
       'requester', '{}', CASE WHEN scenario >= 2 THEN 1 ELSE 0 END, created, created
FROM fixture;

INSERT INTO action_intents (id, job_id, step_id, action_index, tool_name, arguments,
                            risk_classes, payload_hash, policy_version, created_at)
SELECT action_id, job_id, 'job', 0, 'records.read', '{}', '{read}', hash, 'fixture', created
FROM fixture WHERE scenario >= 1;

INSERT INTO approval_requests (id, job_id, tenant_id, mode, manifest_hash, request_hash,
                               requested_by_sub, created_at, expires_at)
SELECT approval_id, job_id, 'lifecycle-fixture', 'single', hash, hash, 'requester',
       created, created + interval '1 hour'
FROM fixture WHERE scenario >= 1;

INSERT INTO approval_request_items (approval_id, action_id, item_index)
SELECT approval_id, action_id, 0 FROM fixture WHERE scenario >= 1;

INSERT INTO approval_decisions (id, approval_id, approver_sub, decision, decided_at, decision_hash)
SELECT gen_random_uuid(), approval_id, 'approver', 'allow', created + interval '1 minute', hash
FROM fixture WHERE scenario >= 2;

INSERT INTO approval_consumptions (approval_id, action_id, attempt, consumed_at)
SELECT approval_id, action_id, 1, created + interval '2 minutes'
FROM fixture WHERE scenario >= 2;

INSERT INTO approval_events (id, approval_id, action_id, kind, attempt, happened_at, event_hash)
SELECT gen_random_uuid(), approval_id, action_id, 'outcome_succeeded', 1,
       created + interval '3 minutes', hash
FROM fixture WHERE scenario = 3;
COMMIT;
