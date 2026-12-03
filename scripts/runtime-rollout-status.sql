-- A status report for the 0020 cutover. It works against either schema and
-- prints counts only. Old replicas can still write NULL after the migration.
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '5s';

SELECT EXISTS (
    SELECT 1 FROM pg_attribute
    WHERE attrelid = 'jobs'::regclass
      AND attname = 'admitted_scopes'
      AND NOT attisdropped
) AS scopes_recorded \gset

\if :scopes_recorded
    \set legacy 'admitted_scopes IS NULL'
\else
    \set legacy 'TRUE'
\endif

SELECT state, job_type, count(*) AS legacy_jobs
FROM jobs
WHERE state IN ('queued', 'running', 'awaiting_approval') AND :legacy
GROUP BY state, job_type
ORDER BY state, job_type;

COMMIT;
