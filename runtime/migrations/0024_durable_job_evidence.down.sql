DROP VIEW job_lifecycle_evidence;
DROP VIEW approval_feed;
DROP TRIGGER runtime_job_evidence ON jobs;
DROP FUNCTION runtime_capture_job_evidence();
DELETE FROM runtime_evidence WHERE approval_id IS NULL;
DROP INDEX evidence_job_idx;
ALTER TABLE runtime_evidence DROP CONSTRAINT evidence_job_fkey;
ALTER TABLE runtime_evidence ALTER COLUMN approval_id SET NOT NULL;
ALTER TABLE runtime_evidence RENAME TO approval_feed;
