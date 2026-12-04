-- Extend the existing export journal with job lifecycle rows. Approval-only
-- readers retain their existing shape and cursor semantics.
ALTER TABLE approval_feed RENAME TO runtime_evidence;
ALTER TABLE runtime_evidence ALTER COLUMN approval_id DROP NOT NULL;
ALTER TABLE runtime_evidence ADD CONSTRAINT evidence_job_fkey
    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE;
CREATE INDEX evidence_job_idx ON runtime_evidence (job_id);

CREATE VIEW approval_feed AS SELECT * FROM runtime_evidence
WHERE approval_id IS NOT NULL WITH LOCAL CHECK OPTION;

CREATE FUNCTION runtime_capture_job_evidence()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    event_kind TEXT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        event_kind := 'job_admitted';
    ELSE
        IF NEW.state IS NOT DISTINCT FROM OLD.state THEN
            RETURN NEW;
        END IF;
        event_kind := CASE NEW.state
            WHEN 'running' THEN 'job_started'
            WHEN 'awaiting_approval' THEN 'job_awaiting_approval'
            WHEN 'queued' THEN 'job_queued'
            ELSE 'job_' || NEW.state
        END;
    END IF;

    INSERT INTO runtime_evidence (event_id, tenant_id, job_id, kind, occurred_at, detail)
    VALUES ('job:' || gen_random_uuid()::text, NEW.tenant_id, NEW.id, event_kind,
            NEW.updated_at, jsonb_strip_nulls(jsonb_build_object(
                'state', NEW.state, 'attempt', NEW.attempts,
                'parent_request_id', NEW.parent_request_id, 'provenance', NEW.provenance)));
    RETURN NEW;
END;
$$;

CREATE TRIGGER runtime_job_evidence AFTER INSERT OR UPDATE OF state ON jobs
    FOR EACH ROW EXECUTE FUNCTION runtime_capture_job_evidence();

CREATE VIEW job_lifecycle_evidence AS
SELECT id, writer_xid, event_id, tenant_id, job_id, kind, occurred_at, detail
FROM runtime_evidence WHERE approval_id IS NULL;
