CREATE INDEX jobs_active_tenant_idx ON jobs (tenant_id)
    WHERE state IN ('queued', 'running', 'awaiting_approval');
