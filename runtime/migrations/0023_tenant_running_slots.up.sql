CREATE INDEX jobs_running_tenant_idx ON jobs (tenant_id) WHERE state = 'running';
