ALTER TABLE call_ledger DROP CONSTRAINT call_ledger_unit_kind_check;
ALTER TABLE call_ledger ADD CONSTRAINT call_ledger_unit_kind_check
    CHECK (unit_kind IN ('call', 'artifact'));

CREATE TABLE artifacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    principal TEXT NOT NULL CHECK (octet_length(principal) BETWEEN 1 AND 4096),
    batch_id TEXT NOT NULL CHECK (batch_id ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    kind TEXT NOT NULL CHECK (kind ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    status TEXT NOT NULL CHECK (status IN ('produced', 'failed')),
    produced_at TIMESTAMPTZ,
    runtime_job_id UUID,
    external_ref TEXT CHECK (length(external_ref) BETWEEN 1 AND 256
                             AND external_ref ~ '^[A-Za-z0-9_.:-]+$'),
    CHECK ((status = 'produced') = (produced_at IS NOT NULL)),
    UNIQUE (tenant_id, principal, batch_id, id),
    UNIQUE (tenant_id, principal, kind, external_ref)
);

-- An immutable copy of ledger coordinates and measured charges survives raw
-- ledger retention. A batch can account for a call with no resulting artifact.
CREATE TABLE artifact_attempts (
    ledger_id BIGINT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    principal TEXT NOT NULL,
    run_id TEXT NOT NULL,
    seq BIGINT NOT NULL CHECK (seq > 0),
    batch_id TEXT NOT NULL CHECK (batch_id ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    artifact_id UUID,
    occurred_at TIMESTAMPTZ NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    cost_micros BIGINT NOT NULL CHECK (cost_micros >= 0),
    FOREIGN KEY (tenant_id, principal, batch_id, artifact_id)
        REFERENCES artifacts(tenant_id, principal, batch_id, id)
);
CREATE INDEX artifact_attempts_batch_idx ON artifact_attempts (tenant_id, principal, batch_id);
CREATE INDEX artifact_attempts_output_idx ON artifact_attempts (artifact_id);

CREATE VIEW artifact_costs AS
SELECT a.id, a.tenant_id, a.principal, a.batch_id, a.kind, a.status, a.produced_at, a.external_ref, a.runtime_job_id,
       count(t.seq) AS attempts, coalesce(sum(t.cost_micros), 0) AS cost_micros
FROM artifacts a LEFT JOIN artifact_attempts t ON t.artifact_id = a.id
GROUP BY a.id;

CREATE VIEW artifact_batch_totals AS
SELECT tenant_id, principal, batch_id,
       sum(attempts)::bigint AS attempts, sum(artifacts)::bigint AS artifacts,
       (sum(attempts) - sum(artifacts))::bigint AS attempt_gap,
       sum(cost_micros) AS cost_micros,
       sum(cost_micros) / nullif(sum(artifacts), 0) AS cost_per_artifact_micros
FROM (
    SELECT tenant_id, principal, batch_id, count(*) AS attempts, 0 AS artifacts,
           sum(cost_micros) AS cost_micros
    FROM artifact_attempts GROUP BY tenant_id, principal, batch_id
    UNION ALL
    SELECT tenant_id, principal, batch_id, 0, count(*) FILTER (WHERE status = 'produced'), 0
    FROM artifacts GROUP BY tenant_id, principal, batch_id
) totals
GROUP BY tenant_id, principal, batch_id;
