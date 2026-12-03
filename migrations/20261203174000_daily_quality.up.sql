CREATE TABLE quality_days (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    day DATE NOT NULL,
    seed UUID NOT NULL DEFAULT gen_random_uuid(),
    scored_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    outputs BIGINT NOT NULL CHECK (outputs >= 0),
    PRIMARY KEY (tenant_id, day)
);

CREATE TABLE quality_verdicts (
    tenant_id TEXT NOT NULL,
    day DATE NOT NULL,
    artifact_id UUID NOT NULL REFERENCES artifacts(id),
    stage TEXT NOT NULL CHECK (stage IN ('rules', 'evidence', 'human')),
    verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'fail', 'corrected')),
    reason TEXT NOT NULL CHECK (reason ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    reviewer TEXT NOT NULL CHECK (reviewer ~ '^[A-Za-z0-9_.:@-]{1,128}$'),
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, day, artifact_id, stage),
    FOREIGN KEY (tenant_id, day) REFERENCES quality_days(tenant_id, day)
);

CREATE TABLE quality_human_sample (
    tenant_id TEXT NOT NULL,
    day DATE NOT NULL,
    artifact_id UUID NOT NULL REFERENCES artifacts(id),
    priority_slice BOOLEAN NOT NULL,
    random_slice BOOLEAN NOT NULL,
    CHECK (priority_slice OR random_slice),
    PRIMARY KEY (tenant_id, day, artifact_id),
    FOREIGN KEY (tenant_id, day) REFERENCES quality_days(tenant_id, day)
);

-- Observations are transient. The whole batch either represents every
-- produced artifact on the day exactly once, or no verdicts are written.
CREATE FUNCTION score_quality_day(target_tenant TEXT, target_day DATE, observations JSONB)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    output_count BIGINT;
    sampling_seed UUID;
BEGIN
    IF NOT isfinite(target_day) OR target_day >= (now() AT TIME ZONE 'UTC')::date THEN
        RAISE EXCEPTION 'quality scoring requires a closed UTC day' USING ERRCODE = '22023';
    END IF;
    SELECT count(*) INTO output_count FROM artifacts
    WHERE tenant_id = target_tenant AND status = 'produced'
      AND produced_at >= (target_day::timestamp AT TIME ZONE 'UTC')
      AND produced_at < ((target_day + 1)::timestamp AT TIME ZONE 'UTC');

    IF jsonb_array_length(observations) <> output_count OR output_count <> (
        SELECT count(DISTINCT a.id) FROM jsonb_array_elements(observations) o
        JOIN artifacts a ON a.id = (o->>'artifact_id')::uuid
        WHERE a.tenant_id = target_tenant AND a.status = 'produced'
          AND a.produced_at >= (target_day::timestamp AT TIME ZONE 'UTC')
          AND a.produced_at < ((target_day + 1)::timestamp AT TIME ZONE 'UTC')
    ) THEN
        RAISE EXCEPTION 'observations must cover the closed output set once' USING ERRCODE = '22023';
    END IF;

    INSERT INTO quality_days (tenant_id, day, outputs)
    VALUES (target_tenant, target_day, output_count) RETURNING seed INTO sampling_seed;

    INSERT INTO quality_verdicts (tenant_id, day, artifact_id, stage, verdict, reason, reviewer)
    SELECT target_tenant, target_day, (o->>'artifact_id')::uuid, 'rules',
        CASE WHEN checks.ok THEN 'pass' ELSE 'fail' END,
        CASE WHEN checks.ok THEN 'well_formed' ELSE 'malformed_output' END, 'rules-v1'
    FROM jsonb_array_elements(observations) o
    CROSS JOIN LATERAL (
        SELECT jsonb_typeof(o->'output') = 'object'
          AND jsonb_typeof(o->'output'->'summary') = 'string'
          AND length(btrim(o->'output'->>'summary')) BETWEEN 1 AND 128
          AND o->'output'->>'summary' !~ '[[:cntrl:]]' AS ok
    ) checks;

    WITH sampled AS (
        SELECT o FROM jsonb_array_elements(observations) o
        ORDER BY md5(sampling_seed::text || ':evidence:' || (o->>'artifact_id'))
        LIMIT (output_count + 9) / 10
    )
    INSERT INTO quality_verdicts (tenant_id, day, artifact_id, stage, verdict, reason, reviewer)
    SELECT target_tenant, target_day, (o->>'artifact_id')::uuid, 'evidence',
        CASE WHEN checks.ok THEN 'pass' ELSE 'fail' END,
        CASE WHEN checks.ok THEN 'ledger_refs_match' ELSE 'unsupported_evidence' END, 'evidence-v1'
    FROM sampled
    CROSS JOIN LATERAL (
        SELECT CASE WHEN jsonb_typeof(o->'evidence_refs') <> 'array' THEN false
            ELSE jsonb_array_length(o->'evidence_refs') > 0 AND NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements_text(o->'evidence_refs') ref
                WHERE NOT EXISTS (
                    SELECT 1 FROM artifact_attempts t
                    WHERE t.artifact_id = (o->>'artifact_id')::uuid AND t.tenant_id = target_tenant
                      AND t.decision = 'allow' AND t.ledger_id::text = ref
                )
            ) END AS ok
    ) checks;

    WITH ranked AS (
        SELECT r.artifact_id,
            row_number() OVER (ORDER BY
                a.cost_micros * CASE WHEN r.verdict = 'fail' THEN 10
                    WHEN e.verdict = 'fail' THEN 9 WHEN e.verdict IS NULL THEN 5 ELSE 1 END DESC,
                r.artifact_id) AS priority_rank,
            row_number() OVER (ORDER BY md5(sampling_seed::text || ':random:' || r.artifact_id::text),
                               r.artifact_id) AS random_rank
        FROM quality_verdicts r JOIN artifact_costs a ON a.id = r.artifact_id
        LEFT JOIN quality_verdicts e ON e.tenant_id = r.tenant_id AND e.day = r.day
            AND e.artifact_id = r.artifact_id AND e.stage = 'evidence'
        WHERE r.tenant_id = target_tenant AND r.day = target_day AND r.stage = 'rules'
    )
    INSERT INTO quality_human_sample (tenant_id, day, artifact_id, priority_slice, random_slice)
    SELECT target_tenant, target_day, artifact_id, priority_rank <= 15, random_rank <= 15
    FROM ranked WHERE priority_rank <= 15 OR random_rank <= 15;
END;
$$;

CREATE VIEW quality_daily_trend AS
WITH reviewed AS (
    SELECT s.tenant_id, s.day,
        count(*) FILTER (WHERE s.random_slice) AS random_assigned,
        count(*) FILTER (WHERE s.random_slice AND h.verdict IS NOT NULL AND r.verdict = 'pass')
            AS reviewed_well_formed_random,
        count(*) FILTER (WHERE s.random_slice AND h.verdict IN ('fail', 'corrected') AND r.verdict = 'pass')
            AS silent_errors,
        count(*) FILTER (WHERE h.verdict = 'corrected') AS corrections
    FROM quality_human_sample s
    JOIN quality_verdicts r ON (r.tenant_id,r.day,r.artifact_id) = (s.tenant_id,s.day,s.artifact_id)
        AND r.stage = 'rules'
    LEFT JOIN quality_verdicts h ON (h.tenant_id,h.day,h.artifact_id) = (s.tenant_id,s.day,s.artifact_id)
        AND h.stage = 'human'
    GROUP BY s.tenant_id, s.day
)
SELECT d.tenant_id, d.day, d.outputs,
    coalesce(r.random_assigned, 0) AS random_assigned,
    coalesce(r.reviewed_well_formed_random, 0) AS reviewed_well_formed_random,
    coalesce(r.silent_errors, 0) AS silent_errors, coalesce(r.corrections, 0) AS corrections,
    coalesce(r.corrections, 0)::numeric / nullif(d.outputs,0) AS correction_rate,
    coalesce(r.silent_errors, 0)::numeric / nullif(r.reviewed_well_formed_random,0) AS silent_error_rate
FROM quality_days d LEFT JOIN reviewed r USING (tenant_id, day);
