DO $$
DECLARE
    owner_id TEXT := 'quality-fixture-' || gen_random_uuid();
    prior DATE := (now() AT TIME ZONE 'UTC')::date - 2;
    recent DATE := prior + 1;
    target DATE;
    observations JSONB;
    chosen UUID;
    trend RECORD;
BEGIN
    INSERT INTO tenants (id, status) VALUES (owner_id, 'active');
    FOR target IN SELECT unnest(ARRAY[prior, recent])
    LOOP
        INSERT INTO artifacts (tenant_id, principal, batch_id, kind, status, produced_at)
        SELECT owner_id, 'actor', 'batch', 'summary', 'produced', target::timestamp AT TIME ZONE 'UTC'
        FROM generate_series(1,20);

        SELECT jsonb_agg(jsonb_build_object('artifact_id', id,
            'output', jsonb_build_object('summary', 'checked fixture'), 'evidence_refs', '[]'::jsonb))
        INTO observations FROM artifacts WHERE tenant_id = owner_id
          AND produced_at = (target::timestamp AT TIME ZONE 'UTC');
        BEGIN
            PERFORM score_quality_day(owner_id, target, observations - 0);
            RAISE EXCEPTION 'incomplete observations accepted';
        EXCEPTION WHEN invalid_parameter_value THEN
            NULL;
        END;
        PERFORM score_quality_day(owner_id, target, observations);
        IF (SELECT count(*) FROM quality_verdicts WHERE tenant_id = owner_id AND day = target
                AND stage = 'rules' AND verdict = 'pass') <> 20
           OR (SELECT count(*) FROM quality_verdicts WHERE tenant_id = owner_id AND day = target
                AND stage = 'evidence' AND verdict = 'fail') <> 2
           OR (SELECT count(*) FROM quality_human_sample WHERE tenant_id = owner_id AND day = target
                AND random_slice) <> 15
           OR (SELECT count(*) FROM quality_human_sample WHERE tenant_id = owner_id AND day = target
                AND priority_slice) <> 15 THEN
            RAISE EXCEPTION 'unexpected quality coverage';
        END IF;
        SELECT artifact_id INTO chosen FROM quality_human_sample
        WHERE tenant_id = owner_id AND day = target AND random_slice LIMIT 1;
        INSERT INTO quality_verdicts (tenant_id, day, artifact_id, stage, verdict, reason, reviewer)
        SELECT tenant_id, day, artifact_id, 'human',
            CASE WHEN target = recent AND artifact_id = chosen THEN 'corrected' ELSE 'pass' END,
            'reviewed-fixture', 'reviewer'
        FROM quality_human_sample WHERE tenant_id = owner_id AND day = target AND random_slice;
    END LOOP;
    SELECT * INTO trend FROM quality_daily_trend WHERE tenant_id = owner_id AND day = prior;
    IF trend.silent_error_rate IS DISTINCT FROM 0::numeric OR trend.correction_rate IS DISTINCT FROM 0::numeric THEN
        RAISE EXCEPTION 'baseline rates should be zero';
    END IF;
    SELECT * INTO trend FROM quality_daily_trend WHERE tenant_id = owner_id AND day = recent;
    IF trend.silent_errors IS DISTINCT FROM 1 OR trend.silent_error_rate <= 0
       OR trend.correction_rate IS DISTINCT FROM 0.05::numeric THEN
        RAISE EXCEPTION 'known fixture regression was absent from the trend';
    END IF;
END
$$;
