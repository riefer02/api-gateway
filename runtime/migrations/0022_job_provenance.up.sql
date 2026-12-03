ALTER TABLE jobs ADD COLUMN provenance JSONB;
ALTER TABLE jobs ADD CONSTRAINT jobs_provenance_shape CHECK (
    provenance IS NULL OR (
        jsonb_typeof(provenance) = 'object'
        AND provenance - ARRAY['model_id', 'prompt_revision', 'policy_version'] = '{}'::jsonb
        AND jsonb_typeof(provenance->'model_id') = 'string'
        AND jsonb_typeof(provenance->'prompt_revision') = 'string'
        AND jsonb_typeof(provenance->'policy_version') = 'string'
        AND provenance->>'model_id' ~ '^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$'
        AND provenance->>'prompt_revision' ~ '^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$'
        AND provenance->>'policy_version' ~ '^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$'
    ) IS TRUE
);
