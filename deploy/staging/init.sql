CREATE DATABASE runtime;
CREATE DATABASE records;

\connect records

CREATE ROLE records_reader NOLOGIN;
CREATE ROLE records_authenticator NOINHERIT LOGIN PASSWORD 'local-proof-records';
GRANT records_reader TO records_authenticator;

CREATE SCHEMA api;
CREATE TABLE api.records (
    id text PRIMARY KEY,
    customer_id text NOT NULL
);
INSERT INTO api.records VALUES ('record-a', 'customer-a'), ('record-b', 'customer-b');
ALTER TABLE api.records ENABLE ROW LEVEL SECURITY;

CREATE POLICY own_read_scope ON api.records FOR SELECT TO records_reader
    USING (
        current_setting('request.jwt.claims', true)::jsonb ->> 'iss'
            = 'http://keycloak:8080/realms/railgate-proof'
        AND current_setting('request.jwt.claims', true)::jsonb ->> 'tenant' = 'staging-tenant'
        AND current_setting('request.jwt.claims', true)::jsonb ->> 'customer_id' = customer_id
        AND 'data:read' = ANY (
            string_to_array(current_setting('request.jwt.claims', true)::jsonb ->> 'scope', ' ')
        )
    );

-- The reference runtime connector expects an object with an items array.
-- Security-invoker execution preserves the table's row policy.
CREATE FUNCTION api.records_page() RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_object('items', coalesce(jsonb_agg(id ORDER BY id), '[]'::jsonb))
    FROM api.records
$$;

REVOKE EXECUTE ON FUNCTION api.records_page() FROM PUBLIC;
GRANT USAGE ON SCHEMA api TO records_reader;
GRANT SELECT ON api.records TO records_reader;
GRANT EXECUTE ON FUNCTION api.records_page() TO records_reader;
