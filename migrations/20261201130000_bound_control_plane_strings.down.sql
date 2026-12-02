ALTER TABLE api_key_scopes
    DROP CONSTRAINT IF EXISTS api_key_scopes_scope_length;

ALTER TABLE routes
    DROP CONSTRAINT IF EXISTS routes_scopes_cardinality,
    DROP CONSTRAINT IF EXISTS routes_methods_cardinality,
    DROP CONSTRAINT IF EXISTS routes_tenant_id_length,
    DROP CONSTRAINT IF EXISTS routes_rewrite_prefix_length,
    DROP CONSTRAINT IF EXISTS routes_path_prefix_length,
    DROP CONSTRAINT IF EXISTS routes_id_length;

ALTER TABLE upstreams
    DROP CONSTRAINT IF EXISTS upstreams_exchange_scope_length,
    DROP CONSTRAINT IF EXISTS upstreams_base_url_length,
    DROP CONSTRAINT IF EXISTS upstreams_id_length;

ALTER TABLE api_keys
    DROP CONSTRAINT IF EXISTS api_keys_key_id_length;

ALTER TABLE clients
    DROP CONSTRAINT IF EXISTS clients_id_length;

ALTER TABLE tenants
    DROP CONSTRAINT IF EXISTS tenants_id_length;
