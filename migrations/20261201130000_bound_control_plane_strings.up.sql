-- Bound the strings and arrays that the compiler copies into every replica.
--
-- The admin write path and the compiler already reject these values, so these
-- checks close the SQL-writer/legacy-row gap. They are NOT VALID: existing rows
-- are not scanned on deploy, so a pre-existing oversized value cannot block the
-- migration. The compiler still rejects such a row, which fails readiness rather
-- than silently compiling it. Validate the constraints after the data is clean.

ALTER TABLE tenants
    ADD CONSTRAINT tenants_id_length
    CHECK (length(id) BETWEEN 1 AND 128) NOT VALID;

ALTER TABLE clients
    ADD CONSTRAINT clients_id_length
    CHECK (length(id) BETWEEN 1 AND 128) NOT VALID;

ALTER TABLE api_keys
    ADD CONSTRAINT api_keys_key_id_length
    CHECK (length(key_id) BETWEEN 1 AND 64) NOT VALID;

ALTER TABLE upstreams
    ADD CONSTRAINT upstreams_id_length
    CHECK (length(id) BETWEEN 1 AND 128) NOT VALID,
    ADD CONSTRAINT upstreams_base_url_length
    CHECK (length(base_url) BETWEEN 1 AND 2048) NOT VALID,
    ADD CONSTRAINT upstreams_exchange_scope_length
    CHECK (exchange_scope IS NULL OR length(exchange_scope) BETWEEN 1 AND 1024) NOT VALID;

ALTER TABLE routes
    ADD CONSTRAINT routes_id_length
    CHECK (length(id) BETWEEN 1 AND 128) NOT VALID,
    ADD CONSTRAINT routes_path_prefix_length
    CHECK (length(path_prefix) BETWEEN 1 AND 2048) NOT VALID,
    ADD CONSTRAINT routes_rewrite_prefix_length
    CHECK (rewrite_prefix IS NULL OR length(rewrite_prefix) BETWEEN 1 AND 2048) NOT VALID,
    ADD CONSTRAINT routes_tenant_id_length
    CHECK (tenant_id IS NULL OR length(tenant_id) BETWEEN 1 AND 128) NOT VALID,
    ADD CONSTRAINT routes_methods_cardinality
    CHECK (cardinality(methods) BETWEEN 1 AND 16) NOT VALID,
    ADD CONSTRAINT routes_scopes_cardinality
    CHECK (cardinality(scopes) <= 256) NOT VALID;

ALTER TABLE api_key_scopes
    ADD CONSTRAINT api_key_scopes_scope_length
    CHECK (length(scope) BETWEEN 1 AND 128) NOT VALID;
