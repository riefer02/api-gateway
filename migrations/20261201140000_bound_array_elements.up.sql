-- Element-level bounds for the route arrays. The cardinality checks in the
-- previous migration do not constrain the length of each element, and a SQL
-- writer could still store one very long method or scope. The helper is
-- immutable so it can be used from a CHECK; the app/compiler enforce the same
-- limits. NOT VALID keeps existing rows from blocking the deploy; the compiler
-- rejects an oversized legacy row and fails readiness instead of compiling it.

CREATE FUNCTION bounded_text_array(items text[], max_length integer)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT COALESCE(bool_and(item IS NOT NULL AND length(item) BETWEEN 1 AND max_length), true)
    FROM unnest(items) AS item
$$;

ALTER TABLE routes
    ADD CONSTRAINT routes_method_lengths
    CHECK (bounded_text_array(methods, 32)) NOT VALID,
    ADD CONSTRAINT routes_scope_lengths
    CHECK (bounded_text_array(scopes, 128)) NOT VALID;
