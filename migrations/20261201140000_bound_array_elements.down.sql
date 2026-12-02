ALTER TABLE routes
    DROP CONSTRAINT IF EXISTS routes_scope_lengths,
    DROP CONSTRAINT IF EXISTS routes_method_lengths;

DROP FUNCTION IF EXISTS bounded_text_array(text[], integer);
