-- Scopes are bound to the action payload, so an approval cannot add authority
-- the caller did not already hold. Existing actions keep an empty set.
ALTER TABLE action_intents
    ADD COLUMN scopes TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[] CHECK (
        cardinality(scopes) <= 64
        AND array_position(scopes, NULL) IS NULL
    );
