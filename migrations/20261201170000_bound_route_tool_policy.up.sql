-- The tool policy is parsed and validated on every route-table load. A SQL
-- writer could otherwise store a huge JSON document that the compiler has to
-- materialize before it can reject it. The admin request body is already
-- capped, so this is the storage-boundary equivalent.
ALTER TABLE routes
    ADD CONSTRAINT routes_tool_policy_size
    CHECK (length(tool_policy::text) <= 1048576) NOT VALID;
