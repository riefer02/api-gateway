-- NULL identifies jobs admitted before the runtime saved a permission ceiling.
ALTER TABLE jobs ADD COLUMN admitted_scopes TEXT[];
ALTER TABLE jobs ADD CONSTRAINT jobs_admitted_scopes_bounded
    CHECK (admitted_scopes IS NULL OR cardinality(admitted_scopes) <= 64);
