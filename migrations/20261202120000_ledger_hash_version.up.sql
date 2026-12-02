-- Version the ledger hash so a run key's principal can join the material
-- without invalidating chains written before the upgrade.
ALTER TABLE call_ledger
    ADD COLUMN hash_version SMALLINT NOT NULL DEFAULT 1
    CHECK (hash_version IN (1, 2));

COMMENT ON COLUMN call_ledger.hash_version IS
    '1: original material (no principal). 2: includes the run key principal.';
