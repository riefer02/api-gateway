-- Database-owner repair after a logical restore to a different PG cluster.
-- Pause runtime writers and archive readers before running. Resume archive
-- readers with an empty cursor and deduplicate by event_id.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';
-- Old snapshots still name the physical table approval_feed.
SELECT COALESCE(to_regclass('runtime_evidence'), 'approval_feed'::regclass)::text AS evidence_table \gset
LOCK TABLE :"evidence_table" IN ACCESS EXCLUSIVE MODE;
ALTER TABLE :"evidence_table" DISABLE TRIGGER approval_feed_append_only;
UPDATE :"evidence_table" SET writer_xid = pg_current_xact_id();
ALTER TABLE :"evidence_table" ENABLE TRIGGER approval_feed_append_only;
COMMIT;
