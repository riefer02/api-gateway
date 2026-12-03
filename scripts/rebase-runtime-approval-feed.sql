-- Database-owner repair after a logical restore to a different PG cluster.
-- Pause runtime writers and archive readers before running. Resume archive
-- readers with an empty cursor and deduplicate by event_id.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '5min';
LOCK TABLE approval_feed IN ACCESS EXCLUSIVE MODE;
ALTER TABLE approval_feed DISABLE TRIGGER approval_feed_append_only;
UPDATE approval_feed SET writer_xid = pg_current_xact_id();
ALTER TABLE approval_feed ENABLE TRIGGER approval_feed_append_only;
COMMIT;
