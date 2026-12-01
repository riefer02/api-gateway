-- Retention selects the oldest runs by `updated_at`, then deletes whole runs.
-- Without this index that query sorts the whole `run_state` table, whose row
-- count is caller-controlled by the number of distinct run ids.
CREATE INDEX run_state_updated_at_idx ON run_state (updated_at);
