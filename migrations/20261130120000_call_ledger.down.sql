-- Removes the synchronous call ledger. The per-call audit in
-- `data_audit_events` is not touched: it predates this migration and has its
-- own retention.
DROP TABLE IF EXISTS call_ledger;
DROP TABLE IF EXISTS run_tools;
DROP TABLE IF EXISTS run_state;
