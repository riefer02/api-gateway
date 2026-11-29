-- Bound the damage from a single unprocessable audit intent.
--
-- The writer increments `attempts` on a row-local failure and stops selecting
-- the row at the cap, so one bad payload cannot block every later key event.
-- The row stays in the table for inspection; operators see the dead-letter
-- metric and the last error.
ALTER TABLE audit_outbox
    ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN last_error TEXT;

CREATE INDEX audit_outbox_retry_idx ON audit_outbox (attempts, id);
