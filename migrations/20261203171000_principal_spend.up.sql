CREATE TABLE principal_spend_limits (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    principal TEXT NOT NULL CHECK (octet_length(principal) BETWEEN 1 AND 4096),
    effective_day DATE NOT NULL CHECK (isfinite(effective_day)),
    cap_micros BIGINT NOT NULL CHECK (cap_micros >= 0),
    PRIMARY KEY (tenant_id, principal, effective_day)
);

CREATE TABLE principal_daily_spend (
    tenant_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    spend_day DATE NOT NULL,
    spent_micros BIGINT NOT NULL CHECK (spent_micros >= 0),
    PRIMARY KEY (tenant_id, principal, spend_day)
);

-- Existing ledger writes fail closed if the database refuses the batch. A
-- statement trigger leaves both the run and the principal counter atomic.
CREATE FUNCTION enforce_principal_spend() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    today DATE := (statement_timestamp() AT TIME ZONE 'UTC')::date;
    charge RECORD;
BEGIN
    FOR charge IN
        SELECT charges.*, policy.cap_micros
        FROM (
            SELECT tenant_id, principal, sum(cost_micros) AS amount
            FROM new_ledger_rows
            WHERE cost_micros > 0
            GROUP BY tenant_id, principal
        ) charges
        JOIN LATERAL (
            SELECT cap_micros FROM principal_spend_limits
            WHERE tenant_id = charges.tenant_id AND principal = charges.principal
              AND effective_day <= today
            ORDER BY effective_day DESC LIMIT 1
        ) policy ON true
        ORDER BY charges.tenant_id, charges.principal
    LOOP
        IF charge.amount > charge.cap_micros THEN
            RAISE EXCEPTION 'principal daily spend ceiling exceeded' USING ERRCODE = '23514';
        END IF;
        INSERT INTO principal_daily_spend (tenant_id, principal, spend_day, spent_micros)
        VALUES (charge.tenant_id, charge.principal, today, charge.amount::bigint)
        ON CONFLICT (tenant_id, principal, spend_day) DO UPDATE
            SET spent_micros = principal_daily_spend.spent_micros + EXCLUDED.spent_micros
            WHERE principal_daily_spend.spent_micros <= charge.cap_micros - EXCLUDED.spent_micros;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'principal daily spend ceiling exceeded' USING ERRCODE = '23514';
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;

CREATE TRIGGER call_ledger_principal_spend
    AFTER INSERT ON call_ledger REFERENCING NEW TABLE AS new_ledger_rows
    FOR EACH STATEMENT EXECUTE FUNCTION enforce_principal_spend();
