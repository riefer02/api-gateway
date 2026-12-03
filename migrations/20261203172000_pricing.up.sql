CREATE TABLE unit_prices (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    unit_kind TEXT NOT NULL CHECK (unit_kind IN ('call', 'artifact')),
    effective_day DATE NOT NULL CHECK (isfinite(effective_day)),
    currency TEXT NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    price_micros BIGINT NOT NULL CHECK (price_micros >= 0),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, unit_kind, effective_day),
    CHECK (effective_day >= (recorded_at AT TIME ZONE 'UTC')::date)
);
