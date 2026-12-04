CREATE TABLE closed_invoices (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    unit_kind TEXT NOT NULL CHECK (unit_kind IN ('call', 'artifact')),
    first_day DATE NOT NULL,
    last_day DATE NOT NULL,
    invoice_day DATE NOT NULL,
    invoice JSONB NOT NULL CHECK (jsonb_typeof(invoice) = 'object'),
    closed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (first_day <= last_day AND last_day <= invoice_day),
    PRIMARY KEY (tenant_id, unit_kind, first_day, last_day, invoice_day)
);
