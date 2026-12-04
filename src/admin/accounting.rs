//! Control-plane accounting. Gateway admission keeps writing its original ledger facts.

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

use super::{Actor, AdminError, AdminService, audit};

#[cfg(test)]
mod tests;

#[derive(Args, Debug)]
pub(crate) struct BatchKey {
    #[arg(long)]
    tenant: String,
    #[arg(long)]
    principal: String,
    #[arg(long)]
    batch: String,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ArtifactStatus {
    Produced,
    Failed,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum UnitKind {
    Call,
    Artifact,
}

#[derive(Args, Debug)]
pub(crate) struct InvoicePeriod {
    #[arg(long)]
    tenant: String,
    #[arg(long)]
    unit: UnitKind,
    #[arg(long)]
    from: String,
    #[arg(long)]
    through: String,
    #[arg(long)]
    invoice_day: String,
}

impl UnitKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Artifact => "artifact",
        }
    }
}

impl ArtifactStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Produced => "produced",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum AccountingCommand {
    /// Register an observed artifact outcome and print its ID.
    Artifact {
        #[command(flatten)]
        key: BatchKey,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        status: ArtifactStatus,
        #[arg(long)]
        external_ref: Option<String>,
        #[arg(long)]
        job_id: Option<uuid::Uuid>,
    },
    /// Copy a ledger attempt into a batch, optionally linking it to an artifact.
    Attempt {
        #[command(flatten)]
        key: BatchKey,
        #[arg(long)]
        run: String,
        #[arg(long)]
        seq: i64,
        #[arg(long)]
        artifact: Option<uuid::Uuid>,
    },
    /// Print the batch totals and each registered artifact's exact cost.
    Report {
        #[command(flatten)]
        key: BatchKey,
    },
    /// Set a principal's daily spend ceiling starting tomorrow UTC.
    SpendLimit {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        principal: String,
        #[arg(long)]
        cap_micros: i64,
    },
    /// Add a dated price agreement. Existing agreements remain intact.
    Price {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        unit: UnitKind,
        #[arg(long)]
        effective_day: String,
        #[arg(long)]
        currency: String,
        #[arg(long)]
        price_micros: i64,
    },
    /// Read a closed invoice or preview a period whose facts are still retained.
    Invoice {
        #[command(flatten)]
        period: InvoicePeriod,
        /// Save the result and record an audit event. A repeated close returns the original.
        #[arg(long)]
        close: bool,
    },
}

impl AdminService {
    pub(crate) async fn run_accounting(
        &self,
        actor: &Actor,
        command: AccountingCommand,
        ledger_retention: std::time::Duration,
    ) -> Result<(), AdminError> {
        let output = match command {
            AccountingCommand::Artifact {
                key,
                kind,
                status,
                external_ref,
                job_id,
            } => {
                json!({"artifact_id": self.register_artifact(actor, &key, &kind, status, external_ref.as_deref(), job_id).await?})
            }
            AccountingCommand::Attempt {
                key,
                run,
                seq,
                artifact,
            } => {
                let ledger_id = self
                    .record_artifact_attempt(actor, &key, &run, seq, artifact)
                    .await?;
                json!({"ledger_id": ledger_id})
            }
            AccountingCommand::Report { key } => self.artifact_report(&key).await?,
            AccountingCommand::SpendLimit {
                tenant,
                principal,
                cap_micros,
            } => {
                let mut transaction = self
                    .pool
                    .begin()
                    .await
                    .map_err(AdminError::Store)?;
                let day: String = sqlx::query_scalar(
                    "INSERT INTO principal_spend_limits (tenant_id, principal, effective_day, cap_micros)
                     VALUES ($1, $2, (now() AT TIME ZONE 'UTC')::date + 1, $3)
                     RETURNING effective_day::text",
                ).bind(&tenant).bind(&principal).bind(cap_micros)
                 .fetch_one(&mut *transaction).await.map_err(AdminError::Store)?;
                audit::insert(&mut transaction, actor, "principal.set_spend_limit", &tenant,
                    &json!({"principal": principal, "effective_day": day, "cap_micros": cap_micros}))
                    .await.map_err(AdminError::Store)?;
                transaction
                    .commit()
                    .await
                    .map_err(AdminError::Store)?;
                json!({"effective_day": day})
            }
            AccountingCommand::Price {
                tenant,
                unit,
                effective_day,
                currency,
                price_micros,
            } => {
                let mut transaction = self
                    .pool
                    .begin()
                    .await
                    .map_err(AdminError::Store)?;
                sqlx::query(
                    "INSERT INTO unit_prices (tenant_id, unit_kind, effective_day, currency, price_micros)
                     VALUES ($1, $2, $3::text::date, $4, $5)",
                ).bind(&tenant).bind(unit.as_str()).bind(&effective_day).bind(&currency).bind(price_micros)
                 .execute(&mut *transaction).await.map_err(AdminError::Store)?;
                audit::insert(
                    &mut transaction,
                    actor,
                    "pricing.add",
                    &tenant,
                    &json!({
                        "unit_kind": unit.as_str(), "effective_day": effective_day,
                    }),
                )
                .await
                .map_err(AdminError::Store)?;
                transaction
                    .commit()
                    .await
                    .map_err(AdminError::Store)?;
                json!({"recorded": true})
            }
            AccountingCommand::Invoice { period, close } => {
                self.invoice(&period, close.then_some(actor), ledger_retention)
                    .await?
            }
        };
        println!("{output}");
        Ok(())
    }

    async fn register_artifact(
        &self,
        actor: &Actor,
        key: &BatchKey,
        kind: &str,
        status: ArtifactStatus,
        external_ref: Option<&str>,
        job_id: Option<uuid::Uuid>,
    ) -> Result<String, AdminError> {
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;
        let id: String = sqlx::query_scalar(
            "INSERT INTO artifacts (tenant_id, principal, batch_id, kind, status, produced_at, external_ref, runtime_job_id)
             VALUES ($1, $2, $3, $4, $5, CASE WHEN $5 = 'produced' THEN now() END, $6, $7::text::uuid)
             RETURNING id::text",
        )
        .bind(&key.tenant).bind(&key.principal).bind(&key.batch).bind(kind)
        .bind(status.as_str()).bind(external_ref).bind(job_id.map(|id| id.to_string()))
        .fetch_one(&mut *transaction).await.map_err(AdminError::Store)?;
        audit::insert(
            &mut transaction,
            actor,
            "artifact.register",
            &id,
            &json!({"tenant_id": key.tenant}),
        )
        .await
        .map_err(AdminError::Store)?;
        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;
        Ok(id)
    }

    async fn record_artifact_attempt(
        &self,
        actor: &Actor,
        key: &BatchKey,
        run: &str,
        seq: i64,
        artifact: Option<uuid::Uuid>,
    ) -> Result<String, AdminError> {
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;
        let result: Option<String> = sqlx::query_scalar(
            "INSERT INTO artifact_attempts
             (ledger_id, tenant_id, principal, run_id, seq, batch_id, artifact_id, occurred_at, decision, cost_micros)
             SELECT id, tenant_id, principal, run_id, seq, $5, $6::text::uuid, occurred_at, decision, cost_micros
             FROM call_ledger WHERE tenant_id = $1 AND principal = $2 AND run_id = $3 AND seq = $4
             RETURNING ledger_id::text",
        )
        .bind(&key.tenant).bind(&key.principal).bind(run).bind(seq).bind(&key.batch)
        .bind(artifact.map(|id| id.to_string())).fetch_optional(&mut *transaction).await.map_err(AdminError::Store)?;
        let Some(ledger_id) = result else {
            return Err(AdminError::NotFound {
                entity: "ledger attempt",
                id: format!("{run}:{seq}"),
            });
        };
        audit::insert(
            &mut transaction,
            actor,
            "artifact.record_attempt",
            &key.batch,
            &json!({
                "tenant_id": key.tenant, "principal": key.principal, "run_id": run,
                "seq": seq, "artifact_id": artifact.map(|id| id.to_string()),
            }),
        )
        .await
        .map_err(AdminError::Store)?;
        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;
        Ok(ledger_id)
    }

    async fn artifact_report(&self, key: &BatchKey) -> Result<Value, AdminError> {
        sqlx::query_scalar(
            "SELECT jsonb_build_object(
                'totals', (SELECT jsonb_build_object('attempts', attempts, 'artifacts', artifacts,
                    'attempt_gap', attempt_gap, 'cost_micros', cost_micros::text,
                    'cost_per_artifact_micros', cost_per_artifact_micros::text)
                  FROM artifact_batch_totals WHERE tenant_id = $1 AND principal = $2 AND batch_id = $3),
                'artifacts', COALESCE((SELECT jsonb_agg(jsonb_build_object('id', id, 'kind', kind,
                    'status', status, 'attempts', attempts, 'cost_micros', cost_micros::text,
                    'runtime_job_id', runtime_job_id) ORDER BY id)
                  FROM artifact_costs WHERE tenant_id = $1 AND principal = $2 AND batch_id = $3), '[]'::jsonb)
            )",
        ).bind(&key.tenant).bind(&key.principal).bind(&key.batch).fetch_one(&self.pool).await.map_err(AdminError::Store)
    }

    async fn invoice(
        &self,
        period: &InvoicePeriod,
        close: Option<&Actor>,
        retention: std::time::Duration,
    ) -> Result<Value, AdminError> {
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;
        let stored = sqlx::query_scalar::<_, Value>(LOOKUP_INVOICE)
            .bind(&period.tenant)
            .bind(period.unit.as_str())
            .bind(&period.from)
            .bind(&period.through)
            .bind(&period.invoice_day)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(AdminError::Store)?;
        if let Some(stored) = stored {
            return Ok(stored);
        }
        let retention_secs = i64::try_from(retention.as_secs())
            .unwrap_or(i64::MAX)
            .min(100 * 365 * 86_400);
        let invoice: Value = sqlx::query_scalar(include_str!("accounting-invoice.sql"))
            .bind(&period.tenant)
            .bind(period.unit.as_str())
            .bind(&period.from)
            .bind(&period.through)
            .bind(&period.invoice_day)
            .bind(retention_secs)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(AdminError::Store)?
            .ok_or_else(|| {
                AdminError::Invalid(
                    "no effective price, invalid invoice window, or ledger facts past retention"
                        .to_owned(),
                )
            })?;
        let Some(actor) = close else {
            return Ok(invoice);
        };
        let inserted = sqlx::query_scalar::<_, Value>(
            "INSERT INTO closed_invoices (tenant_id, unit_kind, first_day, last_day, invoice_day, invoice)
             VALUES ($1, $2, $3::text::date, $4::text::date, $5::text::date, $6)
             ON CONFLICT DO NOTHING RETURNING invoice",
        ).bind(&period.tenant).bind(period.unit.as_str()).bind(&period.from)
         .bind(&period.through).bind(&period.invoice_day).bind(&invoice)
         .fetch_optional(&mut *transaction).await.map_err(AdminError::Store)?;
        let snapshot = if let Some(inserted) = inserted {
            audit::insert(
                &mut transaction,
                actor,
                "invoice.close",
                &period.tenant,
                &json!({
                    "unit_kind": period.unit.as_str(), "from": period.from,
                    "through": period.through, "invoice_day": period.invoice_day,
                }),
            )
            .await
            .map_err(AdminError::Store)?;
            inserted
        } else {
            sqlx::query_scalar(LOOKUP_INVOICE)
                .bind(&period.tenant)
                .bind(period.unit.as_str())
                .bind(&period.from)
                .bind(&period.through)
                .bind(&period.invoice_day)
                .fetch_one(&mut *transaction)
                .await
                .map_err(AdminError::Store)?
        };
        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;
        Ok(snapshot)
    }
}

const LOOKUP_INVOICE: &str = "SELECT invoice FROM closed_invoices
    WHERE tenant_id = $1 AND unit_kind = $2 AND first_day = $3::text::date
      AND last_day = $4::text::date AND invoice_day = $5::text::date";
