use super::{
    AdminError, AdminService, CursorKind, Page, PageRequest, decode_cursor, encode_cursor,
    finish_page, invalid_cursor,
};
use crate::ledger::{self, LedgerEntry, LedgerReport, RunKey, TenantLedgerReport};

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    Superseded,
    Refunded,
    NotBillable,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Correction {
    correction_id: String,
    tenant: String,
    principal: String,
    run_id: String,
    seq: i64,
    target_hash: String,
    reason: String,
    disposition: Disposition,
}

impl AdminService {
    pub(super) async fn correct_ledger(
        &self,
        actor: &super::Actor,
        correction: Correction,
    ) -> Result<serde_json::Value, AdminError> {
        let Correction {
            correction_id,
            tenant,
            principal,
            run_id,
            seq,
            target_hash,
            reason,
            disposition,
        } = correction;
        if tenant.is_empty()
            || tenant.len() > 128
            || run_id.is_empty()
            || run_id.len() > 128
            || principal.is_empty()
            || principal.len() > 4096
            || seq < 1
            || target_hash.len() != 64
            || !target_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || reason.is_empty()
            || reason.len() > 128
            || !reason
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Err(AdminError::Invalid(
                "invalid ledger coordinates, hash, or reason code".to_owned(),
            ));
        }
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(AdminError::Store)?;
        let request: Option<Option<String>> = sqlx::query_scalar(
            "SELECT request_id FROM call_ledger
             WHERE tenant_id = $1 AND principal = $2 AND run_id = $3 AND seq = $4
               AND chain_hash = decode($5, 'hex') FOR SHARE",
        )
        .bind(&tenant)
        .bind(&principal)
        .bind(&run_id)
        .bind(seq)
        .bind(&target_hash)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(AdminError::Store)?;
        let Some(request_id) = request else {
            return Err(AdminError::NotFound {
                entity: "ledger sequence",
                id: format!("{run_id}:{seq}"),
            });
        };
        let disposition = match disposition {
            Disposition::Superseded => "superseded",
            Disposition::Refunded => "refunded",
            Disposition::NotBillable => "not_billable",
        };
        let id = uuid::Uuid::parse_str(&correction_id)
            .map_err(|_| AdminError::Invalid("invalid correction ID".to_owned()))?
            .to_string();
        let detail = serde_json::json!({"tenant_id": tenant, "principal": principal, "run_id": run_id,
            "seq": seq, "target_hash": target_hash.to_ascii_lowercase(), "reason": reason,
            "request_id": request_id, "disposition": disposition});
        super::audit::insert(&mut transaction, actor, "ledger.correct", &id, &detail)
            .await
            .map_err(|error| match &error {
                sqlx::Error::Database(db) if db.is_unique_violation() => AdminError::Conflict {
                    message: "the correction ID or target is already recorded".to_owned(),
                },
                _ => AdminError::Store(error),
            })?;
        transaction
            .commit()
            .await
            .map_err(AdminError::Store)?;
        Ok(serde_json::json!({"correction_id": id, "actor": actor.name, "detail": detail}))
    }

    pub(super) async fn ledger_correction(
        &self,
        id: uuid::Uuid,
    ) -> Result<serde_json::Value, AdminError> {
        let id = id.to_string();
        sqlx::query_scalar(
            "SELECT jsonb_build_object('correction_id', subject, 'actor', actor,
                                      'occurred_at', occurred_at, 'detail', detail)
             FROM audit_events WHERE action = 'ledger.correct' AND subject = $1",
        )
        .bind(&id)
        .fetch_optional(&self.pool)
        .await
        .map_err(AdminError::Store)?
        .ok_or(AdminError::NotFound {
            entity: "ledger correction",
            id,
        })
    }

    /// One run's ledger, oldest first. The cursor is the last `seq` returned.
    pub(crate) async fn list_run_ledger(
        &self,
        page: PageRequest,
        run: &RunKey,
    ) -> Result<Page<LedgerEntry>, AdminError> {
        let after = match page.cursor() {
            Some(cursor) => {
                let part = decode_cursor(CursorKind::Ledger, cursor, 1)?.remove(0);
                Some(
                    part.parse::<i64>()
                        .map_err(|_| invalid_cursor())?,
                )
            }
            None => None,
        };

        let entries = ledger::list_run(&self.pool, run, after, page.limit).await?;

        let entries = entries
            .into_iter()
            .map(|entry| {
                let seq = entry.seq.to_string();
                let cursor = encode_cursor(CursorKind::Ledger, &[seq.as_str()]);
                (entry, cursor)
            })
            .collect();

        Ok(finish_page(entries, page.limit))
    }

    pub(crate) async fn verify_run_ledger(&self, run: &RunKey) -> Result<LedgerReport, AdminError> {
        ledger::verify_run(&self.pool, run)
            .await
            .map_err(AdminError::from)
    }

    pub(crate) async fn verify_tenant_ledger(
        &self,
        tenant_id: &str,
    ) -> Result<TenantLedgerReport, AdminError> {
        ledger::verify_tenant(&self.pool, tenant_id)
            .await
            .map_err(AdminError::from)
    }
}

impl From<ledger::LedgerError> for AdminError {
    fn from(error: ledger::LedgerError) -> Self {
        match error {
            ledger::LedgerError::Store(source) => Self::Store(source),
            ledger::LedgerError::NotFound(run_id) => Self::NotFound {
                entity: "run",
                id: run_id,
            },
            ledger::LedgerError::Contention => Self::Unavailable,
        }
    }
}
