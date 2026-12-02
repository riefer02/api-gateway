use super::{
    AdminError, AdminService, CursorKind, Page, PageRequest, decode_cursor, encode_cursor,
    finish_page, invalid_cursor,
};
use crate::ledger::{self, LedgerEntry, LedgerReport, RunKey, TenantLedgerReport};

impl AdminService {
    /// One run's ledger, oldest first. The cursor is the last `seq` returned.
    pub(crate) async fn list_run_ledger(
        &self,
        page: PageRequest,
        tenant_id: &str,
        principal: &str,
        run_id: &str,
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

        let run = RunKey::new(tenant_id, principal, run_id);
        let entries = ledger::list_run(&self.pool, &run, after, page.limit).await?;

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

    pub(crate) async fn verify_run_ledger(
        &self,
        tenant_id: &str,
        principal: &str,
        run_id: &str,
    ) -> Result<LedgerReport, AdminError> {
        let run = RunKey::new(tenant_id, principal, run_id);
        ledger::verify_run(&self.pool, &run)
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
