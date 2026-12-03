//! Tenant-scoped review of consumed actions with no confirmed result.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{ApprovalStoreError, PgApprovalStore, insert_event, request_by_id};
use crate::domain::{ActionId, Actor, ApprovalError, ApprovalEvent, ApprovalEventKind, JobState};

#[derive(Debug, Serialize)]
pub struct UnresolvedAction {
    pub job_id: Uuid,
    pub approval_id: Uuid,
    pub action_id: String,
    pub attempt: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub consumed_at: OffsetDateTime,
    pub job_state: JobState,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedOutcome {
    Executed,
    NotExecuted,
}

pub struct Reconciliation {
    pub action_id: ActionId,
    pub attempt: u32,
    pub outcome: VerifiedOutcome,
    pub actor: Actor,
    pub reason: String,
    pub now: OffsetDateTime,
}

#[async_trait]
pub trait ReconciliationStore: Send + Sync {
    async fn unresolved(
        &self,
        tenant_id: &str,
        job_id: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<UnresolvedAction>, ApprovalStoreError>;

    async fn reconcile(
        &self,
        tenant_id: &str,
        approval_id: Uuid,
        resolution: Reconciliation,
    ) -> Result<ApprovalEvent, ApprovalStoreError>;
}

#[async_trait]
impl ReconciliationStore for PgApprovalStore {
    async fn unresolved(
        &self,
        tenant_id: &str,
        job_id: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<UnresolvedAction>, ApprovalStoreError> {
        let rows = sqlx::query(
            "SELECT u.job_id, u.approval_id, u.action_id, u.attempt, u.consumed_at,
                    j.state AS job_state
             FROM unresolved_approval_consumptions u
             JOIN jobs j ON j.id = u.job_id
             WHERE u.tenant_id = $1 AND ($2::uuid IS NULL OR u.job_id = $2)
               AND j.state IN ('succeeded', 'failed', 'cancelled', 'expired')
             ORDER BY u.consumed_at, u.action_id, u.attempt
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(job_id)
        .bind(i64::from(limit.clamp(1, 500)))
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                let status: &str = row.try_get("job_state")?;
                Ok(UnresolvedAction {
                    job_id: row.try_get("job_id")?,
                    approval_id: row.try_get("approval_id")?,
                    action_id: row.try_get("action_id")?,
                    attempt: row.try_get("attempt")?,
                    consumed_at: row.try_get("consumed_at")?,
                    job_state: JobState::parse(status)
                        .ok_or(ApprovalStoreError::Corrupt("reconciliation job state"))?,
                })
            })
            .collect()
    }

    async fn reconcile(
        &self,
        tenant_id: &str,
        approval_id: Uuid,
        resolution: Reconciliation,
    ) -> Result<ApprovalEvent, ApprovalStoreError> {
        let attempt = i32::try_from(resolution.attempt)
            .map_err(|_| ApprovalError::Invalid("attempt is too large"))?;
        let kind = match resolution.outcome {
            VerifiedOutcome::Executed => ApprovalEventKind::ReconciledExecuted,
            VerifiedOutcome::NotExecuted => ApprovalEventKind::ReconciledNotExecuted,
        };
        let mut transaction = self.pool.begin().await?;
        // Share the lock ordering with automatic receipt writes.
        let request = request_by_id(&mut transaction, tenant_id, approval_id, true).await?;
        if resolution.actor.sub == request.requested_by.sub {
            return Err(ApprovalStoreError::SelfApproval);
        }
        let unresolved: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM unresolved_approval_consumptions u
                JOIN jobs j ON j.id = u.job_id
                WHERE u.approval_id = $1 AND u.action_id = $2 AND u.attempt = $3
                  AND j.state IN ('succeeded', 'failed', 'cancelled', 'expired')
             )",
        )
        .bind(approval_id)
        .bind(resolution.action_id.as_str())
        .bind(attempt)
        .fetch_one(&mut *transaction)
        .await?;
        if !unresolved {
            return Err(ApprovalError::OutcomeAlreadyRecorded.into());
        }

        let receipt = ApprovalEvent::new(
            approval_id,
            Some(resolution.action_id),
            kind,
            Some(resolution.actor),
            Some(resolution.reason),
            None,
            Some(resolution.attempt),
            resolution.now,
        )?;
        insert_event(&mut transaction, &receipt).await?;
        transaction.commit().await?;
        Ok(receipt)
    }
}
