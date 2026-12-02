//! Job persistence.
//!
//! The `JobStore` trait is the seam between the API/worker and Postgres. The
//! API tests use the in-memory implementation; production uses Postgres. Both
//! enforce the same transition table from `job.rs`.

pub mod memory;
pub mod postgres;

use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Job, JobState, Transition};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("job not found")]
    NotFound,
    #[error("illegal transition from {from:?} to {to:?}")]
    Conflict { from: JobState, to: JobState },
    #[error("idempotency key was reused with a different request")]
    IdempotencyConflict,
    #[error("job store unavailable")]
    Store(#[from] sqlx::Error),
    #[error("stored job is not valid JSON")]
    Json(#[from] serde_json::Error),
}

#[async_trait]
pub trait JobStore: Send + Sync {
    async fn create(&self, new: crate::domain::NewJob) -> Result<Job, StoreError>;
    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError>;
    async fn cancel(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError>;
    /// The oldest queued job, moved to `running` under a lease. At most one
    /// caller wins. A lease that expires without a transition returns the job
    /// to the queue.
    async fn claim_next(&self, worker_id: &str, lease: Duration)
    -> Result<Option<Job>, StoreError>;

    /// Returns running jobs whose lease expired to the queue. A crashed worker
    /// must not strand a job in `running`.
    async fn requeue_expired(&self, now: OffsetDateTime) -> Result<u64, StoreError>;

    async fn transition(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
    ) -> Result<Job, StoreError>;

    /// Deletes terminal jobs older than `before` and returns how many rows were
    /// removed. Non-terminal jobs are never deleted.
    async fn prune_terminal(&self, before: OffsetDateTime) -> Result<u64, StoreError>;
}
