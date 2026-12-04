//! Job and approval persistence.
//!
//! The `JobStore` trait is the seam between the API/worker and Postgres. The
//! API tests use the in-memory implementation; production uses Postgres. Both
//! enforce the same transition table from `job.rs`.

pub mod approval;
pub mod approval_feed;
pub mod memory;
pub mod postgres;

pub use approval::{
    AdmissionError, AdmissionStore, ApprovalSpec, ApprovalStore, ApprovalStoreError,
    InMemoryApprovalStore, NewApproval, ParkSpec, PgApprovalStore,
};

use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;

use crate::domain::{Job, JobState, Transition};

pub(crate) const RETENTION_BATCH: u64 = 100;

#[derive(sqlx::FromRow)]
pub struct QueueAges {
    pub queued_seconds: f64,
    pub runnable_seconds: f64,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("job not found")]
    NotFound,
    #[error("illegal transition from {from:?} to {to:?}")]
    Conflict { from: JobState, to: JobState },
    #[error("idempotency key was reused with a different request")]
    IdempotencyConflict,
    #[error("tenant job limit reached")]
    TenantJobLimit,
    #[error("the job is owned by another worker")]
    LeaseLost,
    #[error("job store unavailable")]
    Store(#[from] sqlx::Error),
    #[error("stored job is not valid JSON")]
    Json(#[from] serde_json::Error),
}

/// The result of a cancellation request. `transitioned` is true only when this
/// call moved a live job, so a replay cannot emit a second cancellation event.
pub struct Cancellation {
    pub job: Job,
    pub transitioned: bool,
}

/// Admission distinguishes the first committed job from an idempotent replay.
pub struct JobCreation {
    pub job: Job,
    pub created: bool,
}

/// Proof that a worker still owns the claim it is writing for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub worker_id: String,
    pub lease_id: i64,
}

#[async_trait]
pub trait JobStore: Send + Sync {
    async fn create_with_status(
        &self,
        new: crate::domain::NewJob,
    ) -> Result<JobCreation, StoreError>;
    async fn create(&self, new: crate::domain::NewJob) -> Result<Job, StoreError> {
        Ok(self.create_with_status(new).await?.job)
    }
    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError>;
    async fn cancel(&self, tenant_id: &str, id: Uuid) -> Result<Cancellation, StoreError>;
    /// The oldest queued job, moved to `running` under a lease. At most one
    /// caller wins. The store computes the deadline from its own clock, so the
    /// claim and the sweep cannot disagree because of replica skew.
    async fn claim_next(&self, worker_id: &str, lease: Duration)
    -> Result<Option<Job>, StoreError>;

    /// Returns running jobs whose lease expired to the queue. A crashed worker
    /// must not strand a job in `running`.
    async fn requeue_expired(&self) -> Result<u64, StoreError>;

    async fn transition(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
    ) -> Result<Job, StoreError>;

    /// Extend the current claim's lease while the worker is still alive.
    /// Fails with `LeaseLost` if another worker owns the job.
    async fn renew_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        lease: Duration,
        claim: &Claim,
    ) -> Result<(), StoreError>;

    /// Return a claimed job to the queue with a durable backoff after a
    /// transient connector failure. Fails with `LeaseLost` if the claim moved.
    async fn retry_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        delay: Duration,
        error: crate::domain::JobError,
        claim: &Claim,
    ) -> Result<Job, StoreError>;

    /// Persist connector progress and an opaque checkpoint under the current
    /// claim. The job stays `running`; the connector is called again.
    async fn checkpoint_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        progress: crate::domain::Progress,
        checkpoint: serde_json::Value,
        claim: &Claim,
    ) -> Result<Job, StoreError>;

    /// The worker's transition. Fails with `LeaseLost` if another worker has
    /// claimed the job since this one did.
    async fn transition_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
        claim: &Claim,
    ) -> Result<Job, StoreError>;

    /// Deletes one batch of terminal jobs older than `retention` and returns how many rows
    /// were removed. A job with an approval is kept until its approval is older
    /// than `approval_retention`; `None` keeps such jobs forever. Non-terminal
    /// jobs are never deleted. The Postgres store compares against the database
    /// clock, matching `updated_at`.
    async fn prune_terminal(
        &self,
        retention: Duration,
        approval_retention: Option<Duration>,
    ) -> Result<u64, StoreError>;

    /// Queue age for all jobs and for jobs ready to claim with tenant capacity.
    async fn queue_ages(&self) -> Result<QueueAges, StoreError>;

    /// A cheap liveness check for `/ready`.
    async fn ping(&self) -> Result<(), StoreError>;
}
