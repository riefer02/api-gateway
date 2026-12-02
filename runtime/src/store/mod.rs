//! Job persistence.
//!
//! The `JobStore` trait is the seam between the API/worker and Postgres. The
//! API tests use the in-memory implementation; production uses Postgres. Both
//! enforce the same transition table from `job.rs`.

pub mod memory;
pub mod postgres;

use async_trait::async_trait;
use uuid::Uuid;

use crate::job::{Job, JobError, JobState, Progress};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("job not found")]
    NotFound,
    #[error("illegal transition from {from:?} to {to:?}")]
    Conflict { from: JobState, to: JobState },
    #[error("job store unavailable")]
    Store(#[from] sqlx::Error),
    #[error("stored job is not valid JSON")]
    Json(#[from] serde_json::Error),
}

/// A request to move a job. `None` leaves the existing value in place, which
/// lets a worker report progress without restating the outcome.
#[derive(Clone, Debug)]
pub struct Transition {
    pub state: JobState,
    pub outcome: Option<String>,
    pub error: Option<JobError>,
    pub progress: Option<Progress>,
}

#[async_trait]
pub trait JobStore: Send + Sync {
    async fn create(&self, new: crate::job::NewJob) -> Result<Job, StoreError>;
    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError>;
    async fn cancel(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError>;
    /// The oldest queued job, moved to `running`. At most one caller wins.
    async fn claim_next(&self) -> Result<Option<Job>, StoreError>;
    async fn transition(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
    ) -> Result<Job, StoreError>;
}
