//! Connectors and the executor.
//!
//! The engine depends on the `Connector` trait, not on a concrete system, so it
//! is tested with fakes and the first proprietary connector is additive.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;

use crate::domain::{ActionIntent, Job, Progress, RiskClass};

#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    /// A permanent connector or input failure. The job fails.
    #[error("{0}")]
    Failed(String),
    /// A temporary upstream or transport failure. The worker requeues with
    /// backoff; `max_attempts` bounds the retries.
    #[error("{0}")]
    Transient(String),
}

/// One action a connector wants to take. The worker turns it into an immutable
/// `ActionIntent` with the job id, policy version, and granted scopes.
#[derive(Clone, Debug)]
pub struct PlannedAction {
    pub step_id: String,
    pub action_index: u32,
    pub tool_name: String,
    pub arguments: Value,
    pub target: Option<String>,
    pub risk_classes: Vec<RiskClass>,
}

/// A connector either finishes the job or parks it for approval. On resume the
/// connector receives the approved actions; returning `NeedsApproval` again is
/// a contract violation and fails the job.
#[derive(Debug)]
pub enum ConnectorOutcome {
    Completed(String),
    /// Persist progress and resume the connector in the same claim. The
    /// checkpoint is the durable resume point if the process dies.
    Progress {
        progress: Progress,
        checkpoint: Value,
    },
    NeedsApproval(Vec<PlannedAction>),
}

#[async_trait]
pub trait Connector: Send + Sync {
    /// Executes the job's steps. `approved` is empty on the first run and holds
    /// the consumed actions after an approval. The connector owns record-level
    /// authorization; it never filters rows on the runtime's behalf.
    async fn run(
        &self,
        job: &Job,
        approved: &[ActionIntent],
    ) -> Result<ConnectorOutcome, ConnectorError>;
}

/// Fails every job until a real connector is configured. A silent stub that
/// "succeeds" would be worse than an honest failure.
pub struct UnconfiguredConnector;

#[async_trait]
impl Connector for UnconfiguredConnector {
    async fn run(
        &self,
        _job: &Job,
        _approved: &[ActionIntent],
    ) -> Result<ConnectorOutcome, ConnectorError> {
        Err(ConnectorError::Failed(
            "no connector is configured for this runtime".to_owned(),
        ))
    }
}

/// Deterministic connector for tests and the first slice.
pub struct EchoConnector;

#[async_trait]
impl Connector for EchoConnector {
    async fn run(
        &self,
        job: &Job,
        _approved: &[ActionIntent],
    ) -> Result<ConnectorOutcome, ConnectorError> {
        Ok(ConnectorOutcome::Completed(format!(
            "{}:{}",
            job.job_type, job.id
        )))
    }
}

pub struct Engine {
    connector: Arc<dyn Connector>,
}

impl Engine {
    pub fn new(connector: Arc<dyn Connector>) -> Self {
        Self { connector }
    }

    pub async fn execute(
        &self,
        job: &Job,
        approved: &[ActionIntent],
    ) -> Result<ConnectorOutcome, ConnectorError> {
        self.connector.run(job, approved).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use time::OffsetDateTime;
    use uuid::Uuid;

    fn job() -> Job {
        Job {
            id: Uuid::nil(),
            job_type: "report.generate".to_owned(),
            state: crate::domain::JobState::Running,
            tenant_id: "acme".to_owned(),
            customer_id: None,
            subject: None,
            actor: None,
            parent_request_id: None,
            parent_trace_id: None,
            parent_span_id: None,
            parent_trace_flags: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            progress: crate::domain::Progress::default(),
            outcome: None,
            error: None,
            input: serde_json::json!({"secret": "not evidence"}),
            attempts: 0,
            lease_id: 0,
            checkpoint: None,
        }
    }

    #[tokio::test]
    async fn the_echo_connector_returns_a_stable_outcome() {
        let engine = Engine::new(Arc::new(EchoConnector));
        match engine
            .execute(&job(), &[])
            .await
            .expect("outcome")
        {
            ConnectorOutcome::Completed(outcome) => {
                assert_eq!(
                    outcome,
                    "report.generate:00000000-0000-0000-0000-000000000000"
                );
            }
            ConnectorOutcome::NeedsApproval(_) | ConnectorOutcome::Progress { .. } => {
                panic!("echo must complete")
            }
        }
    }

    #[tokio::test]
    async fn an_unconfigured_connector_fails_rather_than_pretending() {
        let engine = Engine::new(Arc::new(UnconfiguredConnector));
        assert!(
            engine
                .execute(&job(), &[])
                .await
                .is_err()
        );
    }
}
