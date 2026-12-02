//! Connectors and the executor.
//!
//! The engine depends on the `Connector` trait, not on a concrete system, so it
//! is tested with fakes and the first proprietary connector is additive.

use std::sync::Arc;

use async_trait::async_trait;

use crate::domain::Job;

#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("{0}")]
    Failed(String),
}

#[async_trait]
pub trait Connector: Send + Sync {
    /// Executes the job's steps and returns a short outcome. The connector
    /// owns record-level authorization; it never filters rows on the runtime's
    /// behalf.
    async fn run(&self, job: &Job) -> Result<String, ConnectorError>;
}

/// Fails every job until a real connector is configured. A silent stub that
/// "succeeds" would be worse than an honest failure.
pub struct UnconfiguredConnector;

#[async_trait]
impl Connector for UnconfiguredConnector {
    async fn run(&self, _job: &Job) -> Result<String, ConnectorError> {
        Err(ConnectorError::Failed(
            "no connector is configured for this runtime".to_owned(),
        ))
    }
}

/// Deterministic connector for tests and the first slice.
pub struct EchoConnector;

#[async_trait]
impl Connector for EchoConnector {
    async fn run(&self, job: &Job) -> Result<String, ConnectorError> {
        Ok(format!("{}:{}", job.job_type, job.id))
    }
}

pub struct Engine {
    connector: Arc<dyn Connector>,
}

impl Engine {
    pub fn new(connector: Arc<dyn Connector>) -> Self {
        Self { connector }
    }

    pub async fn execute(&self, job: &Job) -> Result<String, ConnectorError> {
        self.connector.run(job).await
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
        }
    }

    #[tokio::test]
    async fn the_echo_connector_returns_a_stable_outcome() {
        let engine = Engine::new(Arc::new(EchoConnector));
        assert_eq!(
            engine
                .execute(&job())
                .await
                .expect("outcome"),
            "report.generate:00000000-0000-0000-0000-000000000000"
        );
    }

    #[tokio::test]
    async fn an_unconfigured_connector_fails_rather_than_pretending() {
        let engine = Engine::new(Arc::new(UnconfiguredConnector));
        assert!(engine.execute(&job()).await.is_err());
    }
}
