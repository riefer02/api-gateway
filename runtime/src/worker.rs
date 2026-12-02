//! The worker loop. One job at a time per iteration; concurrency is a fleet of
//! replicas until the slice proves it needs per-process fan-out.

use std::{sync::Arc, time::Duration};

use crate::{
    engine::Engine,
    job::{JobError, JobState},
    store::{JobStore, StoreError, Transition},
};

/// Claims and executes one job. Returns `false` when the queue is empty.
pub async fn process_one(store: &dyn JobStore, engine: &Engine) -> Result<bool, StoreError> {
    let Some(job) = store.claim_next().await? else {
        return Ok(false);
    };

    match engine.execute(&job).await {
        Ok(outcome) => {
            store
                .transition(
                    &job.tenant_id,
                    job.id,
                    Transition {
                        state: JobState::Succeeded,
                        outcome: Some(outcome),
                        error: None,
                        progress: None,
                    },
                )
                .await?;
        }
        Err(error) => {
            store
                .transition(
                    &job.tenant_id,
                    job.id,
                    Transition {
                        state: JobState::Failed,
                        outcome: None,
                        error: Some(JobError {
                            code: "connector_failed".to_owned(),
                            message: error.to_string(),
                        }),
                        progress: None,
                    },
                )
                .await?;
        }
    }

    Ok(true)
}

/// Runs until the process is stopped. A failed iteration is logged and the
/// loop continues; a poisoned queue must not kill the worker.
pub async fn run_forever(store: Arc<dyn JobStore>, engine: Arc<Engine>, idle: Duration) {
    loop {
        match process_one(store.as_ref(), engine.as_ref()).await {
            Ok(true) => {}
            Ok(false) => tokio::time::sleep(idle).await,
            Err(error) => {
                tracing::warn!(%error, "worker iteration failed");
                tokio::time::sleep(idle).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{EchoConnector, UnconfiguredConnector},
        job::{JobState, NewJob},
        store::memory::InMemoryJobStore,
    };

    fn new_job() -> NewJob {
        NewJob {
            job_type: "report.generate".to_owned(),
            input: serde_json::json!({}),
            tenant_id: "acme".to_owned(),
            customer_id: None,
            subject: Some("user-1".to_owned()),
            actor: None,
            parent_request_id: None,
        }
    }

    #[tokio::test]
    async fn an_empty_queue_is_not_an_error() {
        let store = InMemoryJobStore::new();
        let engine = Engine::new(Arc::new(EchoConnector));
        assert!(
            !process_one(&store, &engine)
                .await
                .expect("idle")
        );
    }

    #[tokio::test]
    async fn a_connector_success_marks_the_job_succeeded() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("create");
        let engine = Engine::new(Arc::new(EchoConnector));

        assert!(
            process_one(&store, &engine)
                .await
                .expect("processed")
        );
        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Succeeded);
        assert!(
            finished
                .outcome
                .as_deref()
                .unwrap_or_default()
                .starts_with("report.generate:")
        );
    }

    #[tokio::test]
    async fn a_connector_failure_marks_the_job_failed() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("create");
        let engine = Engine::new(Arc::new(UnconfiguredConnector));

        assert!(
            process_one(&store, &engine)
                .await
                .expect("processed")
        );
        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Failed);
        assert_eq!(finished.error.expect("error").code, "connector_failed");
    }
}
