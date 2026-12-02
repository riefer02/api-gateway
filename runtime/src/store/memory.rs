//! An in-memory `JobStore` for API and worker tests. It is not a production
//! store: it does not survive a restart and is not shared across processes.

use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

use super::{JobStore, StoreError};
use crate::domain::{Job, JobState, NewJob, Progress, Transition};

#[derive(Clone, Default)]
pub struct InMemoryJobStore {
    jobs: Arc<Mutex<HashMap<Uuid, Job>>>,
}

impl InMemoryJobStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn len(&self) -> usize {
        self.jobs.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.jobs.lock().await.is_empty()
    }
}

#[async_trait]
impl JobStore for InMemoryJobStore {
    async fn create(&self, new: NewJob) -> Result<Job, StoreError> {
        let now = OffsetDateTime::now_utc();
        let job = Job {
            id: Uuid::new_v4(),
            job_type: new.job_type,
            state: JobState::Queued,
            tenant_id: new.tenant_id,
            customer_id: new.customer_id,
            subject: new.subject,
            actor: new.actor,
            parent_request_id: new.parent_request_id,
            created_at: now,
            updated_at: now,
            progress: Progress::default(),
            outcome: None,
            error: None,
            input: new.input,
        };

        self.jobs
            .lock()
            .await
            .insert(job.id, job.clone());

        Ok(job)
    }

    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError> {
        let jobs = self.jobs.lock().await;
        jobs.get(&id)
            .filter(|job| job.tenant_id == tenant_id)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn cancel(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let job = jobs
            .get_mut(&id)
            .filter(|job| job.tenant_id == tenant_id)
            .ok_or(StoreError::NotFound)?;

        if job.state.is_terminal() {
            return Ok(job.clone());
        }

        apply(
            job,
            Transition {
                state: JobState::Cancelled,
                outcome: None,
                error: None,
                progress: None,
            },
        )?;

        Ok(job.clone())
    }

    async fn claim_next(&self) -> Result<Option<Job>, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let next = jobs
            .values()
            .filter(|job| job.state == JobState::Queued)
            .min_by_key(|job| (job.created_at, job.id))
            .map(|job| job.id);

        let Some(id) = next else {
            return Ok(None);
        };

        let job = jobs
            .get_mut(&id)
            .ok_or(StoreError::NotFound)?;
        apply(
            job,
            Transition {
                state: JobState::Running,
                outcome: None,
                error: None,
                progress: None,
            },
        )?;

        Ok(Some(job.clone()))
    }

    async fn transition(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
    ) -> Result<Job, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let job = jobs
            .get_mut(&id)
            .filter(|job| job.tenant_id == tenant_id)
            .ok_or(StoreError::NotFound)?;

        apply(job, next)?;

        Ok(job.clone())
    }
}

fn apply(job: &mut Job, next: Transition) -> Result<(), StoreError> {
    if !job.state.can_transition(next.state) {
        return Err(StoreError::Conflict {
            from: job.state,
            to: next.state,
        });
    }

    job.state = next.state;
    if let Some(outcome) = next.outcome {
        job.outcome = Some(outcome);
    }
    if let Some(error) = next.error {
        job.error = Some(error);
    }
    if let Some(progress) = next.progress {
        job.progress = progress;
    }
    job.updated_at = OffsetDateTime::now_utc();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::JobError;

    fn new_job(tenant: &str) -> NewJob {
        NewJob {
            job_type: "report.generate".to_owned(),
            input: serde_json::json!({"period": "2026-Q4"}),
            tenant_id: tenant.to_owned(),
            customer_id: Some("customer-1".to_owned()),
            subject: Some("user-1".to_owned()),
            actor: None,
            parent_request_id: Some("req-1".to_owned()),
        }
    }

    #[tokio::test]
    async fn a_job_is_tenant_scoped() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("acme"))
            .await
            .expect("create");

        assert!(store.get("acme", job.id).await.is_ok());
        assert!(matches!(
            store.get("other", job.id).await,
            Err(StoreError::NotFound)
        ));
        assert!(matches!(
            store.cancel("other", job.id).await,
            Err(StoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn claiming_moves_exactly_one_job_to_running() {
        let store = InMemoryJobStore::new();
        store
            .create(new_job("acme"))
            .await
            .expect("first");
        store
            .create(new_job("acme"))
            .await
            .expect("second");

        let first = store
            .claim_next()
            .await
            .expect("claim")
            .expect("job");
        assert_eq!(first.state, JobState::Running);

        let second = store
            .claim_next()
            .await
            .expect("claim")
            .expect("job");
        assert_ne!(first.id, second.id);
        assert_eq!(second.state, JobState::Running);

        assert!(
            store
                .claim_next()
                .await
                .expect("empty")
                .is_none()
        );
    }

    #[tokio::test]
    async fn terminal_states_are_not_overwritten() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("acme"))
            .await
            .expect("create");
        store.claim_next().await.expect("claim");

        store
            .transition(
                "acme",
                job.id,
                Transition {
                    state: JobState::Succeeded,
                    outcome: Some("done".to_owned()),
                    error: None,
                    progress: None,
                },
            )
            .await
            .expect("succeed");

        let conflict = store
            .transition(
                "acme",
                job.id,
                Transition {
                    state: JobState::Failed,
                    outcome: None,
                    error: Some(JobError {
                        code: "late".to_owned(),
                        message: "too late".to_owned(),
                    }),
                    progress: None,
                },
            )
            .await;
        assert!(matches!(conflict, Err(StoreError::Conflict { .. })));

        let cancelled = store
            .cancel("acme", job.id)
            .await
            .expect("cancel");
        assert_eq!(cancelled.state, JobState::Succeeded);
    }

    #[tokio::test]
    async fn cancelling_a_queued_job_removes_it_from_the_queue() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("acme"))
            .await
            .expect("create");

        let cancelled = store
            .cancel("acme", job.id)
            .await
            .expect("cancel");
        assert_eq!(cancelled.state, JobState::Cancelled);
        assert!(
            store
                .claim_next()
                .await
                .expect("claim")
                .is_none()
        );
    }
}
