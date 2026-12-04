//! An in-memory `JobStore` for API and worker tests. It is not a production
//! store: it does not survive a restart and is not shared across processes.

use std::{collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

use super::{Cancellation, Claim, JobCreation, JobStore, QueueAges, StoreError};
use crate::domain::{Idempotency, Job, JobState, NewJob, Progress, Transition};

#[derive(Clone, Debug)]
struct StoredJob {
    job: Job,
    claimed_by: Option<String>,
    lease_expires_at: Option<OffsetDateTime>,
    retry_at: Option<OffsetDateTime>,
    idempotency: Option<Idempotency>,
}

impl StoredJob {
    fn release_claim(&mut self) {
        self.claimed_by = None;
        self.lease_expires_at = None;
    }

    fn is_runnable(&self, now: OffsetDateTime, running: &HashMap<&str, u32>) -> bool {
        self.job.state == JobState::Queued
            && self
                .retry_at
                .is_none_or(|retry_at| retry_at <= now)
            && running
                .get(self.job.tenant_id.as_str())
                .copied()
                .unwrap_or(0)
                < crate::config::DEFAULT_TENANT_RUNNING_LIMIT
    }
}

fn running_jobs_by_tenant(jobs: &HashMap<Uuid, StoredJob>) -> HashMap<&str, u32> {
    let mut running = HashMap::new();
    for stored in jobs
        .values()
        .filter(|stored| stored.job.state == JobState::Running)
    {
        *running
            .entry(stored.job.tenant_id.as_str())
            .or_default() += 1;
    }
    running
}

#[derive(Clone)]
pub struct InMemoryJobStore {
    tenant_job_limit: u32,
    jobs: Arc<Mutex<HashMap<Uuid, StoredJob>>>,
    #[cfg(test)]
    renewals: Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for InMemoryJobStore {
    fn default() -> Self {
        Self {
            tenant_job_limit: crate::config::DEFAULT_TENANT_JOB_LIMIT,
            jobs: Arc::default(),
            #[cfg(test)]
            renewals: Arc::default(),
        }
    }
}

impl InMemoryJobStore {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn renewal_count(&self) -> usize {
        self.renewals
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[async_trait]
impl JobStore for InMemoryJobStore {
    async fn create_with_status(&self, new: NewJob) -> Result<JobCreation, StoreError> {
        if new.idempotency.is_some() && new.subject.is_none() {
            return Err(StoreError::Store(sqlx::Error::Protocol(
                "idempotent admission requires a subject".to_owned(),
            )));
        }

        let mut jobs = self.jobs.lock().await;

        if let Some(idempotency) = &new.idempotency
            && let Some(existing) = jobs.values().find(|stored| {
                stored.job.tenant_id == new.tenant_id
                    && stored.job.subject == new.subject
                    && stored
                        .idempotency
                        .as_ref()
                        .is_some_and(|stored| stored.key == idempotency.key)
            })
        {
            return if existing.job.customer_id == new.customer_id
                && existing
                    .idempotency
                    .as_ref()
                    .is_some_and(|stored| stored.request_hash == idempotency.request_hash)
            {
                Ok(JobCreation {
                    job: existing.job.clone(),
                    created: false,
                })
            } else {
                Err(StoreError::IdempotencyConflict)
            };
        }

        let active = jobs
            .values()
            .filter(|stored| {
                stored.job.tenant_id == new.tenant_id && !stored.job.state.is_terminal()
            })
            .count();
        if active >= self.tenant_job_limit as usize {
            return Err(StoreError::TenantJobLimit);
        }

        let now = OffsetDateTime::now_utc();
        let job = Job {
            id: Uuid::new_v4(),
            job_type: new.job_type,
            state: JobState::Queued,
            tenant_id: new.tenant_id,
            customer_id: new.customer_id,
            subject: new.subject,
            admitted_scopes: Some(new.admitted_scopes),
            provenance: new.provenance,
            actor: new.actor,
            parent_request_id: new.parent_request_id,
            parent_trace_id: new.parent_trace_id,
            parent_span_id: new.parent_span_id,
            parent_trace_flags: new.parent_trace_flags,
            created_at: now,
            updated_at: now,
            progress: Progress::default(),
            outcome: None,
            error: None,
            input: new.input,
            attempts: 0,
            lease_id: 0,
            checkpoint: None,
        };

        jobs.insert(
            job.id,
            StoredJob {
                job: job.clone(),
                claimed_by: None,
                lease_expires_at: None,
                retry_at: None,
                idempotency: new.idempotency,
            },
        );

        Ok(JobCreation { job, created: true })
    }

    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<Job, StoreError> {
        let jobs = self.jobs.lock().await;
        jobs.get(&id)
            .filter(|stored| stored.job.tenant_id == tenant_id)
            .map(|stored| stored.job.clone())
            .ok_or(StoreError::NotFound)
    }

    async fn cancel(&self, tenant_id: &str, id: Uuid) -> Result<Cancellation, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let stored = jobs
            .get_mut(&id)
            .filter(|stored| stored.job.tenant_id == tenant_id)
            .ok_or(StoreError::NotFound)?;

        if stored.job.state.is_terminal() {
            return Ok(Cancellation {
                job: stored.job.clone(),
                transitioned: false,
            });
        }

        apply(
            &mut stored.job,
            Transition {
                state: JobState::Cancelled,
                outcome: None,
                error: None,
                progress: None,
            },
        )?;
        stored.release_claim();
        stored.retry_at = None;

        Ok(Cancellation {
            job: stored.job.clone(),
            transitioned: true,
        })
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        lease: Duration,
    ) -> Result<Option<Job>, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let now = OffsetDateTime::now_utc();
        let running = running_jobs_by_tenant(&jobs);
        let next = jobs
            .values()
            .filter(|stored| stored.is_runnable(now, &running))
            .min_by_key(|stored| (stored.job.created_at, stored.job.id))
            .map(|stored| stored.job.id);

        let Some(id) = next else {
            return Ok(None);
        };

        let stored = jobs
            .get_mut(&id)
            .ok_or(StoreError::NotFound)?;
        apply(
            &mut stored.job,
            Transition {
                state: JobState::Running,
                outcome: None,
                error: None,
                progress: None,
            },
        )?;
        stored.job.attempts = stored.job.attempts.saturating_add(1);
        stored.job.lease_id = stored.job.lease_id.saturating_add(1);
        stored.claimed_by = Some(worker_id.to_owned());
        stored.lease_expires_at = Some(
            now + time::Duration::milliseconds(
                i64::try_from(lease.as_millis()).unwrap_or(i64::MAX),
            ),
        );
        stored.retry_at = None;

        Ok(Some(stored.job.clone()))
    }

    async fn requeue_expired(&self) -> Result<u64, StoreError> {
        let now = OffsetDateTime::now_utc();
        let mut jobs = self.jobs.lock().await;
        let mut requeued = 0;

        for stored in jobs.values_mut() {
            if stored.job.state != JobState::Running {
                continue;
            }
            let Some(expires_at) = stored.lease_expires_at else {
                continue;
            };
            if expires_at >= now {
                continue;
            }

            apply(
                &mut stored.job,
                Transition {
                    state: JobState::Queued,
                    outcome: None,
                    error: None,
                    progress: None,
                },
            )?;
            stored.release_claim();
            requeued += 1;
        }

        Ok(requeued)
    }

    async fn transition(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
    ) -> Result<Job, StoreError> {
        self.transition_inner(tenant_id, id, next, None)
            .await
    }

    async fn renew_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        lease: Duration,
        claim: &Claim,
    ) -> Result<(), StoreError> {
        let mut jobs = self.jobs.lock().await;
        let stored = jobs
            .get_mut(&id)
            .filter(|stored| stored.job.tenant_id == tenant_id)
            .ok_or(StoreError::NotFound)?;
        if stored.job.state != JobState::Running
            || stored.claimed_by.as_deref() != Some(claim.worker_id.as_str())
            || stored.job.lease_id != claim.lease_id
        {
            return Err(StoreError::LeaseLost);
        }
        stored.lease_expires_at = Some(
            OffsetDateTime::now_utc()
                + time::Duration::milliseconds(
                    i64::try_from(lease.as_millis()).unwrap_or(i64::MAX),
                ),
        );
        #[cfg(test)]
        self.renewals
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    async fn retry_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        delay: Duration,
        error: crate::domain::JobError,
        claim: &Claim,
    ) -> Result<Job, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let stored = jobs
            .get_mut(&id)
            .filter(|stored| stored.job.tenant_id == tenant_id)
            .ok_or(StoreError::NotFound)?;
        if stored.job.state != JobState::Running
            || stored.claimed_by.as_deref() != Some(claim.worker_id.as_str())
            || stored.job.lease_id != claim.lease_id
        {
            return Err(StoreError::LeaseLost);
        }
        stored.job.state = JobState::Queued;
        stored.job.error = Some(error);
        stored.job.updated_at = OffsetDateTime::now_utc();
        stored.release_claim();
        stored.retry_at = Some(stored.job.updated_at + delay);
        Ok(stored.job.clone())
    }

    async fn checkpoint_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        progress: Progress,
        checkpoint: serde_json::Value,
        claim: &Claim,
    ) -> Result<Job, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let stored = jobs
            .get_mut(&id)
            .filter(|stored| stored.job.tenant_id == tenant_id)
            .ok_or(StoreError::NotFound)?;
        if stored.job.state != JobState::Running
            || stored.claimed_by.as_deref() != Some(claim.worker_id.as_str())
            || stored.job.lease_id != claim.lease_id
        {
            return Err(StoreError::LeaseLost);
        }
        stored.job.progress = progress;
        stored.job.checkpoint = Some(checkpoint);
        stored.job.updated_at = OffsetDateTime::now_utc();

        Ok(stored.job.clone())
    }

    async fn transition_claimed(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
        claim: &Claim,
    ) -> Result<Job, StoreError> {
        self.transition_inner(tenant_id, id, next, Some(claim))
            .await
    }

    async fn prune_terminal(
        &self,
        retention: Duration,
        _approval_retention: Option<Duration>,
    ) -> Result<u64, StoreError> {
        let seconds = retention
            .as_secs()
            .min(100 * 365 * 86_400);
        let cutoff = OffsetDateTime::now_utc()
            - time::Duration::seconds(i64::try_from(seconds).unwrap_or(i64::MAX));
        let mut jobs = self.jobs.lock().await;
        let ids: Vec<_> = jobs
            .values()
            .filter(|stored| stored.job.state.is_terminal() && stored.job.updated_at < cutoff)
            .map(|stored| stored.job.id)
            .take(super::RETENTION_BATCH as usize)
            .collect();
        for id in &ids {
            jobs.remove(id);
        }
        Ok(ids.len() as u64)
    }

    async fn queue_ages(&self) -> Result<QueueAges, StoreError> {
        let jobs = self.jobs.lock().await;
        let now = OffsetDateTime::now_utc();
        let running = running_jobs_by_tenant(&jobs);
        let mut ages = QueueAges {
            queued_seconds: 0.0,
            runnable_seconds: 0.0,
        };
        for stored in jobs
            .values()
            .filter(|stored| stored.job.state == JobState::Queued)
        {
            ages.queued_seconds = ages
                .queued_seconds
                .max((now - stored.job.created_at).as_seconds_f64());
            if stored.is_runnable(now, &running) {
                let ready_at = stored
                    .retry_at
                    .unwrap_or(stored.job.created_at)
                    .max(stored.job.created_at);
                ages.runnable_seconds = ages
                    .runnable_seconds
                    .max((now - ready_at).as_seconds_f64());
            }
        }
        Ok(ages)
    }

    async fn ping(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

impl InMemoryJobStore {
    async fn transition_inner(
        &self,
        tenant_id: &str,
        id: Uuid,
        next: Transition,
        claim: Option<&Claim>,
    ) -> Result<Job, StoreError> {
        let mut jobs = self.jobs.lock().await;
        let stored = jobs
            .get_mut(&id)
            .filter(|stored| stored.job.tenant_id == tenant_id)
            .ok_or(StoreError::NotFound)?;

        if let Some(claim) = claim
            && (stored.claimed_by.as_deref() != Some(claim.worker_id.as_str())
                || stored.job.lease_id != claim.lease_id)
        {
            return Err(StoreError::LeaseLost);
        }

        apply(&mut stored.job, next)?;

        if stored.job.state.is_terminal() || stored.job.state == JobState::Queued {
            stored.release_claim();
            stored.retry_at = None;
        }

        Ok(stored.job.clone())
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

    fn new_job(tenant: &str) -> NewJob {
        NewJob {
            job_type: "report.generate".to_owned(),
            input: serde_json::json!({"period": "2026-Q4"}),
            tenant_id: tenant.to_owned(),
            customer_id: Some("customer-1".to_owned()),
            subject: Some("user-1".to_owned()),
            actor: None,
            parent_request_id: Some("req-1".to_owned()),
            parent_trace_id: None,
            parent_span_id: None,
            parent_trace_flags: None,
            admitted_scopes: Vec::new(),
            provenance: None,
            idempotency: None,
        }
    }

    async fn claim(store: &InMemoryJobStore) -> Job {
        store
            .claim_next("worker-1", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("queued job")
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
    async fn a_claim_lease_can_be_renewed_only_by_its_owner() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("acme"))
            .await
            .expect("create");
        let claimed = claim(&store).await;
        let claim = Claim {
            worker_id: "worker-1".to_owned(),
            lease_id: claimed.lease_id,
        };
        let before = OffsetDateTime::now_utc();
        store
            .renew_claimed("acme", job.id, std::time::Duration::from_secs(120), &claim)
            .await
            .expect("renew");
        let stored = store.jobs.lock().await;
        let extended = stored[&job.id]
            .lease_expires_at
            .expect("lease");
        assert!(extended >= before + time::Duration::seconds(119));
        assert!(extended <= before + time::Duration::seconds(121));
        drop(stored);

        let stale = Claim {
            worker_id: "worker-2".to_owned(),
            lease_id: claim.lease_id,
        };
        assert!(matches!(
            store
                .renew_claimed("acme", job.id, std::time::Duration::from_secs(120), &stale)
                .await,
            Err(StoreError::LeaseLost)
        ));
    }

    #[tokio::test]
    async fn a_delayed_retry_releases_the_lease_and_is_not_runnable() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("tenant-1"))
            .await
            .expect("create");
        let claimed = claim(&store).await;
        store
            .retry_claimed(
                &job.tenant_id,
                job.id,
                Duration::from_secs(60),
                crate::domain::JobError {
                    code: "transient".to_owned(),
                    message: "retry later".to_owned(),
                },
                &Claim {
                    worker_id: "worker-1".to_owned(),
                    lease_id: claimed.lease_id,
                },
            )
            .await
            .expect("schedule retry");

        assert!(
            store.jobs.lock().await[&job.id]
                .lease_expires_at
                .is_none()
        );
        assert_eq!(
            store
                .requeue_expired()
                .await
                .expect("sweep"),
            0
        );
        assert!(
            store
                .claim_next("worker-2", Duration::from_secs(30))
                .await
                .expect("claim")
                .is_none()
        );
        let ages = store
            .queue_ages()
            .await
            .expect("queue ages");
        assert!(ages.queued_seconds > 0.0);
        assert_eq!(ages.runnable_seconds, 0.0);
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

        let first = claim(&store).await;
        assert_eq!(first.state, JobState::Running);
        assert_eq!(first.attempts, 1);

        let second = claim(&store).await;
        assert_ne!(first.id, second.id);
        assert_eq!(second.state, JobState::Running);

        assert!(
            store
                .claim_next("worker-1", std::time::Duration::from_secs(30),)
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
        claim(&store).await;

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
                    error: Some(crate::domain::JobError {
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
        assert_eq!(cancelled.job.state, JobState::Succeeded);
        assert!(!cancelled.transitioned);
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
        assert_eq!(cancelled.job.state, JobState::Cancelled);
        assert!(cancelled.transitioned);
        assert!(
            store
                .claim_next("worker-1", std::time::Duration::from_secs(30),)
                .await
                .expect("claim")
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_expired_lease_returns_the_job_to_the_queue() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("acme"))
            .await
            .expect("create");

        let claimed = store
            .claim_next("worker-1", std::time::Duration::ZERO)
            .await
            .expect("claim")
            .expect("job");
        assert_eq!(claimed.id, job.id);

        let requeued = store
            .requeue_expired()
            .await
            .expect("requeue");
        assert_eq!(requeued, 1);

        let reclaimed = claim(&store).await;
        assert_eq!(reclaimed.id, job.id);
        assert_eq!(reclaimed.state, JobState::Running);
    }

    #[tokio::test]
    async fn a_stale_lease_cannot_write_the_terminal_state() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("acme"))
            .await
            .expect("create");

        let stale = store
            .claim_next("worker-a", std::time::Duration::ZERO)
            .await
            .expect("claim")
            .expect("job");
        store
            .requeue_expired()
            .await
            .expect("sweep");
        let live = store
            .claim_next("worker-b", std::time::Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("job");
        assert_eq!(live.lease_id, stale.lease_id + 1);

        let rejected = store
            .transition_claimed(
                "acme",
                job.id,
                Transition {
                    state: JobState::Succeeded,
                    outcome: Some("stale".to_owned()),
                    error: None,
                    progress: None,
                },
                &Claim {
                    worker_id: "worker-a".to_owned(),
                    lease_id: stale.lease_id,
                },
            )
            .await;
        assert!(matches!(rejected, Err(StoreError::LeaseLost)));

        let finished = store
            .transition_claimed(
                "acme",
                job.id,
                Transition {
                    state: JobState::Succeeded,
                    outcome: Some("live".to_owned()),
                    error: None,
                    progress: None,
                },
                &Claim {
                    worker_id: "worker-b".to_owned(),
                    lease_id: live.lease_id,
                },
            )
            .await
            .expect("live transition");
        assert_eq!(finished.state, JobState::Succeeded);
        assert_eq!(finished.outcome.as_deref(), Some("live"));
    }

    #[tokio::test]
    async fn a_live_lease_is_not_requeued() {
        let store = InMemoryJobStore::new();
        store
            .create(new_job("acme"))
            .await
            .expect("create");
        claim(&store).await;

        let requeued = store
            .requeue_expired()
            .await
            .expect("sweep");
        assert_eq!(requeued, 0);
    }

    #[tokio::test]
    async fn an_idempotency_key_returns_the_original_job_or_conflicts() {
        let store = InMemoryJobStore::new();
        let mut first = new_job("acme");
        first.idempotency = Some(Idempotency {
            key: "k1".to_owned(),
            request_hash: [1; 32],
        });

        let created = store
            .create(first.clone())
            .await
            .expect("first");
        let replayed = store
            .create(first)
            .await
            .expect("replay");
        assert_eq!(created.id, replayed.id);

        let mut different = new_job("acme");
        different.idempotency = Some(Idempotency {
            key: "k1".to_owned(),
            request_hash: [2; 32],
        });
        assert!(matches!(
            store.create(different).await,
            Err(StoreError::IdempotencyConflict)
        ));

        let mut other = new_job("acme");
        other.subject = Some("user-2".to_owned());
        other.idempotency = Some(Idempotency {
            key: "k1".to_owned(),
            request_hash: [1; 32],
        });
        let other_job = store
            .create(other)
            .await
            .expect("different principal");
        assert_ne!(
            created.id, other_job.id,
            "two principals must not share an idempotency key"
        );
    }

    #[tokio::test]
    async fn retention_removes_only_old_terminal_jobs() {
        let store = InMemoryJobStore::new();
        let old = store
            .create(new_job("acme"))
            .await
            .expect("old");
        claim(&store).await;
        store
            .transition(
                "acme",
                old.id,
                Transition {
                    state: JobState::Succeeded,
                    outcome: Some("done".to_owned()),
                    error: None,
                    progress: None,
                },
            )
            .await
            .expect("succeed");

        {
            let mut jobs = store.jobs.lock().await;
            jobs.get_mut(&old.id)
                .expect("stored job")
                .job
                .updated_at = OffsetDateTime::now_utc() - time::Duration::days(60);
        }

        let live = store
            .create(new_job("acme"))
            .await
            .expect("live");
        let removed = store
            .prune_terminal(Duration::from_secs(30 * 86_400), None)
            .await
            .expect("prune");

        assert_eq!(removed, 1);
        assert!(matches!(
            store.get("acme", old.id).await,
            Err(StoreError::NotFound)
        ));
        assert!(store.get("acme", live.id).await.is_ok());
    }

    #[tokio::test]
    async fn a_terminal_job_is_not_requeued() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job("acme"))
            .await
            .expect("create");
        claim(&store).await;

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

        let requeued = store
            .requeue_expired()
            .await
            .expect("sweep");
        assert_eq!(requeued, 0);
    }
}
