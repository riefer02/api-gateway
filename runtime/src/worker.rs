//! The worker loop. One job at a time per iteration; concurrency is a fleet of
//! replicas until the slice proves it needs per-process fan-out.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use futures_util::FutureExt as _;
use tracing::Instrument as _;

use crate::{
    contract::JobEvidence,
    domain::{Decision, Job, JobState, Transition},
    engine::Engine,
    evidence::EvidenceSink,
    metric_names,
    store::{ApprovalStore, ApprovalStoreError, Claim, JobStore, StoreError},
};

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    /// The worker instance that holds the lease.
    pub id: String,
    pub environment: String,
    /// Kept below the lease: a hung connector fails before another worker can
    /// claim the same job.
    pub timeout: Duration,
    pub lease: Duration,
    pub max_attempts: u32,
}

/// A monotonic liveness signal. A long job is bounded by `job_timeout`, which
/// must stay below `RUNTIME_WORKER_STALE_MS`.
#[derive(Clone)]
pub struct Heartbeat(Arc<Mutex<Instant>>);

impl Heartbeat {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    pub fn touch(&self) {
        let mut at = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *at = Instant::now();
    }

    pub fn age(&self) -> Duration {
        let at = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        at.elapsed()
    }

    #[cfg(test)]
    pub fn with_age(age: Duration) -> Self {
        let at = Instant::now()
            .checked_sub(age)
            .unwrap_or_else(Instant::now);
        Self(Arc::new(Mutex::new(at)))
    }
}

impl Default for Heartbeat {
    fn default() -> Self {
        Self::new()
    }
}

/// Claims and executes one job. Returns `false` when the queue is empty.
pub async fn process_one(
    store: &dyn JobStore,
    approvals: &dyn ApprovalStore,
    engine: &Engine,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
) -> Result<bool, StoreError> {
    let lease_expires_at = lease_deadline(config.lease);
    let Some(job) = store
        .claim_next(&config.id, lease_expires_at)
        .await?
    else {
        return Ok(false);
    };

    let claim = Claim {
        worker_id: config.id.clone(),
        lease_id: job.lease_id,
    };
    let started = std::time::Instant::now();
    metrics::counter!(metric_names::JOBS_CLAIMED_TOTAL).increment(1);

    if job.attempts > config.max_attempts {
        finish(
            store,
            evidence,
            config,
            &job,
            &claim,
            Transition::failed(
                "max_attempts",
                format!(
                    "job exceeded {} attempts without reaching a terminal state",
                    config.max_attempts
                ),
            ),
        )
        .await?;

        metrics::histogram!(metric_names::JOB_DURATION_SECONDS)
            .record(started.elapsed().as_secs_f64());
        return Ok(true);
    }

    match consume_approval(approvals, evidence, config, &job, &claim).await {
        Ok(()) => {}
        Err(ApprovalStoreError::LeaseLost) => {
            tracing::debug!(job_id = %job.id, "claim was lost before approval consumption");
            return Ok(true);
        }
        Err(error) => {
            tracing::warn!(%error, job_id = %job.id, "approval could not be consumed");
            finish(
                store,
                evidence,
                config,
                &job,
                &claim,
                Transition::failed("approval_not_consumed", error.to_string()),
            )
            .await?;
            return Ok(true);
        }
    }

    evidence.emit(&JobEvidence::for_job(
        "runtime.job.started",
        &config.environment,
        &job,
        "started",
    ));

    // A panicking connector must fail one job, not silently kill the worker
    // task for the life of the process.
    let execution =
        std::panic::AssertUnwindSafe(tokio::time::timeout(config.timeout, engine.execute(&job)))
            .catch_unwind()
            .instrument(crate::observability::job_span(&job))
            .await;

    match execution {
        Ok(Ok(Ok(outcome))) => {
            finish(
                store,
                evidence,
                config,
                &job,
                &claim,
                Transition::succeeded(outcome),
            )
            .await?;
        }
        Ok(Ok(Err(error))) => {
            finish(
                store,
                evidence,
                config,
                &job,
                &claim,
                Transition::failed("connector_failed", error.to_string()),
            )
            .await?;
        }
        Ok(Err(_)) => {
            finish(
                store,
                evidence,
                config,
                &job,
                &claim,
                Transition::failed(
                    "timeout",
                    format!("job exceeded {} ms", config.timeout.as_millis()),
                ),
            )
            .await?;
        }
        Err(_) => {
            finish(
                store,
                evidence,
                config,
                &job,
                &claim,
                Transition::failed("connector_panic", "connector panicked"),
            )
            .await?;
        }
    }

    metrics::histogram!(metric_names::JOB_DURATION_SECONDS).record(started.elapsed().as_secs_f64());
    Ok(true)
}

/// Consumes an admission-gated job's approval before the connector runs. Jobs
/// without an approval record are not gated and pass through.
async fn consume_approval(
    approvals: &dyn ApprovalStore,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
) -> Result<(), ApprovalStoreError> {
    let records = approvals
        .for_job(&job.tenant_id, job.id)
        .await?;
    if records.is_empty() {
        return Ok(());
    }

    let record = records
        .into_iter()
        .find(|record| {
            record
                .decision
                .as_ref()
                .is_some_and(|decision| decision.decision == Decision::Allow)
        })
        .ok_or(ApprovalStoreError::Approval(
            crate::domain::ApprovalError::NotApproved,
        ))?;
    let action = record
        .items
        .first()
        .ok_or(ApprovalStoreError::Corrupt("empty approval"))?
        .action
        .clone();

    let consumption = approvals
        .consume(
            &job.tenant_id,
            record.request.id,
            time::OffsetDateTime::now_utc(),
            &action,
            job.attempts,
            claim,
        )
        .await?;

    evidence.emit(&JobEvidence::for_approval(
        "runtime.job.approval_consumed",
        &config.environment,
        job,
        "consumed",
        job.actor.clone(),
        consumption.approval_id,
        &action,
        consumption.attempt,
    ));
    metrics::counter!(metric_names::APPROVALS_CONSUMED_TOTAL).increment(1);

    Ok(())
}

async fn finish(
    store: &dyn JobStore,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
    transition: Transition,
) -> Result<(), StoreError> {
    let outcome = if transition.state == JobState::Succeeded {
        "succeeded"
    } else {
        "failed"
    };
    let failure_code = transition
        .error
        .as_ref()
        .map(|error| error.code.clone());
    let finished = match store
        .transition_claimed(&job.tenant_id, job.id, clip_transition(transition), claim)
        .await
    {
        Ok(job) => job,
        Err(StoreError::LeaseLost) => {
            // Cancellation or a sweep (or another replica) won. The other
            // writer owns the outcome; this attempt must stay silent.
            metrics::counter!(metric_names::LEASES_LOST_TOTAL).increment(1);
            tracing::debug!(job_id = %job.id, "claim was lost before the terminal write");
            return Ok(());
        }
        Err(error) => return Err(error),
    };

    if let Some(code) = failure_code {
        metrics::counter!(metric_names::JOBS_FAILED_TOTAL, "code" => code).increment(1);
    } else if outcome == "succeeded" {
        metrics::counter!(metric_names::JOBS_SUCCEEDED_TOTAL).increment(1);
    }

    evidence.emit(&JobEvidence::for_job(
        &format!("runtime.job.{outcome}"),
        &config.environment,
        &finished,
        outcome,
    ));

    Ok(())
}

/// The database checks constrain these fields. Clipping here keeps arbitrary
/// connector text from turning a terminal write into a retry loop.
fn clip_transition(mut transition: Transition) -> Transition {
    if let Some(outcome) = &transition.outcome {
        transition.outcome = Some(clip(outcome, 128));
    }
    if let Some(error) = &mut transition.error {
        error.code = clip(&error.code, 128);
        error.message = clip(&error.message, 1024);
    }
    transition
}

fn clip(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// The lease deadline uses milliseconds, not whole seconds, so a sub-second
/// lease in a test or a specialized deployment is not silently truncated.
fn lease_deadline(lease: Duration) -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
        + time::Duration::milliseconds(i64::try_from(lease.as_millis()).unwrap_or(i64::MAX))
}

/// Jitter the idle sleep so a fleet of workers does not poll in lockstep.
fn idle_sleep(idle: Duration) -> Duration {
    if idle.is_zero() {
        return idle;
    }

    idle + Duration::from_millis(fastrand::u64(0..=250))
}

/// Deletes terminal jobs on a timer. `retention` is the age of the oldest job
/// that survives; `0` disables pruning.
pub async fn run_retention(
    store: Arc<dyn JobStore>,
    retention: Duration,
    interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if retention.is_zero() {
        return;
    }

    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = ticker.tick() => {}
        }

        match store.prune_terminal(retention).await {
            Ok(0) => {}
            Ok(removed) => {
                metrics::counter!(metric_names::JOBS_PRUNED_TOTAL).increment(removed);
                tracing::info!(removed, "pruned terminal jobs");
            }
            Err(error) => tracing::warn!(%error, "job retention failed"),
        }
    }
}

/// Returns abandoned leases to the queue on a timer, independent of whether
/// this process ever sees an empty queue.
pub async fn run_lease_sweep(
    store: Arc<dyn JobStore>,
    interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = ticker.tick() => {}
        }

        match store
            .requeue_expired(time::OffsetDateTime::now_utc())
            .await
        {
            Ok(0) => {}
            Ok(requeued) => {
                metrics::counter!(metric_names::LEASES_REQUEUED_TOTAL).increment(requeued);
                tracing::warn!(requeued, "requeued jobs with expired leases");
            }
            Err(error) => tracing::warn!(%error, "lease sweep failed"),
        }
    }
}

/// Runs until the process is stopped. A failed iteration is logged and the
/// loop continues; a poisoned queue must not kill the worker.
#[allow(clippy::too_many_arguments)]
pub async fn run_forever(
    store: Arc<dyn JobStore>,
    approvals: Arc<dyn ApprovalStore>,
    engine: Arc<Engine>,
    evidence: Arc<dyn EvidenceSink>,
    config: Arc<WorkerConfig>,
    idle: Duration,
    heartbeat: Heartbeat,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            return;
        }

        heartbeat.touch();

        match process_one(
            store.as_ref(),
            approvals.as_ref(),
            engine.as_ref(),
            evidence.as_ref(),
            config.as_ref(),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(idle_sleep(idle)) => {}
                }
            }
            Err(error) => {
                tracing::warn!(%error, "worker iteration failed");
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(idle_sleep(idle)) => {}
                }
            }
        }
    }
}

/// Restarts a worker that exits without a shutdown. Connector panics are caught
/// inside `process_one`; this covers a panic in the store or evidence path, and
/// a task that returns for any other reason.
#[allow(clippy::too_many_arguments)]
pub async fn supervise(
    store: Arc<dyn JobStore>,
    approvals: Arc<dyn ApprovalStore>,
    engine: Arc<Engine>,
    evidence: Arc<dyn EvidenceSink>,
    config: Arc<WorkerConfig>,
    idle: Duration,
    heartbeat: Heartbeat,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            return;
        }

        let mut handle = tokio::spawn(run_forever(
            Arc::clone(&store),
            Arc::clone(&approvals),
            Arc::clone(&engine),
            Arc::clone(&evidence),
            Arc::clone(&config),
            idle,
            heartbeat.clone(),
            shutdown.clone(),
        ));

        let result = tokio::select! {
            _ = shutdown.changed() => None,
            result = &mut handle => Some(result),
        };

        match result {
            None => {
                // The worker has the same shutdown signal; let it finish the
                // in-flight iteration before the supervisor returns.
                let _ = handle.await;
                return;
            }
            Some(result) => {
                if *shutdown.borrow() {
                    return;
                }

                tracing::error!(?result, "worker task ended unexpectedly; restarting");

                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{ActionIntent, Actor, ApprovalMode, Decision, Job, NewJob, RiskClass},
        engine::{Connector, ConnectorError, EchoConnector, UnconfiguredConnector},
        evidence::RecordingSink,
        store::{InMemoryApprovalStore, NewApproval, memory::InMemoryJobStore},
    };
    use async_trait::async_trait;

    fn new_job() -> NewJob {
        NewJob {
            job_type: "report.generate".to_owned(),
            input: serde_json::json!({}),
            tenant_id: "acme".to_owned(),
            customer_id: None,
            subject: Some("user-1".to_owned()),
            actor: None,
            parent_request_id: Some("req-1".to_owned()),
            parent_trace_id: None,
            parent_span_id: None,
            parent_trace_flags: None,
            idempotency: None,
        }
    }

    #[test]
    fn lease_deadlines_keep_sub_second_precision() {
        let before = time::OffsetDateTime::now_utc();
        let deadline = lease_deadline(Duration::from_millis(1_500));
        let delta = deadline - before;

        assert!(delta >= time::Duration::milliseconds(1_499));
        assert!(delta <= time::Duration::milliseconds(2_000));
    }

    fn config() -> WorkerConfig {
        WorkerConfig {
            id: "worker-test".to_owned(),
            environment: "test".to_owned(),
            timeout: Duration::from_secs(1),
            lease: Duration::from_secs(30),
            max_attempts: 3,
        }
    }

    struct SlowConnector;

    #[async_trait]
    impl Connector for SlowConnector {
        async fn run(&self, _job: &Job) -> Result<String, ConnectorError> {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok("late".to_owned())
        }
    }

    struct PanicConnector;

    #[async_trait]
    impl Connector for PanicConnector {
        async fn run(&self, _job: &Job) -> Result<String, ConnectorError> {
            panic!("connector boom")
        }
    }

    #[tokio::test]
    async fn an_approved_job_consumes_its_approval_before_running() {
        let store = InMemoryJobStore::new();
        let approvals = InMemoryApprovalStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("job");
        let now = time::OffsetDateTime::now_utc();
        let action = ActionIntent::new(
            job.id,
            "job",
            0,
            job.job_type.clone(),
            job.input.clone(),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("action");
        let record = approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: "acme".to_owned(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![action],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now,
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("approval");
        approvals
            .decide(
                "acme",
                record.request.id,
                now,
                Actor {
                    sub: "approver-1".to_owned(),
                    iss: None,
                },
                Decision::Allow,
                None,
            )
            .await
            .expect("allow");

        let engine = Engine::new(Arc::new(EchoConnector));
        let evidence = RecordingSink::new();

        assert!(
            process_one(&store, &approvals, &engine, &evidence, &config())
                .await
                .expect("processed")
        );
        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(
            finished.state,
            JobState::Succeeded,
            "job error: {:?}",
            finished.error
        );
        assert_eq!(
            approvals
                .get("acme", record.request.id)
                .await
                .expect("approval")
                .consumptions
                .len(),
            1
        );
        assert!(
            evidence
                .event_types()
                .contains(&"runtime.job.approval_consumed".to_owned())
        );
    }

    #[tokio::test]
    async fn an_unapproved_job_does_not_reach_the_connector() {
        let store = InMemoryJobStore::new();
        let approvals = InMemoryApprovalStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("job");
        let now = time::OffsetDateTime::now_utc();
        let action = ActionIntent::new(
            job.id,
            "job",
            0,
            job.job_type.clone(),
            job.input.clone(),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("action");
        approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: "acme".to_owned(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![action],
                requested_by: Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                created_at: now,
                expires_at: now + time::Duration::hours(1),
            })
            .await
            .expect("approval");

        let engine = Engine::new(Arc::new(EchoConnector));
        let evidence = RecordingSink::new();
        assert!(
            process_one(&store, &approvals, &engine, &evidence, &config())
                .await
                .expect("processed")
        );

        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Failed);
        assert_eq!(
            finished
                .error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("approval_not_consumed")
        );
        assert!(
            !evidence
                .event_types()
                .contains(&"runtime.job.started".to_owned())
        );
    }

    #[tokio::test]
    async fn an_empty_queue_is_not_an_error() {
        let store = InMemoryJobStore::new();
        let engine = Engine::new(Arc::new(EchoConnector));
        let evidence = RecordingSink::new();

        assert!(
            !process_one(
                &store,
                &crate::store::InMemoryApprovalStore::new(),
                &engine,
                &evidence,
                &config()
            )
            .await
            .expect("idle")
        );
        assert_eq!(evidence.len(), 0);
    }

    #[tokio::test]
    async fn a_connector_success_marks_the_job_succeeded_and_emits_evidence() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("create");
        let engine = Engine::new(Arc::new(EchoConnector));
        let evidence = RecordingSink::new();

        assert!(
            process_one(
                &store,
                &crate::store::InMemoryApprovalStore::new(),
                &engine,
                &evidence,
                &config()
            )
            .await
            .expect("processed")
        );

        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Succeeded, "{:?}", finished.error);
        assert_eq!(
            evidence.event_types(),
            ["runtime.job.started", "runtime.job.succeeded"]
        );
        assert_eq!(evidence.outcomes(), ["started", "succeeded"]);
    }

    #[tokio::test]
    async fn a_connector_failure_marks_the_job_failed_and_emits_evidence() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("create");
        let engine = Engine::new(Arc::new(UnconfiguredConnector));
        let evidence = RecordingSink::new();

        assert!(
            process_one(
                &store,
                &crate::store::InMemoryApprovalStore::new(),
                &engine,
                &evidence,
                &config()
            )
            .await
            .expect("processed")
        );

        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Failed);
        assert_eq!(finished.error.expect("error").code, "connector_failed");
        assert_eq!(
            evidence.event_types(),
            ["runtime.job.started", "runtime.job.failed"]
        );
    }

    #[tokio::test]
    async fn a_job_over_the_attempt_cap_fails_without_executing() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("create");

        // Two abandoned attempts: claim and requeue each time.
        for _ in 0..2 {
            store
                .claim_next(
                    "dead-worker",
                    time::OffsetDateTime::now_utc() - time::Duration::seconds(1),
                )
                .await
                .expect("claim")
                .expect("job");
            store
                .requeue_expired(time::OffsetDateTime::now_utc())
                .await
                .expect("requeue");
        }

        let config = WorkerConfig {
            id: "worker-test".to_owned(),
            environment: "test".to_owned(),
            timeout: Duration::from_secs(1),
            lease: Duration::from_secs(30),
            max_attempts: 1,
        };
        let engine = Engine::new(Arc::new(EchoConnector));
        let evidence = RecordingSink::new();

        assert!(
            process_one(
                &store,
                &crate::store::InMemoryApprovalStore::new(),
                &engine,
                &evidence,
                &config
            )
            .await
            .expect("processed")
        );

        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Failed);
        assert_eq!(finished.error.expect("error").code, "max_attempts");
        assert_eq!(finished.attempts, 3);
        assert_eq!(evidence.outcomes(), ["failed"]);
    }

    #[tokio::test]
    async fn a_panicking_connector_fails_the_job_and_not_the_worker() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("create");
        let engine = Engine::new(Arc::new(PanicConnector));
        let evidence = RecordingSink::new();

        assert!(
            process_one(
                &store,
                &crate::store::InMemoryApprovalStore::new(),
                &engine,
                &evidence,
                &config()
            )
            .await
            .expect("processed")
        );

        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Failed);
        assert_eq!(finished.error.expect("error").code, "connector_panic");
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_connector_times_out_and_fails_the_job() {
        let store = InMemoryJobStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("create");
        let engine = Engine::new(Arc::new(SlowConnector));
        let evidence = RecordingSink::new();
        let config = WorkerConfig {
            id: "worker-test".to_owned(),
            environment: "test".to_owned(),
            timeout: Duration::from_millis(1),
            lease: Duration::from_secs(30),
            max_attempts: 3,
        };

        assert!(
            process_one(
                &store,
                &crate::store::InMemoryApprovalStore::new(),
                &engine,
                &evidence,
                &config
            )
            .await
            .expect("processed")
        );

        let finished = store
            .get("acme", job.id)
            .await
            .expect("job");
        assert_eq!(finished.state, JobState::Failed);
        assert_eq!(finished.error.expect("error").code, "timeout");
    }
}
