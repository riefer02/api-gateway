//! The worker loop. One job at a time per iteration; concurrency is a fleet of
//! replicas until the slice proves it needs per-process fan-out.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use futures_util::FutureExt as _;
use tracing::Instrument as _;
use uuid::Uuid;

use crate::{
    contract::JobEvidence,
    domain::{ActionIntent, Actor, Decision, Job, JobError, JobState, Transition},
    engine::{ConnectorError, ConnectorOutcome, Engine, PlannedAction},
    evidence::EvidenceSink,
    metric_names,
    store::{
        AdmissionStore, ApprovalStore, ApprovalStoreError, Claim, JobStore, ParkSpec, StoreError,
    },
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
    pub approval_ttl: Duration,
    pub policy_version: String,
    pub action_scopes: HashMap<String, Vec<String>>,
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
    admission: Option<&dyn AdmissionStore>,
    engine: &Engine,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
) -> Result<bool, StoreError> {
    let Some(mut job) = store
        .claim_next(&config.id, config.lease)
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

    let mut renewal = tokio::time::interval(renewal_interval(config.lease));
    renewal.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the interval's immediate first tick.
    renewal.tick().await;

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

    let approval_use = match drive_with_renewal(
        store,
        &job,
        &claim,
        config,
        &mut renewal,
        consume_approval(approvals, evidence, config, &job, &claim),
    )
    .await?
    {
        Ok(used) => used,
        Err(ApprovalStoreError::LeaseLost) => {
            tracing::debug!(job_id = %job.id, "claim was lost before approval consumption");
            return Ok(true);
        }
        Err(error) if approval_error_is_transient(&error) => {
            tracing::warn!(job_id = %job.id, "approval store unavailable; retrying the job");
            retry_claimed(
                store,
                evidence,
                config,
                &job,
                &claim,
                "approval_store_unavailable",
                "approval store unavailable",
            )
            .await?;
            return Ok(true);
        }
        Err(error) => {
            tracing::warn!(%error, job_id = %job.id, "approval could not be consumed");
            let code = if matches!(
                error,
                ApprovalStoreError::Approval(crate::domain::ApprovalError::Expired)
            ) {
                "approval_expired"
            } else {
                "approval_not_consumed"
            };
            finish(
                store,
                evidence,
                config,
                &job,
                &claim,
                Transition::failed(code, error.to_string()),
            )
            .await?;
            return Ok(true);
        }
    };

    // Consumption can involve many rows and transactions. Re-assert ownership
    // immediately before the connector runs, so a consumption that outlived
    // the lease cannot execute under a claim another replica already took.
    match store
        .renew_claimed(&job.tenant_id, job.id, config.lease, &claim)
        .await
    {
        Ok(()) => {}
        Err(StoreError::LeaseLost) => {
            tracing::debug!(job_id = %job.id, "claim was lost after approval consumption");
            return Ok(true);
        }
        Err(error) => return Err(error),
    }
    let approved_actions: Vec<ActionIntent> = approval_use
        .iter()
        .map(|used| used.action.clone())
        .collect();

    evidence.emit(&JobEvidence::for_job(
        "runtime.job.started",
        &config.environment,
        &job,
        "started",
    ));

    // A panicking connector must fail one job, not silently kill the worker
    // task for the life of the process. A connector may checkpoint and return
    // `Progress`; the worker persists it and calls the connector again under
    // the same claim, bounded by the job timeout.
    let deadline = started + config.timeout;
    let outcome_won;
    let (succeeded, error_code) = 'execution: loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            outcome_won = finish(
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
            break 'execution (false, Some("timeout".to_owned()));
        }

        let mut execution_future = Box::pin(
            std::panic::AssertUnwindSafe(tokio::time::timeout(
                remaining,
                engine.execute(&job, &approved_actions),
            ))
            .catch_unwind()
            .instrument(crate::observability::job_span(&job)),
        );
        let execution = loop {
            tokio::select! {
                result = &mut execution_future => break result,
                _ = renewal.tick() => {
                    match store
                        .renew_claimed(&job.tenant_id, job.id, config.lease, &claim)
                        .await
                    {
                        Ok(()) => {}
                        Err(StoreError::LeaseLost) => {
                            tracing::debug!(job_id = %job.id, "claim was lost before lease renewal");
                            return Ok(true);
                        }
                        Err(error) => {
                            tracing::warn!(%error, job_id = %job.id, "lease renewal failed");
                            return Err(error);
                        }
                    }
                }
            }
        };
        drop(execution_future);

        match execution {
            Ok(Ok(Ok(ConnectorOutcome::Completed(outcome)))) => {
                outcome_won = finish(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    Transition::succeeded(outcome),
                )
                .await?;
                break 'execution (true, None);
            }
            Ok(Ok(Ok(ConnectorOutcome::Progress {
                progress,
                checkpoint,
            }))) => {
                match store
                    .checkpoint_claimed(&job.tenant_id, job.id, progress, checkpoint, &claim)
                    .await
                {
                    Ok(updated) => {
                        evidence.emit(&JobEvidence::for_progress(&config.environment, &updated));
                        job = updated;
                    }
                    Err(StoreError::LeaseLost) => {
                        tracing::debug!(job_id = %job.id, "claim was lost before a checkpoint");
                        return Ok(true);
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(Ok(Ok(ConnectorOutcome::NeedsApproval(plan)))) => {
                if !approved_actions.is_empty() {
                    outcome_won = finish(
                        store,
                        evidence,
                        config,
                        &job,
                        &claim,
                        Transition::failed(
                            "approval_required_again",
                            "connector asked for approval after an approval was consumed",
                        ),
                    )
                    .await?;
                    break 'execution (false, Some("approval_required_again".to_owned()));
                } else {
                    match park_for_approval(admission, evidence, config, &job, &claim, plan).await {
                        Ok(()) => {
                            metrics::histogram!(metric_names::JOB_DURATION_SECONDS)
                                .record(started.elapsed().as_secs_f64());
                            return Ok(true);
                        }
                        Err(error) => {
                            outcome_won = finish(
                                store,
                                evidence,
                                config,
                                &job,
                                &claim,
                                Transition::failed("approval_park_failed", error),
                            )
                            .await?;
                            break 'execution (false, Some("approval_park_failed".to_owned()));
                        }
                    }
                }
            }
            Ok(Ok(Err(ConnectorError::Transient(error)))) => {
                let message = error.to_string();
                outcome_won = retry_claimed(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    "connector_transient",
                    &message,
                )
                .await?;
                break 'execution (false, Some("connector_transient".to_owned()));
            }
            Ok(Ok(Err(ConnectorError::Failed(error)))) => {
                outcome_won = finish(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    Transition::failed("connector_failed", error.to_string()),
                )
                .await?;
                break 'execution (false, Some("connector_failed".to_owned()));
            }
            Ok(Err(_)) => {
                outcome_won = finish(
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
                break 'execution (false, Some("timeout".to_owned()));
            }
            Err(_) => {
                outcome_won = finish(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    Transition::failed("connector_panic", "connector panicked"),
                )
                .await?;
                break 'execution (false, Some("connector_panic".to_owned()));
            }
        }
    };

    for used in &approval_use {
        if !outcome_won {
            break;
        }
        record_outcome(
            approvals,
            evidence,
            config,
            &job,
            used,
            succeeded,
            error_code.clone(),
        )
        .await;
    }

    metrics::histogram!(metric_names::JOB_DURATION_SECONDS).record(started.elapsed().as_secs_f64());
    Ok(true)
}

struct ApprovalUse {
    approval_id: Uuid,
    action: crate::domain::ActionIntent,
    attempt: u32,
}

/// Consumes an admission-gated job's approval before the connector runs. Jobs
/// without an approval record are not gated and pass through.
async fn consume_approval(
    approvals: &dyn ApprovalStore,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
) -> Result<Vec<ApprovalUse>, ApprovalStoreError> {
    let records = approvals
        .for_job(&job.tenant_id, job.id)
        .await?;
    if records.is_empty() {
        return Ok(Vec::new());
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

    let mut used = Vec::new();
    for item in &record.items {
        let denied = record
            .item_decisions
            .iter()
            .any(|decision| {
                decision.action_id == item.action.id && decision.decision == Decision::Deny
            });
        if denied {
            continue;
        }
        let consumption = approvals
            .consume(
                &job.tenant_id,
                record.request.id,
                time::OffsetDateTime::now_utc(),
                &item.action,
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
            &item.action,
            consumption.attempt,
        ));
        metrics::counter!(metric_names::APPROVALS_CONSUMED_TOTAL).increment(1);
        used.push(ApprovalUse {
            approval_id: consumption.approval_id,
            action: item.action.clone(),
            attempt: consumption.attempt,
        });
    }

    if used.is_empty() {
        return Err(ApprovalStoreError::Approval(
            crate::domain::ApprovalError::NotApproved,
        ));
    }

    Ok(used)
}

async fn park_for_approval(
    admission: Option<&dyn AdmissionStore>,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
    plan: Vec<PlannedAction>,
) -> Result<(), String> {
    let admission = admission.ok_or_else(|| "approval admission is not configured".to_owned())?;
    if plan.is_empty() {
        return Err("connector requested approval without an action".to_owned());
    }
    let now = time::OffsetDateTime::now_utc();
    let scopes = config
        .action_scopes
        .get(&job.job_type)
        .cloned()
        .unwrap_or_default();
    let mut actions = Vec::with_capacity(plan.len());
    for planned in plan {
        let action = ActionIntent::new(
            job.id,
            planned.step_id,
            planned.action_index,
            planned.tool_name,
            planned.arguments,
            planned.target,
            planned.risk_classes,
            config.policy_version.clone(),
            now,
        )
        .and_then(|action| action.with_scopes(scopes.clone()))
        .map_err(|error| format!("invalid approval plan: {error}"))?;
        actions.push(action);
    }
    let subject = job
        .subject
        .clone()
        .ok_or_else(|| "job has no subject for approval".to_owned())?;
    let spec = ParkSpec {
        requested_by: Actor {
            sub: subject,
            iss: job
                .actor
                .as_ref()
                .and_then(|actor| actor.iss.clone()),
        },
        expires_at: now
            + time::Duration::seconds(crate::config::duration_seconds(config.approval_ttl)),
    };
    let (_parked, record) = admission
        .park_for_approval(job, claim, actions, spec)
        .await
        .map_err(|error| error.to_string())?;

    for item in &record.items {
        evidence.emit(&JobEvidence::for_approval(
            "runtime.job.approval_requested",
            &config.environment,
            job,
            "requested",
            job.actor.clone(),
            record.request.id,
            &item.action,
            0,
        ));
    }
    metrics::counter!(metric_names::APPROVALS_REQUESTED_TOTAL).increment(record.items.len() as u64);

    Ok(())
}

fn retry_delay(attempts: u32) -> Duration {
    let base = 1_u64 << attempts.min(5);
    // Spread retries so a connector outage does not produce a synchronized
    // thundering herd across every worker.
    let jitter = fastrand::u64(0..=base / 2);
    Duration::from_secs(base + jitter)
}

/// An approval-store outage is infrastructure, not a policy decision. It must
/// requeue the job rather than permanently failing an already-approved action.
fn approval_error_is_transient(error: &ApprovalStoreError) -> bool {
    matches!(error, ApprovalStoreError::Store(_))
}

/// Drives `future` while renewing the claim. If the lease is lost the future
/// is dropped and `LeaseLost` is returned, so the connector cannot keep running
/// under a claim another replica now owns.
async fn drive_with_renewal<T>(
    store: &dyn JobStore,
    job: &Job,
    claim: &Claim,
    config: &WorkerConfig,
    renewal: &mut tokio::time::Interval,
    future: impl std::future::Future<Output = T>,
) -> Result<T, StoreError> {
    let mut future = Box::pin(future);
    loop {
        tokio::select! {
            value = &mut future => return Ok(value),
            _ = renewal.tick() => {
                store
                    .renew_claimed(&job.tenant_id, job.id, config.lease, claim)
                    .await?;
            }
        }
    }
}

/// Returns a claimed job to the queue with a bounded backoff. A lost claim is
/// silent: another worker owns the outcome.
async fn retry_claimed(
    store: &dyn JobStore,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
    code: &str,
    message: &str,
) -> Result<bool, StoreError> {
    let retried = match store
        .retry_claimed(
            &job.tenant_id,
            job.id,
            retry_delay(job.attempts),
            JobError {
                code: code.to_owned(),
                message: message.to_owned(),
            },
            claim,
        )
        .await
    {
        Ok(retried) => retried,
        Err(StoreError::LeaseLost) => return Ok(false),
        Err(error) => return Err(error),
    };
    evidence.emit(&JobEvidence::for_job(
        "runtime.job.retry",
        &config.environment,
        &retried,
        "retrying",
    ));
    metrics::counter!(metric_names::JOBS_RETRIED_TOTAL).increment(1);
    Ok(true)
}

async fn record_outcome(
    approvals: &dyn ApprovalStore,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    used: &ApprovalUse,
    succeeded: bool,
    error_code: Option<String>,
) {
    let outcome = if succeeded { "succeeded" } else { "failed" };
    for attempt in 0..3 {
        match approvals
            .record_outcome(
                &job.tenant_id,
                used.approval_id,
                &used.action,
                used.attempt,
                succeeded,
                error_code.clone(),
                time::OffsetDateTime::now_utc(),
            )
            .await
        {
            Ok(_) => {
                evidence.emit(&JobEvidence::for_approval(
                    "runtime.job.approval_outcome",
                    &config.environment,
                    job,
                    outcome,
                    job.actor.clone(),
                    used.approval_id,
                    &used.action,
                    used.attempt,
                ));
                metrics::counter!(metric_names::APPROVALS_OUTCOME_TOTAL, "outcome" => outcome)
                    .increment(1);
                return;
            }
            Err(error) if attempt < 2 => {
                tracing::warn!(%error, job_id = %job.id, "approval outcome will be retried");
                tokio::time::sleep(Duration::from_millis(100 * (attempt as u64 + 1))).await;
            }
            Err(error) => {
                metrics::counter!(metric_names::APPROVAL_OUTCOME_FAILURES_TOTAL).increment(1);
                tracing::error!(%error, job_id = %job.id, "approval outcome could not be recorded");
                return;
            }
        }
    }
}

async fn finish(
    store: &dyn JobStore,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
    transition: Transition,
) -> Result<bool, StoreError> {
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
            return Ok(false);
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

    Ok(true)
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

/// The renewal cadence uses milliseconds, not whole seconds, so a sub-second
/// lease in a test or a specialized deployment is not silently truncated.
fn renewal_interval(lease: Duration) -> Duration {
    (lease / 3).max(Duration::from_millis(1))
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
    approval_retention: Option<Duration>,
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

        match store
            .prune_terminal(retention, approval_retention)
            .await
        {
            Ok(0) => {}
            Ok(removed) => {
                metrics::counter!(metric_names::JOBS_PRUNED_TOTAL).increment(removed);
                tracing::info!(removed, "pruned terminal jobs");
            }
            Err(error) => tracing::warn!(%error, "job retention failed"),
        }
    }
}

/// Fails jobs whose approval expired without a decision. The event and the
/// job transition are one transaction in the store; this loop only emits the
/// exported evidence and metrics.
pub async fn run_approval_expiry(
    admission: Arc<dyn AdmissionStore>,
    evidence: Arc<dyn EvidenceSink>,
    environment: String,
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

        for _ in 0..10 {
            match admission
                .expire_overdue(time::OffsetDateTime::now_utc(), 100)
                .await
            {
                Ok(batch) if batch.is_empty() => break,
                Ok(batch) => {
                    let count = batch.len();
                    for (record, job) in batch {
                        if let Some(item) = record.items.first() {
                            evidence.emit(&JobEvidence::for_approval(
                                "runtime.job.approval_expired",
                                &environment,
                                &job,
                                "expired",
                                None,
                                record.request.id,
                                &item.action,
                                0,
                            ));
                        }
                    }
                    metrics::counter!(metric_names::APPROVALS_EXPIRED_TOTAL)
                        .increment(count as u64);
                    tracing::info!(count, "expired awaiting approvals");
                    if count < 100 {
                        break;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "approval expiry sweep failed");
                    break;
                }
            }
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

        match store.requeue_expired().await {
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
    admission: Option<Arc<dyn AdmissionStore>>,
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
            admission.as_deref(),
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
    admission: Option<Arc<dyn AdmissionStore>>,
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
            admission.clone(),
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
mod tests;
