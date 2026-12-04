//! The worker loop. One job at a time per iteration; concurrency is a fleet of
//! replicas until the slice proves it needs per-process fan-out.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use futures_util::FutureExt as _;
use tracing::Instrument as _;
use uuid::Uuid;

use crate::{
    contract::JobEvidence,
    domain::{
        ActionId, ActionIntent, Actor, ApprovalEventKind, Decision, Job, JobError, JobState,
        Transition, approval::permits_scopes,
    },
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
    pub approval_types: HashSet<String>,
    pub policy_version: String,
    pub action_scopes: HashMap<String, Vec<String>>,
    pub required_scopes: Vec<String>,
    pub provenance: Option<crate::domain::job::Provenance>,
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

    let attempts_exhausted = job.attempts > config.max_attempts;
    let work = match drive_with_renewal(
        store,
        &job,
        &claim,
        config,
        &mut renewal,
        approved_actions(approvals, &job),
    )
    .await
    {
        Ok(Ok(work)) => work,
        Ok(Err(_)) if attempts_exhausted => ApprovedWork::Ungated,
        Ok(Err(error)) => {
            handle_approval_error(store, evidence, config, &job, &claim, error).await?;
            return Ok(true);
        }
        Err(StoreError::LeaseLost) => return Ok(true),
        Err(error) => return Err(error),
    };

    let (mut pending, mut terminal) = match work {
        ApprovedWork::Ungated => (None, None),
        ApprovedWork::Pending(actions) => (Some(actions), None),
        ApprovedWork::Terminal(transition) => (None, Some(transition)),
    };

    // Receipts and unmatched consumptions describe work from a previous
    // attempt. Reconcile them even when no further dispatch is permitted.
    if !engine.approved_replay_safe()
        && let Some(actions) = &mut pending
        && let Some((used, previous)) = actions.iter_mut().find_map(|used| {
            used.previous_unconfirmed
                .map(|attempt| (used, attempt))
        })
    {
        // A legacy transient failure and an unknown outcome already occupy
        // the receipt slot. Keep that history and send the job to review.
        if !previous.has_receipt {
            used.attempt = previous.attempt;
            record_outcome(
                approvals,
                evidence,
                config,
                &job,
                used,
                ApprovalEventKind::OutcomeUnknown,
                None,
            )
            .await?;
        }
        terminal = Some(uncertain_approval());
    }

    if let Some(transition) = terminal.or_else(|| {
        attempts_exhausted.then(|| {
            Transition::failed(
                "max_attempts",
                format!(
                    "job exceeded {} attempts without reaching a terminal state",
                    config.max_attempts
                ),
            )
        })
    }) {
        finish(store, evidence, config, &job, &claim, transition).await?;
        metrics::histogram!(metric_names::JOB_DURATION_SECONDS)
            .record(started.elapsed().as_secs_f64());
        return Ok(true);
    }

    if job.provenance.is_some() && job.provenance != config.provenance {
        finish(
            store,
            evidence,
            config,
            &job,
            &claim,
            Transition::failed(
                "execution_config_changed",
                "the worker configuration differs from admission",
            ),
        )
        .await?;
        return Ok(true);
    }

    if pending.is_none()
        && config
            .approval_types
            .contains(&job.job_type)
    {
        finish(
            store,
            evidence,
            config,
            &job,
            &claim,
            Transition::failed(
                "approval_required",
                "the current policy requires an approval for this job type",
            ),
        )
        .await?;
        return Ok(true);
    }

    let action_requirements = config
        .action_scopes
        .get(&job.job_type)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let ceiling = job
        .admitted_scopes
        .as_deref()
        .unwrap_or_default();
    if !permits_scopes(ceiling, &config.required_scopes)
        || !permits_scopes(ceiling, action_requirements)
        || pending.as_ref().is_some_and(|actions| {
            actions.iter().any(|used| {
                !permits_scopes(ceiling, &used.action.scopes)
                    || !permits_scopes(&used.action.scopes, action_requirements)
            })
        })
    {
        finish(
            store, evidence, config, &job, &claim,
            Transition::failed(
                "approval_scope_changed",
                "current or approved scopes exceed the job's admission grant or require a new approval",
            ),
        ).await?;
        return Ok(true);
    }

    let gated = pending.is_some();
    let allow_progress = pending
        .as_ref()
        .is_none_or(|actions| actions.len() == 1)
        && (!gated || engine.approved_replay_safe());
    let mut active: Option<ApprovalUse> = None;

    // Reassert ownership after loading the approval state.
    match store
        .renew_claimed(&job.tenant_id, job.id, config.lease, &claim)
        .await
    {
        Ok(()) => {}
        Err(StoreError::LeaseLost) => {
            tracing::debug!(job_id = %job.id, "claim was lost before execution");
            return Ok(true);
        }
        Err(error) => return Err(error),
    }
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
    loop {
        if active.is_none()
            && let Some(pending) = &mut pending
        {
            let Some(action) = pending.pop_front() else {
                return Err(StoreError::Store(sqlx::Error::Protocol(
                    "approved job has no pending action".to_owned(),
                )));
            };
            let consumption = drive_with_renewal(
                store,
                &job,
                &claim,
                config,
                &mut renewal,
                approvals.consume(
                    &job.tenant_id,
                    action.approval_id,
                    time::OffsetDateTime::now_utc(),
                    &action.action,
                    action.attempt,
                    &claim,
                ),
            )
            .await?;
            if let Err(error) = consumption {
                handle_approval_error(store, evidence, config, &job, &claim, error).await?;
                return Ok(true);
            }
            evidence.emit(&JobEvidence::for_approval(
                "runtime.job.approval_consumed",
                &config.environment,
                &job,
                "consumed",
                job.actor.clone(),
                action.approval_id,
                &action.action,
                action.attempt,
            ));
            metrics::counter!(metric_names::APPROVALS_CONSUMED_TOTAL).increment(1);
            match store
                .renew_claimed(&job.tenant_id, job.id, config.lease, &claim)
                .await
            {
                Ok(()) => {}
                Err(StoreError::LeaseLost) => return Ok(true),
                Err(error) => return Err(error),
            }
            active = Some(action);
        }

        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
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
            break;
        }

        let execution = match drive_with_renewal(
            store,
            &job,
            &claim,
            config,
            &mut renewal,
            execute_connector(
                engine,
                &job,
                active.as_ref().map(|used| &used.action),
                remaining,
            )
            .instrument(crate::observability::job_span(&job)),
        )
        .await
        {
            Ok(execution) => execution,
            Err(StoreError::LeaseLost) => return Ok(true),
            Err(error) => return Err(error),
        };

        if let Some(used) = &active
            && !engine.approved_replay_safe()
            && !matches!(
                &execution,
                ConnectorExecution::Outcome(ConnectorOutcome::Completed(_))
                    | ConnectorExecution::Error(ConnectorError::Failed(_))
            )
        {
            record_outcome(
                approvals,
                evidence,
                config,
                &job,
                used,
                ApprovalEventKind::OutcomeUnknown,
                None,
            )
            .await?;
            finish(store, evidence, config, &job, &claim, uncertain_approval()).await?;
            break;
        }

        match execution {
            ConnectorExecution::Outcome(ConnectorOutcome::Completed(outcome)) => {
                if let Some(used) = active.take() {
                    record_outcome(
                        approvals,
                        evidence,
                        config,
                        &job,
                        &used,
                        ApprovalEventKind::OutcomeSucceeded,
                        None,
                    )
                    .await?;
                    if pending
                        .as_ref()
                        .is_some_and(|actions| !actions.is_empty())
                    {
                        continue;
                    }
                }
                finish(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    Transition::succeeded(outcome),
                )
                .await?;
                break;
            }
            ConnectorExecution::Outcome(ConnectorOutcome::Progress {
                progress,
                checkpoint,
            }) => {
                if !allow_progress {
                    finish(
                        store,
                        evidence,
                        config,
                        &job,
                        &claim,
                        Transition::failed(
                            "approval_checkpoint_unsupported",
                            "manifest actions must complete individually",
                        ),
                    )
                    .await?;
                    break;
                }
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
            ConnectorExecution::Outcome(ConnectorOutcome::NeedsApproval(plan)) => {
                if gated {
                    finish(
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
                    break;
                } else {
                    match park_for_approval(
                        admission,
                        evidence,
                        config,
                        &job,
                        &claim,
                        plan,
                        action_requirements,
                    )
                    .await
                    {
                        Ok(()) => {
                            metrics::histogram!(metric_names::JOB_DURATION_SECONDS)
                                .record(started.elapsed().as_secs_f64());
                            return Ok(true);
                        }
                        Err(error) => {
                            finish(
                                store,
                                evidence,
                                config,
                                &job,
                                &claim,
                                Transition::failed("approval_park_failed", error),
                            )
                            .await?;
                            break;
                        }
                    }
                }
            }
            ConnectorExecution::Error(ConnectorError::Transient(error)) => {
                let message = error.to_string();
                retry_claimed(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    "connector_transient",
                    &message,
                )
                .await?;
                break;
            }
            ConnectorExecution::Error(ConnectorError::Failed(error)) => {
                if let Some(used) = active.take() {
                    record_outcome(
                        approvals,
                        evidence,
                        config,
                        &job,
                        &used,
                        ApprovalEventKind::OutcomeFailed,
                        Some("connector_failed".to_owned()),
                    )
                    .await?;
                }
                finish(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    Transition::failed("connector_failed", error.to_string()),
                )
                .await?;
                break;
            }
            ConnectorExecution::TimedOut => {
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
                break;
            }
            ConnectorExecution::Panicked => {
                finish(
                    store,
                    evidence,
                    config,
                    &job,
                    &claim,
                    Transition::failed("connector_panic", "connector panicked"),
                )
                .await?;
                break;
            }
        }
    }

    metrics::histogram!(metric_names::JOB_DURATION_SECONDS).record(started.elapsed().as_secs_f64());
    Ok(true)
}

enum ConnectorExecution {
    Outcome(ConnectorOutcome),
    Error(ConnectorError),
    TimedOut,
    Panicked,
}

fn execute_connector(
    engine: &Engine,
    job: &Job,
    action: Option<&ActionIntent>,
    remaining: Duration,
) -> impl std::future::Future<Output = ConnectorExecution> {
    std::panic::AssertUnwindSafe(tokio::time::timeout(remaining, engine.execute(job, action)))
        .catch_unwind()
        .map(|execution| match execution {
            Ok(Ok(Ok(outcome))) => ConnectorExecution::Outcome(outcome),
            Ok(Ok(Err(error))) => ConnectorExecution::Error(error),
            Ok(Err(_)) => ConnectorExecution::TimedOut,
            Err(_) => ConnectorExecution::Panicked,
        })
}

enum ApprovedWork {
    Ungated,
    Pending(VecDeque<ApprovalUse>),
    Terminal(Transition),
}

struct ApprovalUse {
    approval_id: Uuid,
    action: ActionIntent,
    attempt: u32,
    previous_unconfirmed: Option<UnconfirmedAttempt>,
}

#[derive(Clone, Copy)]
struct UnconfirmedAttempt {
    attempt: u32,
    has_receipt: bool,
}

fn uncertain_approval() -> Transition {
    Transition::failed(
        "approval_outcome_unknown",
        "approved action has no confirmed result and requires reconciliation",
    )
}

async fn approved_actions(
    approvals: &dyn ApprovalStore,
    job: &Job,
) -> Result<ApprovedWork, ApprovalStoreError> {
    let records = approvals
        .for_job(&job.tenant_id, job.id)
        .await?;
    if records.is_empty() {
        return Ok(ApprovedWork::Ungated);
    }

    let record = records
        .into_iter()
        .rev()
        .find(|record| {
            record
                .decision
                .as_ref()
                .is_some_and(|decision| decision.decision == Decision::Allow)
        })
        .ok_or(crate::domain::ApprovalError::NotApproved)?;

    let denied: HashSet<_> = record
        .item_decisions
        .iter()
        .filter(|decision| decision.decision == Decision::Deny)
        .map(|decision| &decision.action_id)
        .collect();
    let mut confirmed: HashMap<&ActionId, ApprovalEventKind> = HashMap::new();
    let mut receipts = HashSet::new();
    for event in &record.events {
        let (Some(id), Some(attempt)) = (event.action_id.as_ref(), event.attempt) else {
            continue;
        };
        if event.kind.is_outcome() {
            receipts.insert((id, attempt));
        }
        match event.kind {
            ApprovalEventKind::OutcomeSucceeded => {
                confirmed.insert(id, event.kind);
            }
            ApprovalEventKind::OutcomeFailed
                if event.error_code.as_deref() == Some("connector_failed") =>
            {
                confirmed
                    .entry(id)
                    .or_insert(event.kind);
            }
            _ => {}
        }
    }
    let mut last_attempt: HashMap<&ActionId, u32> = HashMap::new();
    for consumption in &record.consumptions {
        let latest = last_attempt
            .entry(&consumption.action_id)
            .or_default();
        *latest = (*latest).max(consumption.attempt);
    }

    let mut pending = VecDeque::new();
    let mut approved = false;
    for item in record.items {
        let id = &item.action.id;
        if denied.contains(id) {
            continue;
        }
        approved = true;
        match confirmed.get(id) {
            Some(ApprovalEventKind::OutcomeSucceeded) => continue,
            Some(ApprovalEventKind::OutcomeFailed) => {
                return Ok(ApprovedWork::Terminal(Transition::failed(
                    "connector_failed",
                    "the connector previously rejected the approved action",
                )));
            }
            _ => {}
        }
        // Without a definitive result, any prior consumption can have reached
        // the target. The latest unconfirmed attempt identifies the receipt slot.
        let previous_unconfirmed = last_attempt
            .get(id)
            .map(|&attempt| UnconfirmedAttempt {
                attempt,
                has_receipt: receipts.contains(&(id, attempt)),
            });
        pending.push_back(ApprovalUse {
            approval_id: record.request.id,
            action: item.action,
            attempt: job.attempts,
            previous_unconfirmed,
        });
    }
    if !approved {
        return Err(crate::domain::ApprovalError::NotApproved.into());
    }

    if pending.is_empty() {
        return Ok(ApprovedWork::Terminal(Transition::succeeded(
            "approved actions completed".to_owned(),
        )));
    }

    Ok(ApprovedWork::Pending(pending))
}

async fn handle_approval_error(
    store: &dyn JobStore,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
    error: ApprovalStoreError,
) -> Result<(), StoreError> {
    match error {
        ApprovalStoreError::LeaseLost => {
            tracing::debug!(job_id = %job.id, "claim was lost before approval consumption");
        }
        ApprovalStoreError::Store(_) => {
            tracing::warn!(job_id = %job.id, "approval store unavailable; retrying the job");
            retry_claimed(
                store,
                evidence,
                config,
                job,
                claim,
                "approval_store_unavailable",
                "approval store unavailable",
            )
            .await?;
        }
        error => {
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
                job,
                claim,
                Transition::failed(code, error.to_string()),
            )
            .await?;
        }
    }
    Ok(())
}

async fn park_for_approval(
    admission: Option<&dyn AdmissionStore>,
    evidence: &dyn EvidenceSink,
    config: &WorkerConfig,
    job: &Job,
    claim: &Claim,
    plan: Vec<PlannedAction>,
    action_requirements: &[String],
) -> Result<(), String> {
    let admission = admission.ok_or_else(|| "approval admission is not configured".to_owned())?;
    if plan.is_empty() {
        return Err("connector requested approval without an action".to_owned());
    }
    let now = time::OffsetDateTime::now_utc();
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
        .and_then(|action| action.with_scopes(action_requirements.to_vec()))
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
    tokio::pin!(future);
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
    kind: ApprovalEventKind,
    error_code: Option<String>,
) -> Result<(), StoreError> {
    let mut attempt = 0;
    loop {
        match approvals
            .record_outcome(
                &job.tenant_id,
                used.approval_id,
                &used.action,
                used.attempt,
                kind,
                error_code.clone(),
                time::OffsetDateTime::now_utc(),
            )
            .await
        {
            Ok(event) => {
                let outcome = match event.kind {
                    ApprovalEventKind::OutcomeSucceeded => "succeeded",
                    ApprovalEventKind::OutcomeFailed => "failed",
                    ApprovalEventKind::OutcomeUnknown => "unknown",
                    _ => {
                        return Err(StoreError::Store(sqlx::Error::Protocol(
                            "invalid action receipt".to_owned(),
                        )));
                    }
                };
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
                return Ok(());
            }
            Err(error) if attempt < 2 => {
                tracing::warn!(%error, job_id = %job.id, "approval outcome will be retried");
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100 * attempt)).await;
            }
            Err(error) => {
                metrics::counter!(metric_names::APPROVAL_OUTCOME_FAILURES_TOTAL).increment(1);
                tracing::error!(%error, job_id = %job.id, "approval outcome could not be recorded");
                return Err(StoreError::Store(sqlx::Error::Protocol(
                    "could not persist approved action receipt".to_owned(),
                )));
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

    let mut delay = Duration::ZERO;
    loop {
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }

        delay = interval;
        match store
            .prune_terminal(retention, approval_retention)
            .await
        {
            Ok(0) => {}
            Ok(removed) => {
                metrics::counter!(metric_names::JOBS_PRUNED_TOTAL).increment(removed);
                tracing::info!(removed, "pruned terminal jobs");
                if removed == crate::store::RETENTION_BATCH {
                    delay = interval.min(Duration::from_secs(5));
                }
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

        match store.queue_ages().await {
            Ok(ages) => {
                metrics::gauge!(metric_names::OLDEST_QUEUED_SECONDS)
                    .set(ages.queued_seconds.max(0.0));
                metrics::gauge!(metric_names::OLDEST_RUNNABLE_SECONDS)
                    .set(ages.runnable_seconds.max(0.0));
            }
            Err(error) => tracing::warn!(%error, "could not read oldest queued job"),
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
