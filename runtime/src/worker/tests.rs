use super::*;
use crate::{
    domain::{ActionIntent, Actor, ApprovalMode, ApprovalRecord, Decision, Job, NewJob, RiskClass},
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
        admitted_scopes: Vec::new(),
        provenance: None,
        idempotency: None,
    }
}

fn config() -> WorkerConfig {
    WorkerConfig {
        id: "worker-test".to_owned(),
        environment: "test".to_owned(),
        timeout: Duration::from_secs(1),
        lease: Duration::from_secs(30),
        max_attempts: 3,
        approval_ttl: Duration::from_secs(86_400),
        approval_types: Default::default(),
        policy_version: "runtime-v1".to_owned(),
        action_scopes: HashMap::new(),
        required_scopes: Vec::new(),
        provenance: None,
    }
}

struct SlowConnector;

#[async_trait]
impl Connector for SlowConnector {
    async fn run(&self, _job: &Job) -> Result<ConnectorOutcome, ConnectorError> {
        tokio::time::sleep(Duration::from_millis(50)).await;
        Ok(ConnectorOutcome::Completed("late".to_owned()))
    }
}

struct PanicConnector;

#[async_trait]
impl Connector for PanicConnector {
    async fn run(&self, _job: &Job) -> Result<ConnectorOutcome, ConnectorError> {
        panic!("connector boom")
    }
}

struct TransientConnector;

#[async_trait]
impl Connector for TransientConnector {
    async fn run(&self, _job: &Job) -> Result<ConnectorOutcome, ConnectorError> {
        Err(ConnectorError::Transient("temporary outage".to_owned()))
    }
}

struct CheckpointConnector;

#[async_trait]
impl Connector for CheckpointConnector {
    async fn run(&self, job: &Job) -> Result<ConnectorOutcome, ConnectorError> {
        if job.checkpoint.is_some() {
            return Ok(ConnectorOutcome::Completed("resumed".to_owned()));
        }
        Ok(ConnectorOutcome::Progress {
            progress: crate::domain::Progress {
                steps_completed: 1,
                steps_total: Some(2),
                current_step: Some("fetch".to_owned()),
            },
            checkpoint: serde_json::json!({"page": 2}),
        })
    }
}

struct NeedsApprovalConnector;

#[async_trait]
impl Connector for NeedsApprovalConnector {
    async fn run(&self, _job: &Job) -> Result<ConnectorOutcome, ConnectorError> {
        Ok(ConnectorOutcome::NeedsApproval(vec![PlannedAction {
            step_id: "job".to_owned(),
            action_index: 0,
            tool_name: "invoice.update".to_owned(),
            arguments: serde_json::json!({"invoice": 1}),
            target: None,
            risk_classes: vec![RiskClass::ArtifactWrite],
        }]))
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
        process_one(&store, &approvals, None, &engine, &evidence, &config())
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

/// Fails every approval read the way an unavailable database does. The job
/// must be requeued, not failed, because the approval may still be valid.
struct UnavailableApprovalStore;

#[async_trait]
impl ApprovalStore for UnavailableApprovalStore {
    async fn create(&self, _: NewApproval) -> Result<ApprovalRecord, ApprovalStoreError> {
        panic!("not used")
    }
    async fn get(&self, _: &str, _: Uuid) -> Result<ApprovalRecord, ApprovalStoreError> {
        panic!("not used")
    }
    async fn decide(
        &self,
        _: &str,
        _: Uuid,
        _: time::OffsetDateTime,
        _: Actor,
        _: Decision,
        _: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        panic!("not used")
    }
    async fn decide_item(
        &self,
        _: &str,
        _: Uuid,
        _: &crate::domain::ActionId,
        _: time::OffsetDateTime,
        _: Actor,
        _: Decision,
        _: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        panic!("not used")
    }
    async fn consume(
        &self,
        _: &str,
        _: Uuid,
        _: time::OffsetDateTime,
        _: &ActionIntent,
        _: u32,
        _: &Claim,
    ) -> Result<crate::domain::ApprovalConsumption, ApprovalStoreError> {
        panic!("not used")
    }
    async fn revoke(
        &self,
        _: &str,
        _: Uuid,
        _: time::OffsetDateTime,
        _: Actor,
        _: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        panic!("not used")
    }
    async fn record_outcome(
        &self,
        _: &str,
        _: Uuid,
        _: &ActionIntent,
        _: u32,
        _: ApprovalEventKind,
        _: Option<String>,
        _: time::OffsetDateTime,
    ) -> Result<crate::domain::ApprovalEvent, ApprovalStoreError> {
        panic!("not used")
    }
    async fn pending(
        &self,
        _: &str,
        _: time::OffsetDateTime,
        _: u32,
    ) -> Result<Vec<crate::domain::ApprovalSummary>, ApprovalStoreError> {
        panic!("not used")
    }
    async fn for_job(&self, _: &str, _: Uuid) -> Result<Vec<ApprovalRecord>, ApprovalStoreError> {
        Err(ApprovalStoreError::Store(sqlx::Error::RowNotFound))
    }
    async fn export(
        &self,
        _: &str,
        _: Option<time::OffsetDateTime>,
        _: Option<Uuid>,
        _: u32,
    ) -> Result<Vec<ApprovalRecord>, ApprovalStoreError> {
        panic!("not used")
    }
}

#[tokio::test]
async fn a_transient_approval_store_failure_requeues_the_job() {
    let store = InMemoryJobStore::new();
    let job = store
        .create(new_job())
        .await
        .expect("job");
    let engine = Engine::new(Arc::new(EchoConnector));
    let evidence = RecordingSink::new();

    assert!(
        process_one(
            &store,
            &UnavailableApprovalStore,
            None,
            &engine,
            &evidence,
            &config(),
        )
        .await
        .expect("processed")
    );

    let retried = store
        .get("acme", job.id)
        .await
        .expect("job");
    assert_eq!(retried.state, JobState::Queued);
    let error = retried.error.expect("error");
    assert_eq!(error.code, "approval_store_unavailable");
    assert_eq!(error.message, "approval store unavailable");
    assert!(
        evidence
            .event_types()
            .contains(&"runtime.job.retry".to_owned())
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
        process_one(&store, &approvals, None, &engine, &evidence, &config())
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
async fn a_denied_manifest_item_is_not_consumed_or_executed() {
    let store = InMemoryJobStore::new();
    let job = store
        .create(new_job())
        .await
        .expect("job");
    let approvals = InMemoryApprovalStore::new();
    let now = time::OffsetDateTime::now_utc();
    let actions = vec![
        ActionIntent::new(
            job.id,
            "job",
            0,
            "invoice.update",
            serde_json::json!({"invoice": 1}),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("first"),
        ActionIntent::new(
            job.id,
            "job",
            1,
            "invoice.update",
            serde_json::json!({"invoice": 2}),
            None,
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now,
        )
        .expect("second"),
    ];
    let record = approvals
        .create(NewApproval {
            job_id: job.id,
            tenant_id: "acme".to_owned(),
            customer_id: None,
            mode: ApprovalMode::Manifest,
            actions: actions.clone(),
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
        .expect("request allow");
    approvals
        .decide_item(
            "acme",
            record.request.id,
            &actions[1].id,
            now,
            Actor {
                sub: "approver-1".to_owned(),
                iss: None,
            },
            Decision::Deny,
            Some("too risky".to_owned()),
        )
        .await
        .expect("item deny");

    let engine = Engine::new(Arc::new(EchoConnector));
    let evidence = RecordingSink::new();
    process_one(&store, &approvals, None, &engine, &evidence, &config())
        .await
        .expect("process");
    let record = approvals
        .get("acme", record.request.id)
        .await
        .expect("outcomes");
    assert_eq!(record.consumptions.len(), 1);
    assert_eq!(record.consumptions[0].action_id, actions[0].id);
    assert_eq!(record.events.len(), 1);
    assert_eq!(record.events[0].action_id.as_ref(), Some(&actions[0].id));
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
            None,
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
async fn a_progress_checkpoint_is_persisted_and_resumed() {
    let store = InMemoryJobStore::new();
    let job = store
        .create(new_job())
        .await
        .expect("create");
    let engine = Engine::new(Arc::new(CheckpointConnector));
    let evidence = RecordingSink::new();
    let approvals = InMemoryApprovalStore::new();

    assert!(
        process_one(&store, &approvals, None, &engine, &evidence, &config())
            .await
            .expect("processed")
    );
    let finished = store
        .get("acme", job.id)
        .await
        .expect("job");
    assert_eq!(finished.state, JobState::Succeeded);
    assert_eq!(finished.progress.steps_completed, 1);
    assert_eq!(finished.checkpoint, Some(serde_json::json!({"page": 2})));
    assert!(
        evidence
            .event_types()
            .contains(&"runtime.job.progress".to_owned())
    );
}

#[tokio::test]
async fn a_checkpoint_without_an_admission_store_fails_closed() {
    let store = InMemoryJobStore::new();
    let job = store
        .create(new_job())
        .await
        .expect("create");
    let engine = Engine::new(Arc::new(NeedsApprovalConnector));
    let evidence = RecordingSink::new();
    let approvals = InMemoryApprovalStore::new();

    assert!(
        process_one(&store, &approvals, None, &engine, &evidence, &config())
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
        Some("approval_park_failed")
    );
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
            None,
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
async fn a_transient_connector_failure_requeues_with_backoff() {
    let store = InMemoryJobStore::new();
    let job = store
        .create(new_job())
        .await
        .expect("create");
    let engine = Engine::new(Arc::new(TransientConnector));
    let evidence = RecordingSink::new();
    let approvals = InMemoryApprovalStore::new();

    assert!(
        process_one(&store, &approvals, None, &engine, &evidence, &config())
            .await
            .expect("processed")
    );
    let queued = store
        .get("acme", job.id)
        .await
        .expect("job");
    assert_eq!(queued.state, JobState::Queued);
    assert_eq!(
        queued
            .error
            .as_ref()
            .map(|error| error.code.as_str()),
        Some("connector_transient")
    );
    assert!(
        evidence
            .event_types()
            .contains(&"runtime.job.retry".to_owned())
    );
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
            None,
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
            .claim_next("dead-worker", std::time::Duration::ZERO)
            .await
            .expect("claim")
            .expect("job");
        store
            .requeue_expired()
            .await
            .expect("requeue");
    }

    let config = WorkerConfig {
        id: "worker-test".to_owned(),
        environment: "test".to_owned(),
        timeout: Duration::from_secs(1),
        lease: Duration::from_secs(30),
        max_attempts: 1,
        approval_ttl: Duration::from_secs(86_400),
        approval_types: Default::default(),
        policy_version: "runtime-v1".to_owned(),
        action_scopes: HashMap::new(),
        required_scopes: Vec::new(),
        provenance: None,
    };
    let engine = Engine::new(Arc::new(EchoConnector));
    let evidence = RecordingSink::new();

    assert!(
        process_one(
            &store,
            &crate::store::InMemoryApprovalStore::new(),
            None,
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
            None,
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

#[tokio::test]
async fn a_long_job_renews_its_lease_while_executing() {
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
        timeout: Duration::from_secs(1),
        lease: Duration::from_millis(30),
        max_attempts: 3,
        approval_ttl: Duration::from_secs(86_400),
        approval_types: Default::default(),
        policy_version: "runtime-v1".to_owned(),
        action_scopes: HashMap::new(),
        required_scopes: Vec::new(),
        provenance: None,
    };

    assert!(
        process_one(
            &store,
            &crate::store::InMemoryApprovalStore::new(),
            None,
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
    assert_eq!(finished.state, JobState::Succeeded);
    assert!(
        store.renewal_count() > 0,
        "a job longer than its lease must renew the claim"
    );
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
        approval_ttl: Duration::from_secs(86_400),
        approval_types: Default::default(),
        policy_version: "runtime-v1".to_owned(),
        action_scopes: HashMap::new(),
        required_scopes: Vec::new(),
        provenance: None,
    };

    assert!(
        process_one(
            &store,
            &crate::store::InMemoryApprovalStore::new(),
            None,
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

struct ManifestConnector;

#[async_trait]
impl Connector for ManifestConnector {
    async fn run(&self, _: &Job) -> Result<ConnectorOutcome, ConnectorError> {
        panic!("an approved job must not use the planning path");
    }

    async fn run_approved(
        &self,
        _: &Job,
        action: &ActionIntent,
    ) -> Result<ConnectorOutcome, ConnectorError> {
        match action.action_index {
            0 => Ok(ConnectorOutcome::Completed("confirmed".to_owned())),
            1 => Err(ConnectorError::Transient("connection lost".to_owned())),
            _ => panic!("later actions must not dispatch after an uncertain result"),
        }
    }
}

#[tokio::test]
async fn manifest_receipts_follow_each_dispatch_and_ambiguity_stops_the_job() {
    let store = InMemoryJobStore::new();
    let approvals = InMemoryApprovalStore::new();
    let job = store
        .create(new_job())
        .await
        .expect("job");
    let now = time::OffsetDateTime::now_utc();
    let actions: Vec<_> = (0..3)
        .map(|i| {
            ActionIntent::new(
                job.id,
                "job",
                i,
                "test.write".to_owned(),
                serde_json::json!({"n": i}),
                None,
                vec![RiskClass::ArtifactWrite],
                "test",
                now,
            )
            .expect("action")
        })
        .collect();
    let record = approvals
        .create(NewApproval {
            job_id: job.id,
            tenant_id: job.tenant_id.clone(),
            customer_id: None,
            mode: ApprovalMode::Manifest,
            actions: actions.clone(),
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
            &job.tenant_id,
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
    let engine = Engine::new(Arc::new(ManifestConnector));
    let evidence = RecordingSink::new();
    process_one(&store, &approvals, None, &engine, &evidence, &config())
        .await
        .expect("process");
    let finished = store
        .get(&job.tenant_id, job.id)
        .await
        .expect("finished");
    assert_eq!(
        finished
            .error
            .expect("uncertainty")
            .code,
        "approval_outcome_unknown"
    );
    let record = approvals
        .get(&job.tenant_id, record.request.id)
        .await
        .expect("approval");
    assert_eq!(record.consumptions.len(), 2);
    assert_eq!(
        record
            .events
            .iter()
            .map(|event| (event.action_id.as_ref(), event.kind))
            .collect::<Vec<_>>(),
        vec![
            (Some(&actions[0].id), ApprovalEventKind::OutcomeSucceeded),
            (Some(&actions[1].id), ApprovalEventKind::OutcomeUnknown),
        ]
    );
}

#[tokio::test]
async fn recovery_reconciles_receipts_before_spending_another_attempt() {
    use time::OffsetDateTime;

    for (receipt, recorded_code, max_attempts, expected_error, expected_consumptions) in [
        (
            Some(ApprovalEventKind::OutcomeFailed),
            Some("connector_failed"),
            3,
            Some("connector_failed"),
            1,
        ),
        (Some(ApprovalEventKind::OutcomeSucceeded), None, 1, None, 1),
        (None, None, 1, Some("approval_outcome_unknown"), 1),
        (
            Some(ApprovalEventKind::OutcomeFailed),
            Some("connector_transient"),
            3,
            Some("approval_outcome_unknown"),
            1,
        ),
        (
            Some(ApprovalEventKind::OutcomeUnknown),
            None,
            3,
            Some("approval_outcome_unknown"),
            1,
        ),
    ] {
        let store = InMemoryJobStore::new();
        let approvals = InMemoryApprovalStore::new();
        let job = store
            .create(new_job())
            .await
            .expect("job");
        let now = OffsetDateTime::now_utc();
        let action = ActionIntent::new(
            job.id,
            "job",
            0,
            "test.write".to_owned(),
            serde_json::json!({}),
            None,
            vec![RiskClass::ArtifactWrite],
            "test",
            now,
        )
        .expect("action");
        let record = approvals
            .create(NewApproval {
                job_id: job.id,
                tenant_id: job.tenant_id.clone(),
                customer_id: None,
                mode: ApprovalMode::Single,
                actions: vec![action.clone()],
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
                &job.tenant_id,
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

        let previous = store
            .claim_next("lost-worker", Duration::from_secs(30))
            .await
            .expect("claim")
            .expect("queued job");
        let claim = Claim {
            worker_id: "lost-worker".to_owned(),
            lease_id: previous.lease_id,
        };
        approvals
            .consume(
                &job.tenant_id,
                record.request.id,
                now,
                &action,
                previous.attempts,
                &claim,
            )
            .await
            .expect("consume");
        if let Some(receipt) = receipt {
            approvals
                .record_outcome(
                    &job.tenant_id,
                    record.request.id,
                    &action,
                    previous.attempts,
                    receipt,
                    recorded_code.map(str::to_owned),
                    now,
                )
                .await
                .expect("persist result");
        }

        // Simulate the state after recovering a lease whose worker left a
        // consumption or receipt but could not write the job's terminal state.
        store
            .transition_claimed(
                &job.tenant_id,
                job.id,
                Transition {
                    state: JobState::Queued,
                    outcome: None,
                    error: None,
                    progress: None,
                },
                &claim,
            )
            .await
            .expect("requeue");

        let engine = Engine::new(Arc::new(EchoConnector));
        let policy = WorkerConfig {
            max_attempts,
            ..config()
        };
        let evidence = RecordingSink::new();
        process_one(&store, &approvals, None, &engine, &evidence, &policy)
            .await
            .expect("recover");
        let finished = store
            .get(&job.tenant_id, job.id)
            .await
            .expect("finished job");
        let expected_state = if expected_error.is_some() {
            JobState::Failed
        } else {
            JobState::Succeeded
        };
        assert_eq!(finished.state, expected_state);
        assert_eq!(
            finished
                .error
                .as_ref()
                .map(|error| error.code.as_str()),
            expected_error
        );
        let record = approvals
            .get(&job.tenant_id, record.request.id)
            .await
            .expect("receipts");
        assert_eq!(record.consumptions.len(), expected_consumptions);
        if receipt.is_none() {
            assert_eq!(record.events[0].kind, ApprovalEventKind::OutcomeUnknown);
        } else {
            assert_eq!(record.events.len(), 1, "the existing receipt is immutable");
            assert!(
                !evidence
                    .event_types()
                    .iter()
                    .any(|event| event == "runtime.job.approval_outcome")
            );
        }
    }
}

#[tokio::test]
async fn queued_jobs_cannot_gain_scopes_from_a_rollout() {
    let store = InMemoryJobStore::new();
    let approvals = InMemoryApprovalStore::new();
    let engine = Engine::new(Arc::new(PanicConnector));
    let evidence = RecordingSink::new();
    let mut job = new_job();
    job.admitted_scopes = vec!["data:read".to_owned()];
    let job = store
        .create(job)
        .await
        .expect("admit before policy changes");

    let config = WorkerConfig {
        required_scopes: vec!["data:write".to_owned()],
        ..config()
    };
    process_one(&store, &approvals, None, &engine, &evidence, &config)
        .await
        .expect("process");
    let terminal = store
        .get(&job.tenant_id, job.id)
        .await
        .expect("job");
    assert_eq!(
        terminal
            .error
            .expect("missing scope")
            .code,
        "approval_scope_changed"
    );
    assert_eq!(evidence.outcomes(), ["failed"]);
}

#[tokio::test]
async fn tagged_jobs_cannot_dispatch_with_a_different_execution_config() {
    let store = InMemoryJobStore::new();
    let approvals = InMemoryApprovalStore::new();
    let engine = Engine::new(Arc::new(PanicConnector));
    let evidence = RecordingSink::new();
    let mut new = new_job();
    let mut provenance = crate::domain::job::Provenance {
        model_id: "executor-v1".to_owned(),
        prompt_revision: "original".to_owned(),
        policy_version: "policy-v1".to_owned(),
    };
    new.provenance = Some(provenance.clone());
    let job = store.create(new).await.unwrap();
    provenance.prompt_revision = "changed".to_owned();
    let config = WorkerConfig {
        provenance: Some(provenance),
        ..config()
    };
    process_one(&store, &approvals, None, &engine, &evidence, &config)
        .await
        .unwrap();
    assert_eq!(
        store
            .get(&job.tenant_id, job.id)
            .await
            .unwrap()
            .error
            .unwrap()
            .code,
        "execution_config_changed"
    );
    assert_eq!(evidence.outcomes(), ["failed"]);
}

#[tokio::test]
async fn a_queued_job_obeys_an_approval_gate_added_after_admission() {
    let store = InMemoryJobStore::new();
    let approvals = InMemoryApprovalStore::new();
    let engine = Engine::new(Arc::new(PanicConnector));
    let evidence = RecordingSink::new();
    let job = store
        .create(new_job())
        .await
        .expect("admit");
    let config = WorkerConfig {
        approval_types: HashSet::from([job.job_type.clone()]),
        ..config()
    };

    process_one(&store, &approvals, None, &engine, &evidence, &config)
        .await
        .expect("process");
    let terminal = store
        .get(&job.tenant_id, job.id)
        .await
        .expect("job");
    assert_eq!(
        terminal
            .error
            .expect("missing approval")
            .code,
        "approval_required"
    );
    assert_eq!(evidence.outcomes(), ["failed"]);
}

#[tokio::test]
async fn newly_required_action_scopes_need_a_new_approval() {
    let store = InMemoryJobStore::new();
    let approvals = InMemoryApprovalStore::new();
    let engine = Engine::new(Arc::new(PanicConnector));
    let evidence = RecordingSink::new();
    let mut new = new_job();
    new.admitted_scopes = vec!["data:read".to_owned(), "data:write".to_owned()];
    let job = store.create(new).await.expect("admit");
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
    .expect("action")
    .with_scopes(vec!["data:read".to_owned()])
    .expect("original requirements");
    let record = approvals
        .create(NewApproval {
            job_id: job.id,
            tenant_id: job.tenant_id.clone(),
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
            &job.tenant_id,
            record.request.id,
            now,
            Actor {
                sub: "approver".to_owned(),
                iss: None,
            },
            Decision::Allow,
            None,
        )
        .await
        .expect("allow");
    let config = WorkerConfig {
        approval_types: HashSet::from([job.job_type.clone()]),
        action_scopes: HashMap::from([(job.job_type.clone(), vec!["data:write".to_owned()])]),
        ..config()
    };

    process_one(&store, &approvals, None, &engine, &evidence, &config)
        .await
        .expect("process");
    let terminal = store
        .get(&job.tenant_id, job.id)
        .await
        .expect("job");
    assert_eq!(
        terminal
            .error
            .expect("outdated approval")
            .code,
        "approval_scope_changed"
    );
    assert!(
        approvals
            .get(&job.tenant_id, record.request.id)
            .await
            .expect("record")
            .consumptions
            .is_empty()
    );
    assert_eq!(evidence.outcomes(), ["failed"]);
}
