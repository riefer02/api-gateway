//! The runtime's wire contract.
//!
//! The source of truth is `schemas/` (OpenAPI and JSON Schema). These types
//! are the runtime's projection of that contract; the tests below check the
//! evidence envelope's required fields against the checked-in schema so the
//! two cannot drift silently.
//!
//! There is deliberately no shared Rust crate across the gateway and runtime:
//! the schema is the contract, and each service owns its projection of it.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{ActionIntent, Actor, Job, JobError, JobState, Progress};

/// `CreateJob` in `schemas/job-api.v1.yaml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateJob {
    #[serde(rename = "type")]
    pub job_type: String,
    pub input: serde_json::Value,
    #[serde(default)]
    pub customer_id: Option<String>,
}

/// The `Job` response shape. `input` is never part of it.
#[derive(Debug, Serialize)]
pub struct JobView {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub job_type: String,
    pub state: JobState,
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<crate::domain::job::Provenance>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub progress: Progress,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JobError>,
}

impl From<&Job> for JobView {
    fn from(job: &Job) -> Self {
        Self {
            id: job.id,
            job_type: job.job_type.clone(),
            state: job.state,
            tenant_id: job.tenant_id.clone(),
            customer_id: job.customer_id.clone(),
            subject: job.subject.clone(),
            actor: job.actor.clone(),
            parent_request_id: job.parent_request_id.clone(),
            provenance: job.provenance.clone(),
            created_at: job.created_at,
            updated_at: job.updated_at,
            progress: job.progress.clone(),
            outcome: job.outcome.clone(),
            error: job.error.clone(),
        }
    }
}

impl From<Job> for JobView {
    fn from(job: Job) -> Self {
        Self::from(&job)
    }
}

/// The error envelope shared by every failure.
#[derive(Debug, Serialize)]
pub struct ErrorView {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct Service {
    pub name: String,
    pub version: String,
}

/// The runtime half of `schemas/evidence-event.v1.json`.
#[derive(Debug, Serialize)]
pub struct JobEvidence {
    pub schema_version: u8,
    pub event_id: String,
    pub occurred_at: OffsetDateTime,
    pub service: Service,
    pub environment: String,
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    pub event_type: String,
    pub job_id: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<crate::domain::job::Provenance>,
    pub detail: serde_json::Value,
}

/// Postgres stores `timestamptz` at microsecond precision. Emit the same so a
/// runtime event and a gateway row order consistently.
fn now_micros() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    OffsetDateTime::from_unix_timestamp_nanos(now.unix_timestamp_nanos() / 1_000 * 1_000)
        .unwrap_or(now)
}

impl JobEvidence {
    pub fn for_job(event_type: &str, environment: &str, job: &Job, outcome: &str) -> Self {
        Self::event(
            event_type,
            environment,
            job,
            outcome,
            job.actor.clone(),
            evidence_detail(job),
        )
    }

    /// A connector checkpoint event. It carries only bounded progress fields,
    /// never the opaque checkpoint payload.
    pub fn for_progress(environment: &str, job: &Job) -> Self {
        Self::event(
            "runtime.job.progress",
            environment,
            job,
            "progress",
            job.actor.clone(),
            serde_json::json!({
                "customer_id": job.customer_id,
                "steps_completed": job.progress.steps_completed,
                "steps_total": job.progress.steps_total,
                "current_step": job.progress.current_step,
            }),
        )
    }

    /// An approval event. The action payload never enters evidence; the detail
    /// carries the identifiers and the payload hash an auditor needs to join.
    #[allow(clippy::too_many_arguments)]
    pub fn for_approval(
        event_type: &str,
        environment: &str,
        job: &Job,
        outcome: &str,
        actor: Option<Actor>,
        approval_id: Uuid,
        action: &ActionIntent,
        attempt: u32,
    ) -> Self {
        Self::event(
            event_type,
            environment,
            job,
            outcome,
            actor,
            serde_json::json!({
                "customer_id": job.customer_id,
                "approval_id": approval_id.to_string(),
                "action_id": action.id.as_str(),
                "step_id": action.step_id,
                "tool_name": action.tool_name,
                "payload_hash": hex_hash(&action.payload_hash),
                "attempt": attempt,
            }),
        )
    }

    fn event(
        event_type: &str,
        environment: &str,
        job: &Job,
        outcome: &str,
        actor: Option<Actor>,
        detail: serde_json::Value,
    ) -> Self {
        Self {
            schema_version: 1,
            // A retry emits the same event type again; the id must be unique
            // per emission, not per (job, type).
            event_id: Uuid::new_v4().to_string(),
            occurred_at: now_micros(),
            service: Service {
                name: "api-runtime".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            environment: environment.to_owned(),
            tenant_id: job.tenant_id.clone(),
            subject: job.subject.clone(),
            actor,
            request_id: job.parent_request_id.clone(),
            trace_id: job.parent_trace_id.clone(),
            span_id: job.parent_span_id.clone(),
            event_type: event_type.to_owned(),
            job_id: job.id.to_string(),
            outcome: outcome.to_owned(),
            provenance: job.provenance.clone(),
            detail,
        }
    }
}

fn hex_hash(hash: &[u8; 32]) -> String {
    let mut rendered = String::with_capacity(64);
    for byte in hash {
        let _ = std::fmt::Write::write_fmt(&mut rendered, format_args!("{byte:02x}"));
    }
    rendered
}

/// Identifiers and classification only. The error message can carry connector
/// text, so only its code is evidence; the code is bounded and documented.
fn evidence_detail(job: &Job) -> serde_json::Value {
    let mut detail = serde_json::json!({ "customer_id": job.customer_id });

    if let Some(error) = &job.error
        && let Some(object) = detail.as_object_mut()
    {
        object.insert(
            "error_code".to_owned(),
            serde_json::Value::String(error.code.clone()),
        );
    }

    detail
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ActionIntent, Actor, JobState, Progress, RiskClass};
    use uuid::Uuid;

    fn job() -> Job {
        Job {
            id: Uuid::nil(),
            job_type: "report.generate".to_owned(),
            state: JobState::Succeeded,
            tenant_id: "acme".to_owned(),
            customer_id: Some("customer-1".to_owned()),
            subject: Some("user-1".to_owned()),
            admitted_scopes: Some(vec!["private:scope".to_owned()]),
            provenance: None,
            actor: Some(Actor {
                sub: "runtime".to_owned(),
                iss: None,
            }),
            parent_request_id: Some("req-1".to_owned()),
            parent_trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
            parent_span_id: Some("00f067aa0ba902b7".to_owned()),
            parent_trace_flags: Some(1),
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            progress: Progress::default(),
            outcome: Some("ok".to_owned()),
            error: None,
            input: serde_json::json!({"secret_marker": "do-not-export"}),
            attempts: 1,
            lease_id: 1,
            checkpoint: None,
        }
    }

    #[test]
    fn the_job_view_is_the_contract_and_never_the_input() {
        let value = serde_json::to_value(JobView::from(&job())).expect("json");
        let object = value.as_object().expect("object");

        for key in [
            "id",
            "type",
            "state",
            "tenant_id",
            "created_at",
            "updated_at",
            "progress",
        ] {
            assert!(object.contains_key(key), "missing `{key}`");
        }

        assert!(!object.contains_key("input"), "input must not be returned");
        assert!(!object.contains_key("admitted_scopes"));
        assert_eq!(value["state"], "succeeded");
        assert_eq!(value["parent_request_id"], "req-1");
    }

    #[test]
    fn the_evidence_has_every_required_envelope_field() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../schemas/evidence-event.v1.json"))
                .expect("evidence schema");
        let required = schema["required"]
            .as_array()
            .expect("required fields");

        let evidence = JobEvidence::for_job("runtime.job.succeeded", "test", &job(), "succeeded");
        assert_eq!(
            evidence.occurred_at.nanosecond() % 1_000,
            0,
            "timestamps match Postgres microsecond precision"
        );
        let value = serde_json::to_value(&evidence).expect("json");
        let object = value.as_object().expect("object");

        for key in required {
            let key = key.as_str().expect("field name");
            assert!(
                object.contains_key(key),
                "missing required evidence field `{key}`"
            );
        }

        assert_eq!(value["job_id"], Uuid::nil().to_string());
        assert_eq!(value["request_id"], "req-1");
        assert_eq!(value["outcome"], "succeeded");
        assert_eq!(value["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(value["span_id"], "00f067aa0ba902b7");
        assert!(
            Uuid::parse_str(
                value["event_id"]
                    .as_str()
                    .expect("event_id")
            )
            .is_ok(),
            "every emission must have a unique UUID"
        );
        assert!(
            !value
                .to_string()
                .contains("do-not-export"),
            "job input must never reach evidence"
        );
    }

    #[test]
    fn a_failed_event_carries_the_bounded_error_code() {
        let mut job = job();
        job.state = JobState::Failed;
        job.outcome = None;
        job.error = Some(JobError {
            code: "connector_failed".to_owned(),
            message: "upstream said something private".to_owned(),
        });

        let evidence = JobEvidence::for_job("runtime.job.failed", "test", &job, "failed");
        assert_eq!(evidence.detail["error_code"], "connector_failed");
        assert!(
            !evidence
                .detail
                .to_string()
                .contains("private"),
            "the free-text message is not evidence"
        );
    }

    #[test]
    fn an_approval_event_carries_ids_and_hashes_but_not_arguments() {
        let action = ActionIntent::new(
            Uuid::nil(),
            "reconcile",
            0,
            "invoice.update",
            serde_json::json!({"secret_marker": "do-not-export"}),
            Some("invoice:1".to_owned()),
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            OffsetDateTime::UNIX_EPOCH,
        )
        .expect("action");
        let evidence = JobEvidence::for_approval(
            "runtime.job.approval_granted",
            "test",
            &job(),
            "granted",
            Some(Actor {
                sub: "approver-1".to_owned(),
                iss: Some("https://issuer.test".to_owned()),
            }),
            Uuid::nil(),
            &action,
            1,
        );
        let value = serde_json::to_value(&evidence).expect("json");

        assert_eq!(value["outcome"], "granted");
        assert_eq!(value["detail"]["action_id"], action.id.as_str());
        assert_eq!(value["detail"]["tool_name"], "invoice.update");
        assert_eq!(value["detail"]["attempt"], 1);
        assert_eq!(value["actor"]["sub"], "approver-1");
        assert!(
            !value
                .to_string()
                .contains("do-not-export"),
            "approval evidence must not carry action arguments"
        );
    }

    #[test]
    fn every_job_state_serializes_to_the_documented_vocabulary() {
        let states = [
            (JobState::Queued, "queued"),
            (JobState::Running, "running"),
            (JobState::Succeeded, "succeeded"),
            (JobState::Failed, "failed"),
            (JobState::Cancelled, "cancelled"),
            (JobState::Expired, "expired"),
        ];

        for (state, expected) in states {
            assert_eq!(serde_json::to_value(state).expect("json"), expected);
        }
    }
}
