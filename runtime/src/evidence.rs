//! The runtime half of the evidence contract.
//!
//! The envelope is `schemas/evidence-event.v1.json`; this module emits the
//! fields the runtime owns. It carries identifiers only: never input, tool
//! arguments, results, or tokens.

use serde::Serialize;
use time::OffsetDateTime;

use crate::job::Job;

#[derive(Debug, Serialize)]
pub struct Service {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct JobEvidence {
    pub schema_version: u8,
    pub event_id: String,
    pub occurred_at: OffsetDateTime,
    pub service: Service,
    pub environment: String,
    pub tenant_id: String,
    pub event_type: String,
    pub job_id: String,
    pub outcome: String,
    pub detail: serde_json::Value,
}

impl JobEvidence {
    pub fn for_job(event_type: &str, environment: &str, job: &Job, outcome: &str) -> Self {
        Self {
            schema_version: 1,
            event_id: format!("runtime-job-{}", job.id),
            occurred_at: OffsetDateTime::now_utc(),
            service: Service {
                name: "api-runtime".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            environment: environment.to_owned(),
            tenant_id: job.tenant_id.clone(),
            event_type: event_type.to_owned(),
            job_id: job.id.to_string(),
            outcome: outcome.to_owned(),
            detail: serde_json::json!({
                "parent_request_id": job.parent_request_id,
                "customer_id": job.customer_id,
            }),
        }
    }

    /// One JSON line on the evidence target. A serialization failure is logged
    /// rather than panicking inside a worker.
    pub fn emit(&self) {
        match serde_json::to_string(self) {
            Ok(line) => tracing::info!(target: "runtime.evidence", evidence = %line),
            Err(error) => tracing::warn!(%error, "could not serialize evidence"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::{Actor, JobState, Progress};
    use uuid::Uuid;

    fn job() -> Job {
        Job {
            id: Uuid::nil(),
            job_type: "report.generate".to_owned(),
            state: JobState::Succeeded,
            tenant_id: "acme".to_owned(),
            customer_id: Some("customer-1".to_owned()),
            subject: Some("user-1".to_owned()),
            actor: Some(Actor {
                sub: "runtime".to_owned(),
                iss: None,
            }),
            parent_request_id: Some("req-1".to_owned()),
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            progress: Progress::default(),
            outcome: Some("ok".to_owned()),
            error: None,
            input: serde_json::json!({"secret_marker": "do-not-export"}),
        }
    }

    #[test]
    fn evidence_carries_identifiers_and_never_the_input() {
        let evidence = JobEvidence::for_job("runtime.job.succeeded", "test", &job(), "succeeded");
        let line = serde_json::to_string(&evidence).expect("serialize");

        assert!(line.contains("runtime.job.succeeded"));
        assert!(line.contains("req-1"));
        assert!(line.contains("customer-1"));
        assert!(
            !line.contains("do-not-export"),
            "job input must never reach evidence"
        );
    }
}
