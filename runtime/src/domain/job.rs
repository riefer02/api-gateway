//! The job model and its state machine.
//!
//! The transition table is the only place that decides which states may follow
//! which. Stores call it rather than encoding transitions in SQL, so a second
//! store cannot invent a different state machine.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// The states in `schemas/job-api.v1.yaml`. `Queued` and `Running` are
/// non-terminal; the rest are terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    /// A human decision is required before the action may run.
    AwaitingApproval,
    Succeeded,
    Failed,
    Cancelled,
    /// Reserved for a queue-age policy; v1 does not emit it.
    Expired,
}

impl JobState {
    /// The exact string the database stores. Spelled out rather than derived
    /// so a serde change cannot silently alter the persisted vocabulary.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "awaiting_approval" => Some(Self::AwaitingApproval),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Expired
        )
    }

    /// The complete transition table. Cancellation and expiry may happen while
    /// queued or running; completion and failure only from running. A terminal
    /// state never moves. `running -> queued` is the lease-expiry retry: the
    /// store, not a caller, returns an abandoned job to the queue.
    pub fn can_transition(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Queued, Self::Running)
                | (Self::Queued, Self::Cancelled)
                | (Self::Queued, Self::Expired)
                | (Self::Running, Self::Succeeded)
                | (Self::Running, Self::Failed)
                | (Self::Running, Self::Cancelled)
                | (Self::Running, Self::Expired)
                | (Self::Running, Self::Queued)
                | (Self::AwaitingApproval, Self::Queued)
                | (Self::AwaitingApproval, Self::Failed)
                | (Self::AwaitingApproval, Self::Cancelled)
                | (Self::AwaitingApproval, Self::Expired)
        )
    }
}

/// The `type` grammar used by the API, admission policy, and connector map.
pub fn job_type_is_valid(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
        && value.chars().count() <= 128
}

/// The delegation chain from the token. Identifiers only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
}

/// A cursor a connector can checkpoint and resume from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    #[serde(default)]
    pub steps_completed: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps_total: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_step: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobError {
    pub code: String,
    pub message: String,
}

/// Identifiers declared by the runtime deployment for one execution configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub model_id: String,
    pub prompt_revision: String,
    pub policy_version: String,
}

/// One durable job. `input` is job-specific and never serialized into a
/// response or an evidence event; everything else is identifiers or state.
#[derive(Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub job_type: String,
    pub state: JobState,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Verified token scopes at admission. None identifies a legacy job.
    #[serde(skip)]
    pub admitted_scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_request_id: Option<String>,
    /// W3C trace context from the admission request. Internal.
    #[serde(skip)]
    pub parent_trace_id: Option<String>,
    /// W3C span context from the admission request. Internal.
    #[serde(skip)]
    pub parent_span_id: Option<String>,
    /// W3C trace flags, including the gateway's sampling decision.
    #[serde(skip)]
    pub parent_trace_flags: Option<u8>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    #[serde(default)]
    pub progress: Progress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JobError>,
    #[serde(skip_serializing)]
    pub input: serde_json::Value,
    /// Claims so far. Internal: never part of the API response.
    #[serde(skip)]
    pub attempts: u32,
    /// Fencing token for the current claim. Internal.
    #[serde(skip)]
    pub lease_id: i64,
    /// Opaque connector checkpoint. Internal: never part of the API response,
    /// but durable so a retry resumes instead of repeating completed steps.
    #[serde(skip)]
    pub checkpoint: Option<serde_json::Value>,
}

/// A caller-chosen replay key and the hash of the admission request it binds.
/// The key is scoped to `(tenant, subject)`. A replay with the same hash
/// returns the original job; a different hash is a conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Idempotency {
    pub key: String,
    pub request_hash: [u8; 32],
}

/// The fields a caller supplies to start a job. The runtime, not the caller,
/// mints the id and owns the timestamps and state.
#[derive(Clone)]
pub struct NewJob {
    pub job_type: String,
    pub input: serde_json::Value,
    pub tenant_id: String,
    pub customer_id: Option<String>,
    pub subject: Option<String>,
    pub actor: Option<Actor>,
    pub parent_request_id: Option<String>,
    pub parent_trace_id: Option<String>,
    pub parent_span_id: Option<String>,
    pub parent_trace_flags: Option<u8>,
    pub admitted_scopes: Vec<String>,
    pub provenance: Option<Provenance>,
    pub idempotency: Option<Idempotency>,
}

/// Job input is not a secret, but it is payload. A log line must not turn it
/// into one: `Debug` never prints it.
impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("id", &self.id)
            .field("job_type", &self.job_type)
            .field("state", &self.state)
            .field("tenant_id", &self.tenant_id)
            .field("customer_id", &self.customer_id)
            .field("subject", &self.subject)
            .field("actor", &self.actor)
            .field("parent_request_id", &self.parent_request_id)
            .field("parent_trace_id", &self.parent_trace_id)
            .field("parent_span_id", &self.parent_span_id)
            .field("parent_trace_flags", &self.parent_trace_flags)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("progress", &self.progress)
            .field("outcome", &self.outcome)
            .field("error", &self.error)
            .field("attempts", &self.attempts)
            .field("lease_id", &self.lease_id)
            .field("input", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for NewJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewJob")
            .field("job_type", &self.job_type)
            .field("tenant_id", &self.tenant_id)
            .field("customer_id", &self.customer_id)
            .field("subject", &self.subject)
            .field("actor", &self.actor)
            .field("parent_request_id", &self.parent_request_id)
            .field("parent_trace_id", &self.parent_trace_id)
            .field("parent_span_id", &self.parent_span_id)
            .field("parent_trace_flags", &self.parent_trace_flags)
            .field("idempotency", &self.idempotency)
            .field("input", &"<redacted>")
            .finish()
    }
}

/// A request to move a job. `None` leaves the existing value in place, which
/// lets a worker report progress without restating the outcome.
#[derive(Clone, Debug)]
pub struct Transition {
    pub state: JobState,
    pub outcome: Option<String>,
    pub error: Option<JobError>,
    pub progress: Option<Progress>,
}

impl Transition {
    pub fn succeeded(outcome: impl Into<String>) -> Self {
        Self {
            state: JobState::Succeeded,
            outcome: Some(outcome.into()),
            error: None,
            progress: None,
        }
    }

    pub fn failed(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            state: JobState::Failed,
            outcome: None,
            error: Some(JobError {
                code: code.into(),
                message: message.into(),
            }),
            progress: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_vocabulary_round_trips_through_storage() {
        for state in [
            JobState::Queued,
            JobState::Running,
            JobState::Succeeded,
            JobState::Failed,
            JobState::Cancelled,
            JobState::Expired,
        ] {
            assert_eq!(JobState::parse(state.as_str()), Some(state));
        }
        assert_eq!(JobState::parse("done"), None);
    }

    #[test]
    fn only_the_declared_transitions_are_allowed() {
        let all = [
            JobState::Queued,
            JobState::Running,
            JobState::Succeeded,
            JobState::Failed,
            JobState::Cancelled,
            JobState::Expired,
        ];

        for from in all {
            for to in all {
                let allowed = matches!(
                    (from, to),
                    (JobState::Queued, JobState::Running)
                        | (JobState::Queued, JobState::Cancelled)
                        | (JobState::Queued, JobState::Expired)
                        | (JobState::Running, JobState::Succeeded)
                        | (JobState::Running, JobState::Failed)
                        | (JobState::Running, JobState::Cancelled)
                        | (JobState::Running, JobState::Expired)
                        | (JobState::Running, JobState::Queued)
                        | (JobState::AwaitingApproval, JobState::Queued)
                        | (JobState::AwaitingApproval, JobState::Failed)
                        | (JobState::AwaitingApproval, JobState::Cancelled)
                        | (JobState::AwaitingApproval, JobState::Expired)
                );
                assert_eq!(from.can_transition(to), allowed, "{from:?} -> {to:?}");
            }
        }
    }

    #[test]
    fn terminal_states_never_move() {
        for state in [
            JobState::Succeeded,
            JobState::Failed,
            JobState::Cancelled,
            JobState::Expired,
        ] {
            assert!(state.is_terminal());
            for next in [
                JobState::Queued,
                JobState::Running,
                JobState::AwaitingApproval,
                JobState::Succeeded,
                JobState::Failed,
                JobState::Cancelled,
                JobState::Expired,
            ] {
                assert!(!state.can_transition(next), "{state:?} moved to {next:?}");
            }
        }
    }
}
