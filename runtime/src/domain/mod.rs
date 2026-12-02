//! The runtime's domain: the job model, its states, and the one transition
//! table.
//!
//! Nothing here does I/O. The store, the HTTP API, and the worker depend on
//! these types; they do not leak into them.

pub mod approval;
pub mod job;

pub use approval::{
    ActionId, ActionIntent, ApprovalConsumption, ApprovalDecision, ApprovalError, ApprovalEvent,
    ApprovalEventKind, ApprovalItem, ApprovalItemDecision, ApprovalMode, ApprovalRecord,
    ApprovalRequest, ApprovalSummary, Decision, RiskClass,
};
pub use job::{
    Actor, Idempotency, Job, JobError, JobState, NewJob, Progress, Transition, job_type_is_valid,
};
