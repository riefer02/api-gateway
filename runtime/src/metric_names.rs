//! Every runtime metric name, in one place.
//!
//! The names are a contract with dashboards and alerts. Nothing here wraps the
//! `metrics` macros: the constants keep the macro's label checking, and a
//! rename becomes one edit instead of a grep.

pub const JOBS_ACCEPTED_TOTAL: &str = "runtime_jobs_accepted_total";
pub const JOBS_CLAIMED_TOTAL: &str = "runtime_jobs_claimed_total";
pub const JOBS_SUCCEEDED_TOTAL: &str = "runtime_jobs_succeeded_total";
pub const JOBS_FAILED_TOTAL: &str = "runtime_jobs_failed_total";
pub const JOBS_RETRIED_TOTAL: &str = "runtime_jobs_retried_total";
pub const JOBS_CANCELLED_TOTAL: &str = "runtime_jobs_cancelled_total";
pub const JOB_DURATION_SECONDS: &str = "runtime_job_duration_seconds";
pub const OLDEST_QUEUED_SECONDS: &str = "runtime_oldest_queued_seconds";
pub const OLDEST_RUNNABLE_SECONDS: &str = "runtime_oldest_runnable_seconds";
pub const LEASES_REQUEUED_TOTAL: &str = "runtime_leases_requeued_total";
pub const JOBS_PRUNED_TOTAL: &str = "runtime_jobs_pruned_total";
pub const APPROVALS_REQUESTED_TOTAL: &str = "runtime_approvals_requested_total";
pub const APPROVALS_GRANTED_TOTAL: &str = "runtime_approvals_granted_total";
pub const APPROVALS_DENIED_TOTAL: &str = "runtime_approvals_denied_total";
pub const APPROVALS_CONSUMED_TOTAL: &str = "runtime_approvals_consumed_total";
pub const APPROVALS_REVOKED_TOTAL: &str = "runtime_approvals_revoked_total";
pub const APPROVALS_EXPIRED_TOTAL: &str = "runtime_approvals_expired_total";
pub const APPROVALS_OUTCOME_TOTAL: &str = "runtime_approval_outcomes_total";
pub const APPROVAL_OUTCOME_FAILURES_TOTAL: &str = "runtime_approval_outcome_failures_total";
pub const APPROVALS_ITEM_DECISIONS_TOTAL: &str = "runtime_approval_item_decisions_total";
pub const EVIDENCE_EMITTED_TOTAL: &str = "runtime_evidence_emitted_total";
pub const EVIDENCE_EMIT_FAILURES_TOTAL: &str = "runtime_evidence_emit_failures_total";
pub const LEASES_LOST_TOTAL: &str = "runtime_leases_lost_total";
pub const API_REQUESTS_TOTAL: &str = "runtime_api_requests_total";
pub const STORE_ERRORS_TOTAL: &str = "runtime_store_errors_total";
pub const JWKS_AGE_SECONDS: &str = "runtime_jwks_age_seconds";
pub const READY: &str = "runtime_ready";

/// Every name above. Dashboards and alert rules walk this list.
pub const ALL: &[&str] = &[
    JOBS_ACCEPTED_TOTAL,
    JOBS_CLAIMED_TOTAL,
    JOBS_SUCCEEDED_TOTAL,
    JOBS_FAILED_TOTAL,
    JOBS_RETRIED_TOTAL,
    JOBS_CANCELLED_TOTAL,
    JOB_DURATION_SECONDS,
    OLDEST_QUEUED_SECONDS,
    OLDEST_RUNNABLE_SECONDS,
    LEASES_REQUEUED_TOTAL,
    JOBS_PRUNED_TOTAL,
    APPROVALS_REQUESTED_TOTAL,
    APPROVALS_GRANTED_TOTAL,
    APPROVALS_DENIED_TOTAL,
    APPROVALS_CONSUMED_TOTAL,
    APPROVALS_REVOKED_TOTAL,
    APPROVALS_EXPIRED_TOTAL,
    APPROVALS_OUTCOME_TOTAL,
    APPROVAL_OUTCOME_FAILURES_TOTAL,
    APPROVALS_ITEM_DECISIONS_TOTAL,
    EVIDENCE_EMITTED_TOTAL,
    EVIDENCE_EMIT_FAILURES_TOTAL,
    LEASES_LOST_TOTAL,
    API_REQUESTS_TOTAL,
    STORE_ERRORS_TOTAL,
    JWKS_AGE_SECONDS,
    READY,
];

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::ALL;

    #[test]
    fn every_name_is_prefixed_and_unique() {
        let mut seen = HashSet::new();

        for name in ALL {
            assert!(name.starts_with("runtime_"), "`{name}` is not namespaced");
            assert!(seen.insert(*name), "`{name}` is listed twice");
        }
    }
}
