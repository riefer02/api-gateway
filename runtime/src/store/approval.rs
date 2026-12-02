//! Approval persistence.
//!
//! `ApprovalStore` is the seam between the approval API and the database. The
//! in-memory adapter exists for tests; Postgres is the production store. Both
//! enforce the same immutable-record and consumption rules.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row as _, Transaction, types::Json};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::domain::{
    ActionId, ActionIntent, Actor, ApprovalConsumption, ApprovalDecision, ApprovalError,
    ApprovalEvent, ApprovalEventKind, ApprovalItem, ApprovalItemDecision, ApprovalMode,
    ApprovalRecord, ApprovalRequest, ApprovalSummary, Decision, Job, JobState, NewJob, RiskClass,
};
use crate::store::postgres::{COLUMNS, PgJobStore, row_to_job};
use crate::store::{Claim, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum ApprovalStoreError {
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error("approval store unavailable")]
    Store(#[from] sqlx::Error),
    #[error("stored approval is inconsistent: {0}")]
    Corrupt(&'static str),
    #[error("the worker no longer owns the job")]
    LeaseLost,
    #[error("the requester cannot approve their own action")]
    SelfApproval,
}

/// A request plus the exact actions it covers. The store mints the request id
/// and manifest hash; `created_at` is explicit so tests can construct an
/// already-expired request without sleeping.
#[derive(Clone)]
pub struct NewApproval {
    pub job_id: Uuid,
    pub tenant_id: String,
    pub customer_id: Option<String>,
    pub mode: ApprovalMode,
    pub actions: Vec<ActionIntent>,
    pub requested_by: Actor,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// The admission-side action built from a job's type and input. The store mints
/// the job id first, inside one transaction, then builds the action and request.
#[derive(Clone, Debug)]
pub struct ApprovalSpec {
    pub mode: ApprovalMode,
    pub risk_classes: Vec<RiskClass>,
    pub scopes: Vec<String>,
    pub requested_by: Actor,
    pub policy_version: String,
    pub step_id: String,
    pub expires_at: OffsetDateTime,
}

#[derive(Clone)]
pub struct ParkSpec {
    pub requested_by: Actor,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
pub enum AdmissionError {
    #[error(transparent)]
    Approval(#[from] ApprovalStoreError),
    #[error(transparent)]
    Domain(#[from] ApprovalError),
    #[error("job store: {0}")]
    Job(StoreError),
    #[error("job is not awaiting approval")]
    NotAwaiting,
    #[error("job is not running")]
    NotRunning,
    #[error("requester does not own the job")]
    Requester,
    #[error("an existing job has no approval")]
    MissingApproval,
    #[error("the requester cannot approve their own action")]
    SelfApproval,
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

impl From<StoreError> for AdmissionError {
    fn from(error: StoreError) -> Self {
        Self::Job(error)
    }
}

#[async_trait]
pub trait ApprovalStore: Send + Sync {
    async fn create(&self, new: NewApproval) -> Result<ApprovalRecord, ApprovalStoreError>;
    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<ApprovalRecord, ApprovalStoreError>;
    async fn decide(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError>;
    /// Append a per-item decision for a manifest. It does not move the job;
    /// the request decision remains the release gate.
    #[allow(clippy::too_many_arguments)]
    async fn decide_item(
        &self,
        tenant_id: &str,
        id: Uuid,
        action_id: &ActionId,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError>;
    async fn consume(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        action: &ActionIntent,
        attempt: u32,
        claim: &Claim,
    ) -> Result<ApprovalConsumption, ApprovalStoreError>;
    /// Append a revocation event. The caller owns the job transition; the
    /// store refuses a second revocation.
    async fn revoke(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        actor: Actor,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError>;
    /// Append the connector outcome for a consumed attempt. One outcome per
    /// `(action_id, attempt)`; a duplicate returns the first row.
    #[allow(clippy::too_many_arguments)]
    async fn record_outcome(
        &self,
        tenant_id: &str,
        id: Uuid,
        action: &ActionIntent,
        attempt: u32,
        succeeded: bool,
        error_code: Option<String>,
        now: OffsetDateTime,
    ) -> Result<ApprovalEvent, ApprovalStoreError>;
    async fn pending(
        &self,
        tenant_id: &str,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<ApprovalSummary>, ApprovalStoreError>;
    async fn for_job(
        &self,
        tenant_id: &str,
        job_id: Uuid,
    ) -> Result<Vec<ApprovalRecord>, ApprovalStoreError>;
}

#[async_trait]
pub trait AdmissionStore: Send + Sync {
    async fn create_with_approval(
        &self,
        new: NewJob,
        spec: ApprovalSpec,
    ) -> Result<(Job, ApprovalRecord), AdmissionError>;

    async fn decide_and_resume(
        &self,
        tenant_id: &str,
        approval_id: Uuid,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<(ApprovalRecord, Job), AdmissionError>;

    /// Atomically create an approval request and move a claimed running job to
    /// `awaiting_approval`, releasing the lease. A stale claim is rejected.
    async fn park_for_approval(
        &self,
        job: &Job,
        claim: &Claim,
        actions: Vec<ActionIntent>,
        spec: ParkSpec,
    ) -> Result<(Job, ApprovalRecord), AdmissionError>;

    /// Append a revocation and fail a waiting/queued job in one transaction.
    /// A running or terminal job is returned unchanged after the event.
    async fn revoke_and_fail(
        &self,
        tenant_id: &str,
        approval_id: Uuid,
        now: OffsetDateTime,
        actor: Actor,
        reason: Option<String>,
    ) -> Result<(ApprovalRecord, Job), AdmissionError>;

    /// Fail jobs whose undecided approval has expired. Returns the updated
    /// records so the caller can emit evidence and metrics.
    async fn expire_overdue(
        &self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<(ApprovalRecord, Job)>, AdmissionError>;
}

impl ApprovalRecord {
    fn from_parts(
        request: ApprovalRequest,
        items: Vec<ApprovalItem>,
        decision: Option<ApprovalDecision>,
        item_decisions: Vec<ApprovalItemDecision>,
        consumptions: Vec<ApprovalConsumption>,
        events: Vec<ApprovalEvent>,
    ) -> Result<Self, ApprovalStoreError> {
        if items.is_empty() {
            return Err(ApprovalStoreError::Corrupt("empty approval"));
        }
        if !matches!(
            (request.mode, items.len()),
            (ApprovalMode::Single, 1) | (ApprovalMode::Manifest, 1..=256)
        ) {
            return Err(ApprovalStoreError::Corrupt("approval mode and item count"));
        }
        if items
            .iter()
            .enumerate()
            .any(|(index, item)| item.item_index as usize != index)
        {
            return Err(ApprovalStoreError::Corrupt("approval item order"));
        }
        let actions: Vec<ActionIntent> = items
            .iter()
            .map(|item| item.action.clone())
            .collect();
        if actions
            .iter()
            .any(|action| action.job_id != request.job_id)
        {
            return Err(ApprovalStoreError::Corrupt("approval action job"));
        }
        if !request.verify_manifest(&actions) {
            return Err(ApprovalStoreError::Corrupt("manifest hash"));
        }
        if events.iter().any(|event| {
            event.approval_id != request.id
                || !event.verify_hash()
                || event
                    .action_id
                    .as_ref()
                    .is_some_and(|id| {
                        !actions
                            .iter()
                            .any(|action| &action.id == id)
                    })
        }) {
            return Err(ApprovalStoreError::Corrupt("approval event"));
        }
        if item_decisions.iter().any(|decision| {
            decision.approval_id != request.id
                || !decision.verify_hash()
                || !actions
                    .iter()
                    .any(|action| action.id == decision.action_id)
        }) {
            return Err(ApprovalStoreError::Corrupt("approval item decision"));
        }

        Ok(Self {
            request,
            items,
            decision,
            item_decisions,
            consumptions,
            events,
        })
    }
}

fn hash_bytes(value: Vec<u8>) -> Result<[u8; 32], ApprovalStoreError> {
    value
        .try_into()
        .map_err(|_| ApprovalStoreError::Corrupt("hash length"))
}

fn unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .is_some_and(|code| code == "23505")
}

fn request_from_row(row: &sqlx::postgres::PgRow) -> Result<ApprovalRequest, ApprovalStoreError> {
    let mode: String = row.try_get("mode")?;
    let mode = ApprovalMode::parse(&mode).ok_or(ApprovalStoreError::Corrupt("approval mode"))?;

    let request = ApprovalRequest {
        id: row.try_get("id")?,
        job_id: row.try_get("job_id")?,
        tenant_id: row.try_get("tenant_id")?,
        customer_id: row.try_get("customer_id")?,
        mode,
        manifest_hash: hash_bytes(row.try_get("manifest_hash")?)?,
        request_hash: hash_bytes(row.try_get("request_hash")?)?,
        requested_by: Actor {
            sub: row.try_get("requested_by_sub")?,
            iss: row.try_get("requested_by_iss")?,
        },
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
    };

    if !request.verify_request_hash() {
        return Err(ApprovalStoreError::Corrupt("request hash"));
    }

    Ok(request)
}

async fn request_by_id(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: Uuid,
    lock: bool,
) -> Result<ApprovalRequest, ApprovalStoreError> {
    let query = if lock {
        "SELECT id, job_id, tenant_id, customer_id, mode, manifest_hash,
                request_hash, requested_by_sub, requested_by_iss,
                created_at, expires_at
         FROM approval_requests
         WHERE tenant_id = $1 AND id = $2
         FOR UPDATE"
    } else {
        "SELECT id, job_id, tenant_id, customer_id, mode, manifest_hash,
                request_hash, requested_by_sub, requested_by_iss,
                created_at, expires_at
         FROM approval_requests
         WHERE tenant_id = $1 AND id = $2"
    };

    let row = sqlx::query(query)
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or(ApprovalError::NotFound)?;

    request_from_row(&row)
}

fn action_from_row(row: &sqlx::postgres::PgRow) -> Result<ActionIntent, ApprovalStoreError> {
    let risks: Vec<String> = row.try_get("risk_classes")?;
    let risks = risks
        .iter()
        .map(|risk| RiskClass::parse(risk))
        .collect::<Option<Vec<_>>>()
        .ok_or(ApprovalStoreError::Corrupt("risk class"))?;
    let arguments: Json<Value> = row.try_get("arguments")?;
    let scopes: Vec<String> = row.try_get("scopes")?;
    let action = ActionIntent::new(
        row.try_get("job_id")?,
        row.try_get::<String, _>("step_id")?,
        row.try_get::<i32, _>("action_index")? as u32,
        row.try_get::<String, _>("tool_name")?,
        arguments.0,
        row.try_get("target")?,
        risks,
        row.try_get::<String, _>("policy_version")?,
        row.try_get("created_at")?,
    )
    .and_then(|action| action.with_scopes(scopes))
    .map_err(|_| ApprovalStoreError::Corrupt("action intent"))?;

    if row.try_get::<String, _>("id")? != action.id.as_str()
        || hash_bytes(row.try_get("payload_hash")?)? != action.payload_hash
        || !action.verify_hash()
    {
        return Err(ApprovalStoreError::Corrupt("action hash"));
    }

    Ok(action)
}

fn decision_from_row(row: &sqlx::postgres::PgRow) -> Result<ApprovalDecision, ApprovalStoreError> {
    let decision: String = row.try_get("decision")?;
    let decision =
        Decision::parse(&decision).ok_or(ApprovalStoreError::Corrupt("approval decision"))?;
    let approval = ApprovalDecision {
        id: row.try_get("id")?,
        approval_id: row.try_get("approval_id")?,
        approver: Actor {
            sub: row.try_get("approver_sub")?,
            iss: row.try_get("approver_iss")?,
        },
        decision,
        reason: row.try_get("reason")?,
        decided_at: row.try_get("decided_at")?,
        decision_hash: hash_bytes(row.try_get("decision_hash")?)?,
    };

    if !approval.verify_hash() {
        return Err(ApprovalStoreError::Corrupt("decision hash"));
    }

    Ok(approval)
}

fn item_decision_from_row(
    row: &sqlx::postgres::PgRow,
) -> Result<ApprovalItemDecision, ApprovalStoreError> {
    let decision: String = row.try_get("decision")?;
    let decision =
        Decision::parse(&decision).ok_or(ApprovalStoreError::Corrupt("item decision"))?;
    let record = ApprovalItemDecision {
        id: row.try_get("id")?,
        approval_id: row.try_get("approval_id")?,
        action_id: ActionId::try_from(row.try_get::<String, _>("action_id")?)
            .map_err(|_| ApprovalStoreError::Corrupt("item decision action"))?,
        approver: Actor {
            sub: row.try_get("approver_sub")?,
            iss: row.try_get("approver_iss")?,
        },
        decision,
        reason: row.try_get("reason")?,
        decided_at: row.try_get("decided_at")?,
        decision_hash: hash_bytes(row.try_get("decision_hash")?)?,
    };
    if !record.verify_hash() {
        return Err(ApprovalStoreError::Corrupt("item decision hash"));
    }

    Ok(record)
}

async fn item_decisions_for(
    transaction: &mut Transaction<'_, Postgres>,
    approval_id: Uuid,
) -> Result<Vec<ApprovalItemDecision>, ApprovalStoreError> {
    let rows = sqlx::query(
        "SELECT id, approval_id, action_id, approver_sub, approver_iss, decision,
                reason, decided_at, decision_hash
         FROM approval_item_decisions
         WHERE approval_id = $1
         ORDER BY decided_at, id",
    )
    .bind(approval_id)
    .fetch_all(&mut **transaction)
    .await?;

    rows.iter()
        .map(item_decision_from_row)
        .collect()
}

fn event_from_row(row: &sqlx::postgres::PgRow) -> Result<ApprovalEvent, ApprovalStoreError> {
    let kind: String = row.try_get("kind")?;
    let kind = ApprovalEventKind::parse(&kind)
        .ok_or(ApprovalStoreError::Corrupt("approval event kind"))?;
    let action_id: Option<String> = row.try_get("action_id")?;
    let action_id = action_id
        .map(ActionId::try_from)
        .transpose()
        .map_err(|_| ApprovalStoreError::Corrupt("approval event action"))?;
    let event = ApprovalEvent {
        id: row.try_get("id")?,
        approval_id: row.try_get("approval_id")?,
        action_id,
        kind,
        actor: row
            .try_get::<Option<String>, _>("actor_sub")?
            .map(|sub| -> Result<Actor, ApprovalStoreError> {
                Ok(Actor {
                    sub,
                    iss: row.try_get("actor_iss")?,
                })
            })
            .transpose()?,
        reason: row.try_get("reason")?,
        error_code: row.try_get("error_code")?,
        attempt: row
            .try_get::<Option<i32>, _>("attempt")?
            .map(|attempt| attempt as u32),
        happened_at: row.try_get("happened_at")?,
        event_hash: hash_bytes(row.try_get("event_hash")?)?,
    };

    if !event.verify_hash() {
        return Err(ApprovalStoreError::Corrupt("approval event hash"));
    }

    Ok(event)
}

async fn events_for(
    transaction: &mut Transaction<'_, Postgres>,
    approval_id: Uuid,
) -> Result<Vec<ApprovalEvent>, ApprovalStoreError> {
    let rows = sqlx::query(
        "SELECT id, approval_id, action_id, kind, actor_sub, actor_iss, reason,
                error_code, attempt, happened_at, event_hash
         FROM approval_events
         WHERE approval_id = $1
         ORDER BY happened_at, id",
    )
    .bind(approval_id)
    .fetch_all(&mut **transaction)
    .await?;

    rows.iter()
        .map(event_from_row)
        .collect()
}

async fn blocking_event(
    transaction: &mut Transaction<'_, Postgres>,
    approval_id: Uuid,
) -> Result<Option<ApprovalEventKind>, ApprovalStoreError> {
    let kind: Option<String> = sqlx::query_scalar(
        "SELECT kind FROM approval_events
         WHERE approval_id = $1 AND kind IN ('expired', 'revoked')
         LIMIT 1",
    )
    .bind(approval_id)
    .fetch_optional(&mut **transaction)
    .await?;

    kind.map(|kind| {
        ApprovalEventKind::parse(&kind).ok_or(ApprovalStoreError::Corrupt("approval event kind"))
    })
    .transpose()
}

async fn outcome_event(
    transaction: &mut Transaction<'_, Postgres>,
    approval_id: Uuid,
    action_id: &ActionId,
    attempt: i32,
) -> Result<Option<ApprovalEvent>, ApprovalStoreError> {
    let row = sqlx::query(
        "SELECT id, approval_id, action_id, kind, actor_sub, actor_iss, reason,
                error_code, attempt, happened_at, event_hash
         FROM approval_events
         WHERE approval_id = $1 AND action_id = $2 AND attempt = $3
           AND kind IN ('outcome_succeeded', 'outcome_failed')
         LIMIT 1",
    )
    .bind(approval_id)
    .bind(action_id.as_str())
    .bind(attempt)
    .fetch_optional(&mut **transaction)
    .await?;

    row.as_ref()
        .map(event_from_row)
        .transpose()
}

fn consumption_from_row(
    row: &sqlx::postgres::PgRow,
) -> Result<ApprovalConsumption, ApprovalStoreError> {
    let payload_hash = hash_bytes(row.try_get("payload_hash")?)?;
    let computed = ActionId::new(
        row.try_get("job_id")?,
        &row.try_get::<String, _>("step_id")?,
        row.try_get::<i32, _>("action_index")? as u32,
        &payload_hash,
    )
    .map_err(|_| ApprovalStoreError::Corrupt("action id"))?;
    if row.try_get::<String, _>("action_id")? != computed.as_str() {
        return Err(ApprovalStoreError::Corrupt("consumption action id"));
    }

    Ok(ApprovalConsumption {
        approval_id: row.try_get("approval_id")?,
        action_id: computed,
        attempt: row.try_get::<i32, _>("attempt")? as u32,
        consumed_at: row.try_get("consumed_at")?,
    })
}

async fn items_for(
    transaction: &mut Transaction<'_, Postgres>,
    approval_id: Uuid,
) -> Result<Vec<ApprovalItem>, ApprovalStoreError> {
    let rows = sqlx::query(
        "SELECT i.item_index, a.id, a.job_id, a.step_id, a.action_index, a.tool_name,
                a.arguments, a.target, a.risk_classes, a.scopes, a.payload_hash,
                a.policy_version, a.created_at
         FROM approval_request_items i
         JOIN action_intents a ON a.id = i.action_id
         WHERE i.approval_id = $1
         ORDER BY i.item_index",
    )
    .bind(approval_id)
    .fetch_all(&mut **transaction)
    .await?;

    rows.iter()
        .map(|row| {
            Ok(ApprovalItem {
                action: action_from_row(row)?,
                item_index: row.try_get::<i32, _>("item_index")? as u32,
            })
        })
        .collect()
}

async fn record_for(
    transaction: &mut Transaction<'_, Postgres>,
    request: ApprovalRequest,
) -> Result<ApprovalRecord, ApprovalStoreError> {
    let items = items_for(transaction, request.id).await?;
    let decision = sqlx::query(
        "SELECT id, approval_id, approver_sub, approver_iss, decision, reason,
                decided_at, decision_hash
         FROM approval_decisions WHERE approval_id = $1",
    )
    .bind(request.id)
    .fetch_optional(&mut **transaction)
    .await?
    .map(|row| decision_from_row(&row))
    .transpose()?;
    let consumption_rows = sqlx::query(
        "SELECT c.approval_id, c.action_id, c.attempt, c.consumed_at,
                a.job_id, a.step_id, a.action_index, a.payload_hash
         FROM approval_consumptions c
         JOIN action_intents a ON a.id = c.action_id
         WHERE c.approval_id = $1
         ORDER BY c.consumed_at, c.attempt",
    )
    .bind(request.id)
    .fetch_all(&mut **transaction)
    .await?;
    let consumptions = consumption_rows
        .iter()
        .map(consumption_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    let item_decisions = item_decisions_for(transaction, request.id).await?;
    let events = events_for(transaction, request.id).await?;

    ApprovalRecord::from_parts(
        request,
        items,
        decision,
        item_decisions,
        consumptions,
        events,
    )
}

async fn insert_approval_records(
    transaction: &mut Transaction<'_, Postgres>,
    request: &ApprovalRequest,
    actions: &[ActionIntent],
) -> Result<(), ApprovalStoreError> {
    for action in actions {
        let risks: Vec<String> = action
            .risk_classes
            .iter()
            .map(|risk| risk.as_str().to_owned())
            .collect();
        sqlx::query(
            "INSERT INTO action_intents
             (id, job_id, step_id, action_index, tool_name, arguments, target,
              risk_classes, scopes, payload_hash, policy_version, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(action.id.as_str())
        .bind(action.job_id)
        .bind(&action.step_id)
        .bind(
            i32::try_from(action.action_index)
                .map_err(|_| ApprovalError::Invalid("action_index is too large"))?,
        )
        .bind(&action.tool_name)
        .bind(Json(&action.arguments))
        .bind(&action.target)
        .bind(&risks)
        .bind(&action.scopes)
        .bind(action.payload_hash.to_vec())
        .bind(&action.policy_version)
        .bind(action.created_at)
        .execute(&mut **transaction)
        .await?;
    }

    sqlx::query(
        "INSERT INTO approval_requests
         (id, job_id, tenant_id, customer_id, mode, manifest_hash, request_hash,
          requested_by_sub, requested_by_iss, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(request.id)
    .bind(request.job_id)
    .bind(&request.tenant_id)
    .bind(&request.customer_id)
    .bind(request.mode.as_str())
    .bind(request.manifest_hash.to_vec())
    .bind(request.request_hash.to_vec())
    .bind(&request.requested_by.sub)
    .bind(&request.requested_by.iss)
    .bind(request.created_at)
    .bind(request.expires_at)
    .execute(&mut **transaction)
    .await?;

    for (index, action) in actions.iter().enumerate() {
        sqlx::query(
            "INSERT INTO approval_request_items (approval_id, action_id, item_index)
             VALUES ($1, $2, $3)",
        )
        .bind(request.id)
        .bind(action.id.as_str())
        .bind(i32::try_from(index).map_err(|_| ApprovalError::Invalid("too many items"))?)
        .execute(&mut **transaction)
        .await?;
    }

    Ok(())
}

async fn insert_event(
    transaction: &mut Transaction<'_, Postgres>,
    event: &ApprovalEvent,
) -> Result<(), ApprovalStoreError> {
    sqlx::query(
        "INSERT INTO approval_events
         (id, approval_id, action_id, kind, actor_sub, actor_iss, reason,
          error_code, attempt, happened_at, event_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(event.id)
    .bind(event.approval_id)
    .bind(
        event
            .action_id
            .as_ref()
            .map(ActionId::as_str),
    )
    .bind(event.kind.as_str())
    .bind(
        event
            .actor
            .as_ref()
            .map(|actor| actor.sub.as_str()),
    )
    .bind(
        event
            .actor
            .as_ref()
            .and_then(|actor| actor.iss.as_deref()),
    )
    .bind(&event.reason)
    .bind(&event.error_code)
    .bind(
        event
            .attempt
            .map(i32::try_from)
            .transpose()
            .map_err(|_| ApprovalError::Invalid("event attempt is too large"))?,
    )
    .bind(event.happened_at)
    .bind(event.event_hash.to_vec())
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

#[derive(Clone)]
pub struct PgApprovalStore {
    pool: PgPool,
}

impl PgApprovalStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ApprovalStore for PgApprovalStore {
    async fn create(&self, new: NewApproval) -> Result<ApprovalRecord, ApprovalStoreError> {
        let request = ApprovalRequest::new(
            new.job_id,
            new.tenant_id,
            new.customer_id,
            new.mode,
            &new.actions,
            new.requested_by,
            new.created_at,
            new.expires_at,
        )?;
        let mut transaction = self.pool.begin().await?;

        // The tenant must own the job. A missing job and another tenant's job
        // are the same answer.
        let job = sqlx::query("SELECT tenant_id, subject FROM jobs WHERE id = $1")
            .bind(new.job_id)
            .fetch_optional(&mut *transaction)
            .await?;
        let Some(job) = job else {
            return Err(ApprovalError::NotFound.into());
        };
        let job_tenant: String = job.try_get("tenant_id")?;
        let job_subject: Option<String> = job.try_get("subject")?;
        if job_tenant != request.tenant_id
            || job_subject.as_deref() != Some(request.requested_by.sub.as_str())
        {
            return Err(ApprovalError::NotFound.into());
        }

        // An identical single-action retry returns the request that already
        // covers this exact action. A denied or expired request is not reused;
        // a new request may reference the same immutable action intent.
        if new.actions.len() == 1 {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)")
                .bind(new.actions[0].id.as_str())
                .execute(&mut *transaction)
                .await?;

            let existing = sqlx::query(
                "SELECT r.id, r.expires_at, d.decision
                 FROM approval_request_items i
                 JOIN approval_requests r ON r.id = i.approval_id
                 LEFT JOIN approval_decisions d ON d.approval_id = r.id
                 WHERE i.action_id = $1 AND r.tenant_id = $2
                   AND NOT EXISTS (
                       SELECT 1 FROM approval_events e
                       WHERE e.approval_id = r.id
                         AND e.kind IN ('expired', 'revoked')
                   )
                 ORDER BY r.created_at DESC, r.id
                 LIMIT 1",
            )
            .bind(new.actions[0].id.as_str())
            .bind(&request.tenant_id)
            .fetch_optional(&mut *transaction)
            .await?;

            if let Some(row) = existing {
                let expires_at: OffsetDateTime = row.try_get("expires_at")?;
                let decision: Option<String> = row.try_get("decision")?;
                let reusable = expires_at > request.created_at
                    && matches!(decision.as_deref(), None | Some("allow"));
                if reusable {
                    let id: Uuid = row.try_get("id")?;
                    transaction.rollback().await?;
                    return self.get(&request.tenant_id, id).await;
                }
            }
        }

        insert_approval_records(&mut transaction, &request, &new.actions).await?;
        transaction.commit().await?;
        self.get(&request.tenant_id, request.id)
            .await
    }

    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<ApprovalRecord, ApprovalStoreError> {
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, id, false).await?;
        let record = record_for(&mut transaction, request).await?;
        transaction.commit().await?;

        Ok(record)
    }

    async fn decide(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, id, true).await?;

        if now >= request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if let Some(kind) = blocking_event(&mut transaction, id).await? {
            return Err(match kind {
                ApprovalEventKind::Revoked => ApprovalError::Revoked.into(),
                ApprovalEventKind::Expired => ApprovalError::Expired.into(),
                _ => ApprovalStoreError::Corrupt("blocking event kind"),
            });
        }
        if approver.sub == request.requested_by.sub {
            return Err(ApprovalStoreError::SelfApproval);
        }
        let already: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM approval_decisions WHERE approval_id = $1")
                .bind(id)
                .fetch_optional(&mut *transaction)
                .await?;
        if already.is_some() {
            return Err(ApprovalError::AlreadyDecided.into());
        }

        let decision = ApprovalDecision::new(id, approver, decision, reason, now)?;
        sqlx::query(
            "INSERT INTO approval_decisions
             (id, approval_id, approver_sub, approver_iss, decision, reason,
              decided_at, decision_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(decision.id)
        .bind(decision.approval_id)
        .bind(&decision.approver.sub)
        .bind(&decision.approver.iss)
        .bind(decision.decision.as_str())
        .bind(&decision.reason)
        .bind(decision.decided_at)
        .bind(decision.decision_hash.to_vec())
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;
        self.get(tenant_id, id).await
    }

    async fn decide_item(
        &self,
        tenant_id: &str,
        id: Uuid,
        action_id: &ActionId,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, id, true).await?;
        if now >= request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if let Some(kind) = blocking_event(&mut transaction, id).await? {
            return Err(match kind {
                ApprovalEventKind::Revoked => ApprovalError::Revoked.into(),
                ApprovalEventKind::Expired => ApprovalError::Expired.into(),
                _ => ApprovalStoreError::Corrupt("blocking event kind"),
            });
        }
        if approver.sub == request.requested_by.sub {
            return Err(ApprovalStoreError::SelfApproval);
        }
        let belongs: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM approval_request_items
             WHERE approval_id = $1 AND action_id = $2",
        )
        .bind(id)
        .bind(action_id.as_str())
        .fetch_optional(&mut *transaction)
        .await?;
        if belongs.is_none() {
            return Err(ApprovalError::NotFound.into());
        }
        let already: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM approval_item_decisions
             WHERE approval_id = $1 AND action_id = $2",
        )
        .bind(id)
        .bind(action_id.as_str())
        .fetch_optional(&mut *transaction)
        .await?;
        if already.is_some() {
            return Err(ApprovalError::AlreadyDecided.into());
        }

        let decision =
            ApprovalItemDecision::new(id, action_id.clone(), approver, decision, reason, now)?;
        sqlx::query(
            "INSERT INTO approval_item_decisions
             (id, approval_id, action_id, approver_sub, approver_iss, decision, reason,
              decided_at, decision_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(decision.id)
        .bind(decision.approval_id)
        .bind(decision.action_id.as_str())
        .bind(&decision.approver.sub)
        .bind(&decision.approver.iss)
        .bind(decision.decision.as_str())
        .bind(&decision.reason)
        .bind(decision.decided_at)
        .bind(decision.decision_hash.to_vec())
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;
        self.get(tenant_id, id).await
    }

    async fn consume(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        action: &ActionIntent,
        attempt: u32,
        claim: &Claim,
    ) -> Result<ApprovalConsumption, ApprovalStoreError> {
        let attempt =
            i32::try_from(attempt).map_err(|_| ApprovalError::Invalid("attempt is too large"))?;
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, id, true).await?;

        if now >= request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if let Some(kind) = blocking_event(&mut transaction, id).await? {
            return Err(match kind {
                ApprovalEventKind::Revoked => ApprovalError::Revoked.into(),
                ApprovalEventKind::Expired => ApprovalError::Expired.into(),
                _ => ApprovalStoreError::Corrupt("blocking event kind"),
            });
        }
        let decision: Option<String> =
            sqlx::query_scalar("SELECT decision FROM approval_decisions WHERE approval_id = $1")
                .bind(id)
                .fetch_optional(&mut *transaction)
                .await?;
        if decision.as_deref() != Some("allow") {
            return Err(ApprovalError::NotApproved.into());
        }
        let item_decision: Option<String> = sqlx::query_scalar(
            "SELECT decision FROM approval_item_decisions
             WHERE approval_id = $1 AND action_id = $2",
        )
        .bind(id)
        .bind(action.id.as_str())
        .fetch_optional(&mut *transaction)
        .await?;
        if item_decision.as_deref() == Some("deny") {
            return Err(ApprovalError::NotApproved.into());
        }
        let item = sqlx::query(
            "SELECT a.id, a.job_id, a.step_id, a.action_index, a.tool_name,
                    a.arguments, a.target, a.risk_classes, a.scopes, a.payload_hash,
                    a.policy_version, a.created_at
             FROM approval_request_items i
             JOIN action_intents a ON a.id = i.action_id
             WHERE i.approval_id = $1 AND i.action_id = $2",
        )
        .bind(id)
        .bind(action.id.as_str())
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ApprovalError::NotApproved)?;
        let approved = action_from_row(&item)?;
        if approved.payload_hash != action.payload_hash || !action.verify_hash() {
            return Err(ApprovalError::NotApproved.into());
        }
        let claimed: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM jobs
             WHERE tenant_id = $1 AND id = $2 AND state = 'running'
               AND claimed_by = $3 AND lease_id = $4",
        )
        .bind(tenant_id)
        .bind(request.job_id)
        .bind(&claim.worker_id)
        .bind(claim.lease_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if claimed.is_none() {
            return Err(ApprovalStoreError::LeaseLost);
        }
        let consumed: Option<i32> = sqlx::query_scalar(
            "SELECT attempt FROM approval_consumptions
             WHERE action_id = $1 AND attempt = $2",
        )
        .bind(action.id.as_str())
        .bind(attempt)
        .fetch_optional(&mut *transaction)
        .await?;
        if consumed.is_some() {
            return Err(ApprovalError::AlreadyConsumed.into());
        }

        sqlx::query(
            "INSERT INTO approval_consumptions (approval_id, action_id, attempt, consumed_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(id)
        .bind(action.id.as_str())
        .bind(attempt)
        .bind(now)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            if unique_violation(&error) {
                ApprovalStoreError::Approval(ApprovalError::AlreadyConsumed)
            } else {
                ApprovalStoreError::Store(error)
            }
        })?;

        transaction.commit().await?;

        Ok(ApprovalConsumption {
            approval_id: id,
            action_id: action.id.clone(),
            attempt: attempt as u32,
            consumed_at: now,
        })
    }

    async fn pending(
        &self,
        tenant_id: &str,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<ApprovalSummary>, ApprovalStoreError> {
        let limit = i64::from(limit.clamp(1, 100));
        let rows = sqlx::query(
            "SELECT r.id, r.job_id, r.tenant_id, r.customer_id, r.mode,
                    r.requested_by_sub, r.requested_by_iss,
                    r.created_at, r.expires_at,
                    (SELECT count(*) FROM approval_request_items i
                     WHERE i.approval_id = r.id) AS item_count
             FROM approval_requests r
             LEFT JOIN approval_decisions d ON d.approval_id = r.id
             WHERE r.tenant_id = $1 AND d.id IS NULL AND r.expires_at > $2
               AND NOT EXISTS (
                   SELECT 1 FROM approval_events e
                   WHERE e.approval_id = r.id AND e.kind = 'revoked'
               )
               AND EXISTS (
                   SELECT 1 FROM jobs j
                   WHERE j.id = r.job_id AND j.state = 'awaiting_approval'
               )
             ORDER BY r.created_at, r.id
             LIMIT $3",
        )
        .bind(tenant_id)
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                let mode: String = row.try_get("mode")?;
                Ok(ApprovalSummary {
                    id: row.try_get("id")?,
                    job_id: row.try_get("job_id")?,
                    tenant_id: row.try_get("tenant_id")?,
                    customer_id: row.try_get("customer_id")?,
                    mode: ApprovalMode::parse(&mode)
                        .ok_or(ApprovalStoreError::Corrupt("approval mode"))?,
                    requested_by: Actor {
                        sub: row.try_get("requested_by_sub")?,
                        iss: row.try_get("requested_by_iss")?,
                    },
                    item_count: row.try_get::<i64, _>("item_count")? as usize,
                    created_at: row.try_get("created_at")?,
                    expires_at: row.try_get("expires_at")?,
                })
            })
            .collect()
    }

    async fn for_job(
        &self,
        tenant_id: &str,
        job_id: Uuid,
    ) -> Result<Vec<ApprovalRecord>, ApprovalStoreError> {
        let mut transaction = self.pool.begin().await?;
        let request_rows = sqlx::query(
            "SELECT id, job_id, tenant_id, customer_id, mode, manifest_hash,
                    request_hash, requested_by_sub, requested_by_iss,
                    created_at, expires_at
             FROM approval_requests
             WHERE tenant_id = $1 AND job_id = $2
             ORDER BY created_at, id",
        )
        .bind(tenant_id)
        .bind(job_id)
        .fetch_all(&mut *transaction)
        .await?;
        let requests = request_rows
            .iter()
            .map(request_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        if requests.is_empty() {
            transaction.commit().await?;
            return Ok(Vec::new());
        }
        let ids: Vec<Uuid> = requests
            .iter()
            .map(|request| request.id)
            .collect();

        let item_rows = sqlx::query(
            "SELECT i.approval_id, i.item_index, a.id, a.job_id, a.step_id,
                    a.action_index, a.tool_name, a.arguments, a.target,
                    a.risk_classes, a.scopes, a.payload_hash, a.policy_version,
                    a.created_at
             FROM approval_request_items i
             JOIN action_intents a ON a.id = i.action_id
             WHERE i.approval_id = ANY($1)
             ORDER BY i.approval_id, i.item_index",
        )
        .bind(&ids)
        .fetch_all(&mut *transaction)
        .await?;
        let mut items: HashMap<Uuid, Vec<ApprovalItem>> = HashMap::new();
        for row in &item_rows {
            items
                .entry(row.try_get("approval_id")?)
                .or_default()
                .push(ApprovalItem {
                    action: action_from_row(row)?,
                    item_index: row.try_get::<i32, _>("item_index")? as u32,
                });
        }

        let decision_rows = sqlx::query(
            "SELECT id, approval_id, approver_sub, approver_iss, decision, reason,
                    decided_at, decision_hash
             FROM approval_decisions
             WHERE approval_id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *transaction)
        .await?;
        let mut decisions = HashMap::new();
        for row in &decision_rows {
            let decision = decision_from_row(row)?;
            decisions.insert(decision.approval_id, decision);
        }

        let consumption_rows = sqlx::query(
            "SELECT c.approval_id, c.action_id, c.attempt, c.consumed_at,
                    a.job_id, a.step_id, a.action_index, a.payload_hash
             FROM approval_consumptions c
             JOIN action_intents a ON a.id = c.action_id
             WHERE c.approval_id = ANY($1)
             ORDER BY c.approval_id, c.consumed_at, c.attempt",
        )
        .bind(&ids)
        .fetch_all(&mut *transaction)
        .await?;
        let mut consumptions: HashMap<Uuid, Vec<ApprovalConsumption>> = HashMap::new();
        for row in &consumption_rows {
            let consumption = consumption_from_row(row)?;
            consumptions
                .entry(consumption.approval_id)
                .or_default()
                .push(consumption);
        }

        let item_decision_rows = sqlx::query(
            "SELECT id, approval_id, action_id, approver_sub, approver_iss, decision,
                    reason, decided_at, decision_hash
             FROM approval_item_decisions
             WHERE approval_id = ANY($1)
             ORDER BY approval_id, decided_at, id",
        )
        .bind(&ids)
        .fetch_all(&mut *transaction)
        .await?;
        let mut item_decisions: HashMap<Uuid, Vec<ApprovalItemDecision>> = HashMap::new();
        for row in &item_decision_rows {
            let decision = item_decision_from_row(row)?;
            item_decisions
                .entry(decision.approval_id)
                .or_default()
                .push(decision);
        }

        let event_rows = sqlx::query(
            "SELECT id, approval_id, action_id, kind, actor_sub, actor_iss, reason,
                    error_code, attempt, happened_at, event_hash
             FROM approval_events
             WHERE approval_id = ANY($1)
             ORDER BY approval_id, happened_at, id",
        )
        .bind(&ids)
        .fetch_all(&mut *transaction)
        .await?;
        let mut events: HashMap<Uuid, Vec<ApprovalEvent>> = HashMap::new();
        for row in &event_rows {
            let event = event_from_row(row)?;
            events
                .entry(event.approval_id)
                .or_default()
                .push(event);
        }

        let records = requests
            .into_iter()
            .map(|request| {
                ApprovalRecord::from_parts(
                    request.clone(),
                    items
                        .remove(&request.id)
                        .unwrap_or_default(),
                    decisions.remove(&request.id),
                    item_decisions
                        .remove(&request.id)
                        .unwrap_or_default(),
                    consumptions
                        .remove(&request.id)
                        .unwrap_or_default(),
                    events
                        .remove(&request.id)
                        .unwrap_or_default(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        transaction.commit().await?;

        Ok(records)
    }

    async fn revoke(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        actor: Actor,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, id, true).await?;
        if now >= request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if let Some(kind) = blocking_event(&mut transaction, id).await? {
            return Err(match kind {
                ApprovalEventKind::Revoked => ApprovalError::AlreadyRevoked.into(),
                ApprovalEventKind::Expired => ApprovalError::Expired.into(),
                _ => ApprovalStoreError::Corrupt("blocking event kind"),
            });
        }

        let event = ApprovalEvent::new(
            id,
            None,
            ApprovalEventKind::Revoked,
            Some(actor),
            reason,
            None,
            None,
            now,
        )?;
        insert_event(&mut transaction, &event).await?;
        transaction.commit().await?;

        self.get(tenant_id, id).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_outcome(
        &self,
        tenant_id: &str,
        id: Uuid,
        action: &ActionIntent,
        attempt: u32,
        succeeded: bool,
        error_code: Option<String>,
        now: OffsetDateTime,
    ) -> Result<ApprovalEvent, ApprovalStoreError> {
        let attempt =
            i32::try_from(attempt).map_err(|_| ApprovalError::Invalid("attempt is too large"))?;
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, id, true).await?;
        if action.job_id != request.job_id {
            return Err(ApprovalError::Invalid("outcome action job").into());
        }
        if let Some(existing) = outcome_event(&mut transaction, id, &action.id, attempt).await? {
            transaction.commit().await?;
            return Ok(existing);
        }

        let consumed: Option<i32> = sqlx::query_scalar(
            "SELECT attempt FROM approval_consumptions
             WHERE approval_id = $1 AND action_id = $2 AND attempt = $3",
        )
        .bind(id)
        .bind(action.id.as_str())
        .bind(attempt)
        .fetch_optional(&mut *transaction)
        .await?;
        if consumed.is_none() {
            return Err(ApprovalError::Invalid("outcome without consumption").into());
        }

        let kind = if succeeded {
            ApprovalEventKind::OutcomeSucceeded
        } else {
            ApprovalEventKind::OutcomeFailed
        };
        let event = ApprovalEvent::new(
            id,
            Some(action.id.clone()),
            kind,
            None,
            None,
            error_code,
            Some(attempt as u32),
            now,
        )?;
        insert_event(&mut transaction, &event).await?;
        transaction.commit().await?;

        Ok(event)
    }
}

/// Test/local adapter. It trusts the caller for the job/tenant relationship;
/// the Postgres adapter verifies it against `jobs` in the same transaction.
#[async_trait]
impl AdmissionStore for PgApprovalStore {
    async fn create_with_approval(
        &self,
        new: NewJob,
        spec: ApprovalSpec,
    ) -> Result<(Job, ApprovalRecord), AdmissionError> {
        let now = OffsetDateTime::now_utc();
        if spec.expires_at <= now {
            return Err(ApprovalError::Invalid("expires_at must be in the future").into());
        }

        let mut transaction = self.pool.begin().await?;
        let outcome =
            PgJobStore::create_in(&mut transaction, &new, JobState::AwaitingApproval).await?;
        let job = outcome.job;

        // An idempotent replay already has its job and (if it was gated) its
        // approval. Never create a second request for the same admission.
        if !outcome.created {
            transaction.commit().await?;
            let record = self
                .for_job(&job.tenant_id, job.id)
                .await?
                .into_iter()
                .next()
                .ok_or(AdmissionError::MissingApproval)?;
            return Ok((job, record));
        }
        if job.subject.as_deref() != Some(spec.requested_by.sub.as_str()) {
            return Err(AdmissionError::Requester);
        }

        let action = ActionIntent::new(
            job.id,
            spec.step_id,
            0,
            job.job_type.clone(),
            job.input.clone(),
            job.customer_id.clone(),
            spec.risk_classes,
            spec.policy_version,
            now,
        )?
        .with_scopes(spec.scopes)?;
        let request = ApprovalRequest::new(
            job.id,
            job.tenant_id.clone(),
            job.customer_id.clone(),
            spec.mode,
            std::slice::from_ref(&action),
            spec.requested_by,
            now,
            spec.expires_at,
        )?;

        insert_approval_records(&mut transaction, &request, std::slice::from_ref(&action)).await?;
        transaction.commit().await?;

        let record = self
            .get(&job.tenant_id, request.id)
            .await?;
        Ok((job, record))
    }

    async fn decide_and_resume(
        &self,
        tenant_id: &str,
        approval_id: Uuid,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<(ApprovalRecord, Job), AdmissionError> {
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, approval_id, true).await?;

        if now >= request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if let Some(kind) = blocking_event(&mut transaction, approval_id).await? {
            return Err(match kind {
                ApprovalEventKind::Revoked => ApprovalError::Revoked.into(),
                ApprovalEventKind::Expired => ApprovalError::Expired.into(),
                _ => AdmissionError::Approval(ApprovalStoreError::Corrupt("blocking event kind")),
            });
        }
        if approver.sub == request.requested_by.sub {
            return Err(AdmissionError::SelfApproval);
        }
        let already: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM approval_decisions WHERE approval_id = $1")
                .bind(approval_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if already.is_some() {
            return Err(ApprovalError::AlreadyDecided.into());
        }

        let decision_record = ApprovalDecision::new(approval_id, approver, decision, reason, now)?;
        sqlx::query(
            "INSERT INTO approval_decisions
             (id, approval_id, approver_sub, approver_iss, decision, reason,
              decided_at, decision_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(decision_record.id)
        .bind(decision_record.approval_id)
        .bind(&decision_record.approver.sub)
        .bind(&decision_record.approver.iss)
        .bind(decision_record.decision.as_str())
        .bind(&decision_record.reason)
        .bind(decision_record.decided_at)
        .bind(decision_record.decision_hash.to_vec())
        .execute(&mut *transaction)
        .await?;

        let row = match decision {
            Decision::Allow => {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE jobs
                 SET state = 'queued', updated_at = now()
                 WHERE tenant_id = $1 AND id = $2 AND state = 'awaiting_approval'
                 RETURNING {COLUMNS}"
                )))
                .bind(tenant_id)
                .bind(request.job_id)
                .fetch_optional(&mut *transaction)
                .await?
            }
            Decision::Deny => {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE jobs
                 SET state = 'failed', error_code = 'approval_denied',
                     error_message = 'approval was denied', updated_at = now()
                 WHERE tenant_id = $1 AND id = $2 AND state = 'awaiting_approval'
                 RETURNING {COLUMNS}"
                )))
                .bind(tenant_id)
                .bind(request.job_id)
                .fetch_optional(&mut *transaction)
                .await?
            }
        };
        let Some(row) = row else {
            return Err(AdmissionError::NotAwaiting);
        };
        let job = row_to_job(&row)?;

        transaction.commit().await?;
        let record = self.get(tenant_id, approval_id).await?;

        Ok((record, job))
    }

    async fn park_for_approval(
        &self,
        job: &Job,
        claim: &Claim,
        actions: Vec<ActionIntent>,
        spec: ParkSpec,
    ) -> Result<(Job, ApprovalRecord), AdmissionError> {
        if actions.is_empty() {
            return Err(ApprovalError::Invalid("approval needs an action").into());
        }
        if actions
            .iter()
            .any(|action| action.job_id != job.id || !action.verify_hash())
        {
            return Err(ApprovalError::Invalid("park action").into());
        }
        let now = OffsetDateTime::now_utc();
        if spec.expires_at <= now {
            return Err(ApprovalError::Invalid("expires_at must be in the future").into());
        }
        let mut transaction = self.pool.begin().await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM jobs
             WHERE tenant_id = $1 AND id = $2
               AND state = 'running' AND claimed_by = $3 AND lease_id = $4
             FOR UPDATE"
        )))
        .bind(&job.tenant_id)
        .bind(job.id)
        .bind(&claim.worker_id)
        .bind(claim.lease_id)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(row) = row else {
            return Err(StoreError::LeaseLost.into());
        };
        let stored = row_to_job(&row)?;

        let mode = if actions.len() == 1 {
            ApprovalMode::Single
        } else {
            ApprovalMode::Manifest
        };
        let request = ApprovalRequest::new(
            stored.id,
            stored.tenant_id.clone(),
            stored.customer_id.clone(),
            mode,
            &actions,
            spec.requested_by,
            now,
            spec.expires_at,
        )?;
        insert_approval_records(&mut transaction, &request, &actions).await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET state = 'awaiting_approval', claimed_by = NULL,
                 lease_expires_at = NULL, error_code = NULL, error_message = NULL,
                 updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state = 'running'
               AND claimed_by = $3 AND lease_id = $4
             RETURNING {COLUMNS}"
        )))
        .bind(&stored.tenant_id)
        .bind(stored.id)
        .bind(&claim.worker_id)
        .bind(claim.lease_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(StoreError::LeaseLost)?;
        let job = row_to_job(&row)?;
        transaction.commit().await?;

        let record = self
            .get(&job.tenant_id, request.id)
            .await?;
        Ok((job, record))
    }

    async fn revoke_and_fail(
        &self,
        tenant_id: &str,
        approval_id: Uuid,
        now: OffsetDateTime,
        actor: Actor,
        reason: Option<String>,
    ) -> Result<(ApprovalRecord, Job), AdmissionError> {
        let mut transaction = self.pool.begin().await?;
        let request = request_by_id(&mut transaction, tenant_id, approval_id, true).await?;
        if now >= request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if let Some(kind) = blocking_event(&mut transaction, approval_id).await? {
            return Err(match kind {
                ApprovalEventKind::Revoked => ApprovalError::AlreadyRevoked.into(),
                ApprovalEventKind::Expired => ApprovalError::Expired.into(),
                _ => AdmissionError::Approval(ApprovalStoreError::Corrupt("blocking event kind")),
            });
        }

        let event = ApprovalEvent::new(
            approval_id,
            None,
            ApprovalEventKind::Revoked,
            Some(actor),
            reason,
            None,
            None,
            now,
        )?;
        insert_event(&mut transaction, &event).await?;

        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs
             SET state = 'failed', error_code = 'approval_revoked',
                 error_message = 'approval was revoked', updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND state IN ('awaiting_approval', 'queued')
             RETURNING {COLUMNS}"
        )))
        .bind(tenant_id)
        .bind(request.job_id)
        .fetch_optional(&mut *transaction)
        .await?;
        let job = match row {
            Some(row) => row_to_job(&row)?,
            None => {
                let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT {COLUMNS} FROM jobs WHERE tenant_id = $1 AND id = $2"
                )))
                .bind(tenant_id)
                .bind(request.job_id)
                .fetch_optional(&mut *transaction)
                .await?
                .ok_or(StoreError::NotFound)?;
                row_to_job(&row)?
            }
        };

        transaction.commit().await?;
        let record = self.get(tenant_id, approval_id).await?;

        Ok((record, job))
    }

    async fn expire_overdue(
        &self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<(ApprovalRecord, Job)>, AdmissionError> {
        let limit = i64::from(limit.clamp(1, 100));
        let mut transaction = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT r.id, r.job_id, r.tenant_id
             FROM approval_requests r
             JOIN jobs j ON j.id = r.job_id
             WHERE j.state = 'awaiting_approval'
               AND r.expires_at <= $1
               AND NOT EXISTS (
                   SELECT 1 FROM approval_events e
                   WHERE e.approval_id = r.id
                     AND e.kind IN ('expired', 'revoked')
               )
             ORDER BY r.expires_at, r.id
             LIMIT $2
             FOR UPDATE OF r SKIP LOCKED",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *transaction)
        .await?;

        let mut updated = Vec::with_capacity(rows.len());
        for row in rows {
            let approval_id: Uuid = row.try_get("id")?;
            let job_id: Uuid = row.try_get("job_id")?;
            let tenant_id: String = row.try_get("tenant_id")?;
            let event = ApprovalEvent::new(
                approval_id,
                None,
                ApprovalEventKind::Expired,
                None,
                None,
                None,
                None,
                now,
            )?;
            insert_event(&mut transaction, &event).await?;
            let job_row = sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE jobs
                 SET state = 'failed', error_code = 'approval_expired',
                     error_message = 'approval expired', updated_at = now()
                 WHERE tenant_id = $1 AND id = $2 AND state = 'awaiting_approval'
                 RETURNING {COLUMNS}"
            )))
            .bind(&tenant_id)
            .bind(job_id)
            .fetch_optional(&mut *transaction)
            .await?;
            if let Some(job_row) = job_row {
                updated.push((approval_id, row_to_job(&job_row)?));
            }
        }
        transaction.commit().await?;

        let mut records = Vec::with_capacity(updated.len());
        for (approval_id, job) in updated {
            records.push((
                self.get(&job.tenant_id, approval_id)
                    .await?,
                job,
            ));
        }

        Ok(records)
    }
}

#[derive(Clone, Default)]
pub struct InMemoryApprovalStore {
    approvals: Arc<Mutex<HashMap<Uuid, ApprovalRecord>>>,
}

impl InMemoryApprovalStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ApprovalStore for InMemoryApprovalStore {
    async fn create(&self, new: NewApproval) -> Result<ApprovalRecord, ApprovalStoreError> {
        let request = ApprovalRequest::new(
            new.job_id,
            new.tenant_id,
            new.customer_id,
            new.mode,
            &new.actions,
            new.requested_by,
            new.created_at,
            new.expires_at,
        )?;
        let mut approvals = self.approvals.lock().await;

        if new.actions.len() == 1
            && let Some(existing) = approvals.values().find(|record| {
                record
                    .items
                    .iter()
                    .any(|item| item.action.id == new.actions[0].id)
                    && record.request.expires_at > request.created_at
                    && record
                        .decision
                        .as_ref()
                        .is_none_or(|decision| decision.decision == Decision::Allow)
                    && !record.events.iter().any(|event| {
                        matches!(
                            event.kind,
                            ApprovalEventKind::Expired | ApprovalEventKind::Revoked
                        )
                    })
            })
        {
            return Ok(existing.clone());
        }

        let items = new
            .actions
            .into_iter()
            .enumerate()
            .map(|(index, action)| ApprovalItem {
                action,
                item_index: index as u32,
            })
            .collect::<Vec<_>>();
        let record =
            ApprovalRecord::from_parts(request, items, None, Vec::new(), Vec::new(), Vec::new())?;
        approvals.insert(record.request.id, record.clone());

        Ok(record)
    }

    async fn get(&self, tenant_id: &str, id: Uuid) -> Result<ApprovalRecord, ApprovalStoreError> {
        self.approvals
            .lock()
            .await
            .get(&id)
            .filter(|record| record.request.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| ApprovalError::NotFound.into())
    }

    async fn decide(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        let mut approvals = self.approvals.lock().await;
        let record = approvals
            .get_mut(&id)
            .filter(|record| record.request.tenant_id == tenant_id)
            .ok_or(ApprovalError::NotFound)?;

        if now >= record.request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Revoked)
        {
            return Err(ApprovalError::Revoked.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Expired)
        {
            return Err(ApprovalError::Expired.into());
        }
        if approver.sub == record.request.requested_by.sub {
            return Err(ApprovalStoreError::SelfApproval);
        }
        if record.decision.is_some() {
            return Err(ApprovalError::AlreadyDecided.into());
        }

        record.decision = Some(ApprovalDecision::new(id, approver, decision, reason, now)?);
        Ok(record.clone())
    }

    async fn decide_item(
        &self,
        tenant_id: &str,
        id: Uuid,
        action_id: &ActionId,
        now: OffsetDateTime,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        let mut approvals = self.approvals.lock().await;
        let record = approvals
            .get_mut(&id)
            .filter(|record| record.request.tenant_id == tenant_id)
            .ok_or(ApprovalError::NotFound)?;
        if now >= record.request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Revoked)
        {
            return Err(ApprovalError::Revoked.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Expired)
        {
            return Err(ApprovalError::Expired.into());
        }
        if approver.sub == record.request.requested_by.sub {
            return Err(ApprovalStoreError::SelfApproval);
        }
        if !record
            .items
            .iter()
            .any(|item| &item.action.id == action_id)
        {
            return Err(ApprovalError::NotFound.into());
        }
        if record
            .item_decisions
            .iter()
            .any(|decision| &decision.action_id == action_id)
        {
            return Err(ApprovalError::AlreadyDecided.into());
        }
        record
            .item_decisions
            .push(ApprovalItemDecision::new(
                id,
                action_id.clone(),
                approver,
                decision,
                reason,
                now,
            )?);

        Ok(record.clone())
    }

    async fn consume(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        action: &ActionIntent,
        attempt: u32,
        _claim: &Claim,
    ) -> Result<ApprovalConsumption, ApprovalStoreError> {
        if attempt > i32::MAX as u32 {
            return Err(ApprovalError::Invalid("attempt is too large").into());
        }
        let mut approvals = self.approvals.lock().await;
        let record = approvals
            .get_mut(&id)
            .filter(|record| record.request.tenant_id == tenant_id)
            .ok_or(ApprovalError::NotFound)?;

        if now >= record.request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Revoked)
        {
            return Err(ApprovalError::Revoked.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Expired)
        {
            return Err(ApprovalError::Expired.into());
        }
        if record
            .decision
            .as_ref()
            .map(|decision| decision.decision)
            != Some(Decision::Allow)
        {
            return Err(ApprovalError::NotApproved.into());
        }
        if record
            .item_decisions
            .iter()
            .any(|decision| decision.action_id == action.id && decision.decision == Decision::Deny)
        {
            return Err(ApprovalError::NotApproved.into());
        }
        let approved = record
            .items
            .iter()
            .find(|item| item.action.id == action.id)
            .map(|item| &item.action)
            .ok_or(ApprovalError::NotApproved)?;
        if approved.payload_hash != action.payload_hash || !action.verify_hash() {
            return Err(ApprovalError::NotApproved.into());
        }
        if record
            .consumptions
            .iter()
            .any(|consumption| consumption.action_id == action.id && consumption.attempt == attempt)
        {
            return Err(ApprovalError::AlreadyConsumed.into());
        }

        let consumption = ApprovalConsumption {
            approval_id: id,
            action_id: action.id.clone(),
            attempt,
            consumed_at: now,
        };
        record
            .consumptions
            .push(consumption.clone());

        Ok(consumption)
    }

    async fn revoke(
        &self,
        tenant_id: &str,
        id: Uuid,
        now: OffsetDateTime,
        actor: Actor,
        reason: Option<String>,
    ) -> Result<ApprovalRecord, ApprovalStoreError> {
        let mut approvals = self.approvals.lock().await;
        let record = approvals
            .get_mut(&id)
            .filter(|record| record.request.tenant_id == tenant_id)
            .ok_or(ApprovalError::NotFound)?;

        if now >= record.request.expires_at {
            return Err(ApprovalError::Expired.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Revoked)
        {
            return Err(ApprovalError::AlreadyRevoked.into());
        }
        if record
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Expired)
        {
            return Err(ApprovalError::Expired.into());
        }
        record.events.push(ApprovalEvent::new(
            id,
            None,
            ApprovalEventKind::Revoked,
            Some(actor),
            reason,
            None,
            None,
            now,
        )?);

        Ok(record.clone())
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_outcome(
        &self,
        tenant_id: &str,
        id: Uuid,
        action: &ActionIntent,
        attempt: u32,
        succeeded: bool,
        error_code: Option<String>,
        now: OffsetDateTime,
    ) -> Result<ApprovalEvent, ApprovalStoreError> {
        let mut approvals = self.approvals.lock().await;
        let record = approvals
            .get_mut(&id)
            .filter(|record| record.request.tenant_id == tenant_id)
            .ok_or(ApprovalError::NotFound)?;
        if action.job_id != record.request.job_id
            || !record
                .items
                .iter()
                .any(|item| item.action.id == action.id)
        {
            return Err(ApprovalError::Invalid("outcome action job").into());
        }
        if let Some(existing) = record.events.iter().find(|event| {
            event.kind.is_outcome()
                && event.action_id.as_ref() == Some(&action.id)
                && event.attempt == Some(attempt)
        }) {
            return Ok(existing.clone());
        }
        if !record
            .consumptions
            .iter()
            .any(|consumption| consumption.action_id == action.id && consumption.attempt == attempt)
        {
            return Err(ApprovalError::Invalid("outcome without consumption").into());
        }

        let event = ApprovalEvent::new(
            id,
            Some(action.id.clone()),
            if succeeded {
                ApprovalEventKind::OutcomeSucceeded
            } else {
                ApprovalEventKind::OutcomeFailed
            },
            None,
            None,
            error_code,
            Some(attempt),
            now,
        )?;
        record.events.push(event.clone());

        Ok(event)
    }

    async fn pending(
        &self,
        tenant_id: &str,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<ApprovalSummary>, ApprovalStoreError> {
        let mut pending: Vec<ApprovalSummary> = self
            .approvals
            .lock()
            .await
            .values()
            .filter(|record| {
                record.request.tenant_id == tenant_id
                    && record.decision.is_none()
                    && record.request.expires_at > now
                    && !record
                        .events
                        .iter()
                        .any(|event| event.kind == ApprovalEventKind::Revoked)
            })
            .map(ApprovalRecord::summary)
            .collect();
        pending.sort_by_key(|summary| (summary.created_at, summary.id));
        pending.truncate(limit.clamp(1, 100) as usize);

        Ok(pending)
    }

    async fn for_job(
        &self,
        tenant_id: &str,
        job_id: Uuid,
    ) -> Result<Vec<ApprovalRecord>, ApprovalStoreError> {
        let mut records: Vec<ApprovalRecord> = self
            .approvals
            .lock()
            .await
            .values()
            .filter(|record| {
                record.request.tenant_id == tenant_id && record.request.job_id == job_id
            })
            .cloned()
            .collect();
        records.sort_by_key(|record| (record.request.created_at, record.request.id));

        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn action(job_id: Uuid, index: u32, amount: i64) -> ActionIntent {
        ActionIntent::new(
            job_id,
            "reconcile",
            index,
            "invoice.update",
            json!({"invoice": index, "amount": amount}),
            Some(format!("invoice:{index}")),
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now(),
        )
        .expect("action")
    }

    fn new_approval(job_id: Uuid, actions: Vec<ActionIntent>) -> NewApproval {
        NewApproval {
            job_id,
            tenant_id: "acme".to_owned(),
            customer_id: Some("customer-1".to_owned()),
            mode: ApprovalMode::Manifest,
            actions,
            requested_by: Actor {
                sub: "user-1".to_owned(),
                iss: None,
            },
            created_at: now(),
            expires_at: now() + time::Duration::hours(1),
        }
    }

    fn claim() -> Claim {
        Claim {
            worker_id: "worker".to_owned(),
            lease_id: 1,
        }
    }

    fn approver() -> Actor {
        Actor {
            sub: "approver-1".to_owned(),
            iss: Some("https://issuer.test".to_owned()),
        }
    }

    #[tokio::test]
    async fn a_request_round_trips_and_appears_in_the_queue() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");

        assert_eq!(created.items.len(), 1);
        assert!(created.decision.is_none());
        assert!(
            created.request.verify_manifest(
                &created
                    .items
                    .iter()
                    .map(|item| item.action.clone())
                    .collect::<Vec<_>>()
            )
        );

        let fetched = store
            .get("acme", created.request.id)
            .await
            .expect("get");
        assert_eq!(fetched.request.id, created.request.id);

        let pending = store
            .pending("acme", OffsetDateTime::now_utc(), 10)
            .await
            .expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].item_count, 1);

        let for_job = store
            .for_job("acme", job)
            .await
            .expect("for job");
        assert_eq!(for_job.len(), 1);
    }

    #[tokio::test]
    async fn the_requester_cannot_approve_their_own_action() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");

        assert!(matches!(
            store
                .decide(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    Actor {
                        sub: "user-1".to_owned(),
                        iss: None,
                    },
                    Decision::Allow,
                    None,
                )
                .await,
            Err(ApprovalStoreError::SelfApproval)
        ));
    }

    #[tokio::test]
    async fn a_revoked_request_cannot_be_consumed_or_redecided() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");
        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Allow,
                None,
            )
            .await
            .expect("decide");
        let revoked = store
            .revoke(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Some("changed plan".to_owned()),
            )
            .await
            .expect("revoke");
        assert_eq!(revoked.events.len(), 1);
        assert_eq!(revoked.events[0].kind, ApprovalEventKind::Revoked);

        assert!(matches!(
            store
                .consume(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &created.items[0].action,
                    1,
                    &claim(),
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::Revoked))
        ));
        assert!(matches!(
            store
                .revoke(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    approver(),
                    None,
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::AlreadyRevoked))
        ));
    }

    #[tokio::test]
    async fn an_outcome_is_recorded_once_per_consumed_attempt() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");
        let action = created.items[0].action.clone();

        assert!(matches!(
            store
                .record_outcome(
                    "acme",
                    created.request.id,
                    &action,
                    1,
                    true,
                    None,
                    OffsetDateTime::now_utc(),
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::Invalid(
                "outcome without consumption"
            )))
        ));

        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Allow,
                None,
            )
            .await
            .expect("decide");
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &action,
                1,
                &claim(),
            )
            .await
            .expect("consume");
        let first = store
            .record_outcome(
                "acme",
                created.request.id,
                &action,
                1,
                true,
                None,
                OffsetDateTime::now_utc(),
            )
            .await
            .expect("outcome");
        let second = store
            .record_outcome(
                "acme",
                created.request.id,
                &action,
                1,
                false,
                Some("late".to_owned()),
                OffsetDateTime::now_utc(),
            )
            .await
            .expect("idempotent outcome");
        assert_eq!(first.id, second.id);
        assert_eq!(second.kind, ApprovalEventKind::OutcomeSucceeded);
    }

    #[tokio::test]
    async fn a_manifest_item_denial_blocks_only_that_action() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let actions = vec![action(job, 0, 10), action(job, 1, 20)];
        let created = store
            .create(new_approval(job, actions.clone()))
            .await
            .expect("create");
        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Allow,
                None,
            )
            .await
            .expect("request decision");
        let denied = store
            .decide_item(
                "acme",
                created.request.id,
                &actions[1].id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Deny,
                Some("second action is too risky".to_owned()),
            )
            .await
            .expect("item decision");
        assert_eq!(denied.item_decisions.len(), 1);
        assert_eq!(denied.item_decisions[0].decision, Decision::Deny);

        assert!(matches!(
            store
                .consume(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &actions[1],
                    1,
                    &claim(),
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::NotApproved))
        ));
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &actions[0],
                1,
                &claim(),
            )
            .await
            .expect("first action remains allowed");
    }

    #[tokio::test]
    async fn a_decision_is_append_only_and_single_use() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");

        let decided = store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Allow,
                Some("ok".to_owned()),
            )
            .await
            .expect("decide");
        assert_eq!(
            decided
                .decision
                .as_ref()
                .map(|decision| decision.decision),
            Some(Decision::Allow)
        );

        assert!(matches!(
            store
                .decide(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    approver(),
                    Decision::Deny,
                    None,
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::AlreadyDecided))
        ));

        let action = created.items[0].action.clone();
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &action,
                1,
                &claim(),
            )
            .await
            .expect("first attempt");
        assert!(matches!(
            store
                .consume(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &action,
                    1,
                    &claim()
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::AlreadyConsumed))
        ));

        // A retry is a new attempt, not a second execution of the same one.
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &action,
                2,
                &claim(),
            )
            .await
            .expect("retry attempt");
    }

    #[tokio::test]
    async fn a_denied_action_cannot_be_consumed() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");
        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Deny,
                None,
            )
            .await
            .expect("deny");

        assert!(matches!(
            store
                .consume(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &created.items[0].action,
                    1,
                    &claim(),
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::NotApproved))
        ));
    }

    #[tokio::test]
    async fn a_changed_payload_cannot_use_the_approval() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");
        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Allow,
                None,
            )
            .await
            .expect("allow");

        // Different arguments produce a different action id, so the old
        // approval cannot be used for the re-planned action.
        let changed = action(job, 0, 11);
        assert!(matches!(
            store
                .consume(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &changed,
                    1,
                    &claim()
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::NotApproved))
        ));
    }

    #[tokio::test]
    async fn an_expired_request_cannot_be_decided_consumed_or_listed() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let mut new = new_approval(job, vec![action(job, 0, 10)]);
        new.created_at = now() - time::Duration::hours(2);
        new.expires_at = now() - time::Duration::hours(1);
        let created = store.create(new).await.expect("create");

        assert!(matches!(
            store
                .decide(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    approver(),
                    Decision::Allow,
                    None
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::Expired))
        ));
        assert!(matches!(
            store
                .consume(
                    "acme",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    &created.items[0].action,
                    1,
                    &claim(),
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::Expired))
        ));
        assert!(
            store
                .pending("acme", OffsetDateTime::now_utc(), 10)
                .await
                .expect("pending")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn approvals_are_tenant_scoped() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let created = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("create");

        assert!(matches!(
            store
                .get("other", created.request.id)
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::NotFound))
        ));
        assert!(matches!(
            store
                .decide(
                    "other",
                    created.request.id,
                    OffsetDateTime::now_utc(),
                    approver(),
                    Decision::Allow,
                    None
                )
                .await,
            Err(ApprovalStoreError::Approval(ApprovalError::NotFound))
        ));
        assert!(
            store
                .pending("other", OffsetDateTime::now_utc(), 10)
                .await
                .expect("pending")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_identical_retry_returns_the_same_request() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let first = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("first");
        let retry = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("retry");

        assert_eq!(first.request.id, retry.request.id);
        assert_eq!(first.items[0].action.id, retry.items[0].action.id);
    }

    #[tokio::test]
    async fn a_changed_payload_is_a_new_action_and_a_new_request() {
        let store = InMemoryApprovalStore::new();
        let job = Uuid::new_v4();
        let first = store
            .create(new_approval(job, vec![action(job, 0, 10)]))
            .await
            .expect("first");
        let changed = store
            .create(new_approval(job, vec![action(job, 0, 11)]))
            .await
            .expect("changed");

        assert_ne!(first.request.id, changed.request.id);
        assert_ne!(first.items[0].action.id, changed.items[0].action.id);
    }
}
