//! The control-plane job and approval API. Callers use the runtime listener
//! directly today; the gateway does not interpret the state machine. This
//! module owns it.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State, rejection::JsonRejection},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, WWW_AUTHENTICATE},
        request::Parts,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use metrics_exporter_prometheus::PrometheusHandle;
use uuid::Uuid;

use crate::{
    auth::{AuthError, Claims, TokenValidator},
    contract::{CreateJob, ErrorView, JobEvidence, JobView},
    domain::{
        Actor, ApprovalError, ApprovalMode, Decision, Idempotency, Job, NewJob, RiskClass,
        job_type_is_valid,
    },
    evidence::EvidenceSink,
    metric_names,
    store::{
        AdmissionError, AdmissionStore, ApprovalSpec, ApprovalStore, ApprovalStoreError, JobStore,
        StoreError,
    },
    worker::Heartbeat,
};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn JobStore>,
    pub approvals: Arc<dyn ApprovalStore>,
    pub approval_feed: Option<Arc<dyn crate::store::approval_feed::ApprovalFeed>>,
    pub reconciliation:
        Option<Arc<dyn crate::store::approval::reconciliation::ReconciliationStore>>,
    pub admission: Option<Arc<dyn AdmissionStore>>,
    pub policy: ApprovalPolicy,
    pub tokens: Arc<dyn TokenValidator>,
    pub evidence: Arc<dyn EvidenceSink>,
    pub environment: String,
    pub provenance: Option<crate::domain::job::Provenance>,
    pub max_body_bytes: usize,
    pub metrics: PrometheusHandle,
    pub heartbeat: Heartbeat,
    pub worker_stale: Duration,
}

/// The admission policy. Approval gates; it never grants a scope the caller did
/// not already have.
#[derive(Clone)]
pub struct ApprovalPolicy {
    pub types: HashSet<String>,
    pub action_scopes: HashMap<String, Vec<String>>,
    pub risk: RiskClass,
    pub ttl: Duration,
    pub approver_role: String,
    pub required_scopes: Vec<String>,
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            types: HashSet::new(),
            action_scopes: HashMap::new(),
            risk: RiskClass::ArtifactWrite,
            ttl: Duration::from_secs(86_400),
            approver_role: "approver".to_owned(),
            required_scopes: Vec::new(),
        }
    }
}

impl ApprovalPolicy {
    pub fn from_config(config: &crate::config::Config) -> Self {
        Self {
            types: config.approval_types.clone(),
            action_scopes: config.action_scopes.clone(),
            risk: config.approval_risk,
            ttl: config.approval_ttl,
            approver_role: config.approver_role.clone(),
            required_scopes: config.required_scopes.clone(),
        }
    }

    pub fn requires(&self, job_type: &str) -> bool {
        self.types.contains(job_type)
    }

    pub fn scopes_ok(&self, claims: &Claims) -> bool {
        self.required_scopes
            .iter()
            .all(|scope| {
                claims
                    .scopes
                    .iter()
                    .any(|granted| granted == scope)
            })
    }

    pub fn action_scopes_for(&self, job_type: &str) -> &[String] {
        self.action_scopes
            .get(job_type)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub fn action_scopes_ok(&self, job_type: &str, claims: &Claims) -> bool {
        self.action_scopes_for(job_type)
            .iter()
            .all(|scope| {
                claims
                    .scopes
                    .iter()
                    .any(|granted| granted == scope)
            })
    }

    pub fn is_approver(&self, claims: &Claims) -> bool {
        claims
            .roles
            .iter()
            .any(|role| role == &self.approver_role)
    }
}

/// Resolves the caller before any body extractor runs, so an unauthenticated
/// request cannot make the runtime parse or allocate its JSON body.
struct Authenticated(Claims);

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let claims = authenticate(state, &parts.headers).await?;
        Ok(Self(claims))
    }
}

/// Combined router for a single listener. Production runs `api_router` and
/// `ops_router` on separate ports so a prefix proxy cannot reach health,
/// metrics, or the dashboard.
pub fn router(state: AppState) -> Router {
    api_router(state.clone()).merge(ops_router(state))
}

/// The authenticated job/approval API. It never serves operational endpoints.
pub fn api_router(state: AppState) -> Router {
    let max_body_bytes = state.max_body_bytes;

    Router::new()
        .route("/jobs", post(create_job))
        .route("/jobs/{id}", get(get_job).delete(cancel_job))
        .route("/jobs/{id}/approvals", get(job_approvals))
        .route("/approvals", get(pending_approvals))
        .route("/approvals/export", get(export_approvals))
        .route("/approvals/events", get(approval_events))
        .route("/approvals/reconciliation", get(unresolved_approvals))
        .route(
            "/approvals/{id}/items/{action_id}/reconcile",
            post(reconcile_approval),
        )
        .route("/approvals/{id}/decision", post(decide_approval))
        .route("/approvals/{id}/revoke", post(revoke_approval))
        .route(
            "/approvals/{id}/items/{action_id}/decision",
            post(decide_item),
        )
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(middleware::from_fn(observe))
        .with_state(state)
}

/// Probes, metrics, and the read/decision dashboard. Bind this listener to a
/// private interface; it is not part of the job API's trust boundary.
pub fn ops_router(state: AppState) -> Router {
    Router::new()
        .route("/dashboard", get(crate::dashboard::page))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics_endpoint))
        .with_state(state)
}

/// One span/log line and one bounded-label counter per request. Without this
/// the runtime answers 401/403/503 with no record of who asked or how often.
async fn observe(request: axum::extract::Request, next: Next) -> Response {
    let started = std::time::Instant::now();
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    let status = response.status();

    metrics::counter!(
        metric_names::API_REQUESTS_TOTAL,
        "method" => method.as_str().to_owned(),
        "status" => status.as_u16().to_string(),
    )
    .increment(1);
    tracing::info!(
        method = %method,
        path = %path,
        status = status.as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "runtime request"
    );

    response
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn ready(State(state): State<AppState>) -> StatusCode {
    let database = state.store.ping().await.is_ok();
    let workers = state.heartbeat.age() <= state.worker_stale;
    let tokens = state.tokens.ready();
    let status = if database && workers && tokens {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    metrics::gauge!(metric_names::READY).set(if status == StatusCode::OK { 1.0 } else { 0.0 });

    status
}

async fn metrics_endpoint(State(state): State<AppState>) -> String {
    state.metrics.render()
}

async fn create_job(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    headers: HeaderMap,
    body: Result<Json<CreateJob>, JsonRejection>,
) -> Result<Response, ApiError> {
    let body = json_body(body)?;
    validate(&body)?;

    // The token's customer is the grant; the body may narrow it but never
    // widen it. The runtime is the only component that sees both.
    let customer_id = match (&body.customer_id, &claims.customer_id) {
        (Some(requested), Some(granted)) if requested == granted => Some(requested.clone()),
        (Some(_), _) => {
            return Err(ApiError::forbidden("customer is outside the token's grant"));
        }
        (None, granted) => granted.clone(),
    };

    if !state.policy.scopes_ok(&claims) {
        return Err(ApiError::forbidden("token is missing a required scope"));
    }
    if !state
        .policy
        .action_scopes_ok(&body.job_type, &claims)
    {
        return Err(ApiError::forbidden("token is missing an action scope"));
    }

    let action_scopes = state
        .policy
        .action_scopes_for(&body.job_type)
        .to_vec();
    let idempotency = idempotency(&headers, &body)?;
    let (parent_trace_id, parent_span_id, parent_trace_flags) = trace_context(&headers);
    let requires_approval = state.policy.requires(&body.job_type);
    let new = NewJob {
        job_type: body.job_type,
        input: body.input,
        tenant_id: claims.tenant_id.clone(),
        customer_id,
        subject: Some(claims.subject.clone()),
        actor: claims.actor.clone(),
        parent_request_id: claims.parent_request_id.clone(),
        parent_trace_id,
        parent_span_id,
        parent_trace_flags,
        admitted_scopes: claims.scopes.clone(),
        provenance: state.provenance.clone(),
        idempotency,
    };

    let creation = if requires_approval {
        let admission = state
            .admission
            .as_ref()
            .ok_or_else(ApiError::unavailable)?;
        let spec = ApprovalSpec {
            mode: ApprovalMode::Single,
            risk_classes: vec![state.policy.risk],
            scopes: action_scopes,
            requested_by: Actor {
                sub: claims.subject.clone(),
                iss: Some(claims.issuer.clone()),
            },
            policy_version: "runtime-v1".to_owned(),
            step_id: "job".to_owned(),
            expires_at: time::OffsetDateTime::now_utc()
                + time::Duration::seconds(crate::config::duration_seconds(state.policy.ttl)),
        };
        let (creation, approval) = admission
            .create_with_approval_status(new, spec)
            .await?;
        if let Some(approval) = approval {
            emit_approval(
                &state,
                &creation.job,
                &approval,
                "requested",
                "runtime.job.approval_requested",
                creation.job.actor.clone(),
                0,
            );
            metrics::counter!(metric_names::APPROVALS_REQUESTED_TOTAL).increment(1);
        }
        creation
    } else {
        state
            .store
            .create_with_status(new)
            .await?
    };

    let job = creation.job;
    if creation.created && job.state != crate::domain::JobState::AwaitingApproval {
        state
            .evidence
            .emit(&JobEvidence::for_job(
                "runtime.job.accepted",
                &state.environment,
                &job,
                "accepted",
            ));
        metrics::counter!(metric_names::JOBS_ACCEPTED_TOTAL).increment(1);
    }

    let location = format!("/jobs/{}", job.id);
    let created = if creation.created { "true" } else { "false" };

    Ok((
        StatusCode::ACCEPTED,
        [
            (axum::http::header::LOCATION, location),
            (
                axum::http::HeaderName::from_static("x-runtime-job-id"),
                job.id.to_string(),
            ),
            (
                axum::http::HeaderName::from_static("x-runtime-job-created"),
                created.to_owned(),
            ),
        ],
        Json(JobView::from(job)),
    )
        .into_response())
}

fn emit_approval(
    state: &AppState,
    job: &Job,
    approval: &crate::domain::ApprovalRecord,
    outcome: &str,
    event_type: &str,
    actor: Option<Actor>,
    attempt: u32,
) {
    if let Some(item) = approval.items.first() {
        state
            .evidence
            .emit(&JobEvidence::for_approval(
                event_type,
                &state.environment,
                job,
                outcome,
                actor,
                approval.request.id,
                &item.action,
                attempt,
            ));
    }
}

async fn job_approvals(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path(id): Path<String>,
) -> Result<Json<Vec<crate::domain::ApprovalRecord>>, ApiError> {
    require_approver(&state, &claims)?;
    let id = parse_id(&id)?;
    Ok(Json(
        state
            .approvals
            .for_job(&claims.tenant_id, id)
            .await?,
    ))
}

#[derive(serde::Deserialize)]
struct PendingQuery {
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    50
}

async fn pending_approvals(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Query(query): Query<PendingQuery>,
) -> Result<Json<Vec<crate::domain::ApprovalSummary>>, ApiError> {
    require_approver(&state, &claims)?;
    Ok(Json(
        state
            .approvals
            .pending(
                &claims.tenant_id,
                time::OffsetDateTime::now_utc(),
                query.limit,
            )
            .await?,
    ))
}

#[derive(serde::Deserialize)]
struct ExportQuery {
    #[serde(default = "default_export_limit")]
    limit: u32,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    after_id: Option<Uuid>,
}

fn default_export_limit() -> u32 {
    100
}

async fn export_approvals(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Query(query): Query<ExportQuery>,
) -> Result<Json<Vec<crate::domain::ApprovalRecord>>, ApiError> {
    require_approver(&state, &claims)?;
    let after = query
        .after
        .as_deref()
        .map(|value| {
            time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
                .map_err(|_| ApiError::bad_request("`after` must be RFC 3339"))
        })
        .transpose()?;
    if after.is_none() && query.after_id.is_some() {
        return Err(ApiError::bad_request(
            "`after_id` requires an `after` timestamp",
        ));
    }
    Ok(Json(
        state
            .approvals
            .export(&claims.tenant_id, after, query.after_id, query.limit)
            .await?,
    ))
}

#[derive(serde::Deserialize)]
struct ApprovalFeedQuery {
    after: Option<String>,
    #[serde(default = "default_export_limit")]
    limit: u32,
}

async fn approval_events(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    query: Result<Query<ApprovalFeedQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Vec<crate::store::approval_feed::ApprovalFeedEvent>>, ApiError> {
    require_approver(&state, &claims)?;
    let Query(query) = query.map_err(|error| ApiError::bad_request(error.body_text()))?;
    let after = match query.after {
        None => (0, 0),
        Some(cursor) => {
            let invalid = || ApiError::bad_request("invalid approval event cursor");
            let (xid, id) = cursor
                .split_once(':')
                .ok_or_else(invalid)?;
            let xid = xid
                .parse::<u64>()
                .map_err(|_| invalid())?;
            let id = id
                .parse::<i64>()
                .map_err(|_| invalid())?;
            if xid == 0 || id <= 0 {
                return Err(invalid());
            }
            (xid, id)
        }
    };
    let feed = state
        .approval_feed
        .as_ref()
        .ok_or_else(ApiError::unavailable)?;
    let events = feed
        .after(&claims.tenant_id, after, query.limit)
        .await?;
    Ok(Json(events))
}

#[derive(serde::Deserialize)]
struct ReconciliationQuery {
    job_id: Option<Uuid>,
    #[serde(default = "default_limit")]
    limit: u32,
}

async fn unresolved_approvals(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    query: Result<Query<ReconciliationQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Vec<crate::store::approval::reconciliation::UnresolvedAction>>, ApiError> {
    require_approver(&state, &claims)?;
    let Query(query) = query.map_err(|error| ApiError::bad_request(error.body_text()))?;
    let store = state
        .reconciliation
        .as_ref()
        .ok_or_else(ApiError::unavailable)?;
    Ok(Json(
        store
            .unresolved(&claims.tenant_id, query.job_id, query.limit)
            .await?,
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconciliationRequest {
    attempt: u32,
    outcome: crate::store::approval::reconciliation::VerifiedOutcome,
    reason: String,
}

async fn reconcile_approval(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path((id, action_id)): Path<(String, String)>,
    body: Result<Json<ReconciliationRequest>, JsonRejection>,
) -> Result<Json<crate::domain::ApprovalEvent>, ApiError> {
    require_approver(&state, &claims)?;
    let request = json_body(body)?;
    let approval_id = parse_id(&id)?;
    let action_id = crate::domain::ActionId::try_from(action_id)?;
    let store = state
        .reconciliation
        .as_ref()
        .ok_or_else(ApiError::unavailable)?;
    let resolution = crate::store::approval::reconciliation::Reconciliation {
        action_id,
        attempt: request.attempt,
        outcome: request.outcome,
        actor: Actor {
            sub: claims.subject,
            iss: Some(claims.issuer),
        },
        reason: request.reason,
        now: time::OffsetDateTime::now_utc(),
    };
    Ok(Json(
        store
            .reconcile(&claims.tenant_id, approval_id, resolution)
            .await?,
    ))
}

#[derive(serde::Deserialize)]
struct DecisionRequest {
    decision: String,
    #[serde(default)]
    reason: Option<String>,
}

async fn decide_approval(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path(id): Path<String>,
    body: Result<Json<DecisionRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let body = json_body(body)?;
    require_approver(&state, &claims)?;
    let id = parse_id(&id)?;
    let decision = Decision::parse(&body.decision)
        .ok_or_else(|| ApiError::bad_request("`decision` must be `allow` or `deny`"))?;
    let admission = state
        .admission
        .as_ref()
        .ok_or_else(ApiError::unavailable)?;
    let approver = Actor {
        sub: claims.subject.clone(),
        iss: Some(claims.issuer.clone()),
    };
    let (record, job) = admission
        .decide_and_resume(
            &claims.tenant_id,
            id,
            time::OffsetDateTime::now_utc(),
            approver.clone(),
            decision,
            body.reason,
        )
        .await?;

    let (outcome, event_type, counter) = match decision {
        Decision::Allow => (
            "granted",
            "runtime.job.approval_granted",
            metric_names::APPROVALS_GRANTED_TOTAL,
        ),
        Decision::Deny => (
            "denied",
            "runtime.job.approval_denied",
            metric_names::APPROVALS_DENIED_TOTAL,
        ),
    };
    emit_approval(
        &state,
        &job,
        &record,
        outcome,
        event_type,
        Some(approver),
        0,
    );
    metrics::counter!(counter).increment(1);

    Ok((StatusCode::ACCEPTED, Json(JobView::from(job))).into_response())
}

#[derive(serde::Deserialize)]
struct RevokeRequest {
    #[serde(default)]
    reason: Option<String>,
}

async fn decide_item(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path((id, action_id)): Path<(String, String)>,
    body: Result<Json<DecisionRequest>, JsonRejection>,
) -> Result<Json<crate::domain::ApprovalRecord>, ApiError> {
    let body = json_body(body)?;
    require_approver(&state, &claims)?;
    let id = parse_id(&id)?;
    let action_id = crate::domain::ActionId::try_from(action_id)
        .map_err(|_| ApiError::bad_request("action id is invalid"))?;
    let decision = Decision::parse(&body.decision)
        .ok_or_else(|| ApiError::bad_request("`decision` must be `allow` or `deny`"))?;
    let approver = Actor {
        sub: claims.subject.clone(),
        iss: Some(claims.issuer.clone()),
    };
    let record = state
        .approvals
        .decide_item(
            &claims.tenant_id,
            id,
            &action_id,
            time::OffsetDateTime::now_utc(),
            approver.clone(),
            decision,
            body.reason,
        )
        .await?;

    let job = state
        .store
        .get(&claims.tenant_id, record.request.job_id)
        .await?;
    if let Some(item) = record
        .items
        .iter()
        .find(|item| item.action.id == action_id)
    {
        let outcome = match decision {
            Decision::Allow => "granted",
            Decision::Deny => "denied",
        };
        let event_type = match decision {
            Decision::Allow => "runtime.job.approval_item_granted",
            Decision::Deny => "runtime.job.approval_item_denied",
        };
        state
            .evidence
            .emit(&JobEvidence::for_approval(
                event_type,
                &state.environment,
                &job,
                outcome,
                Some(approver),
                record.request.id,
                &item.action,
                0,
            ));
        metrics::counter!(
            metric_names::APPROVALS_ITEM_DECISIONS_TOTAL,
            "decision" => outcome
        )
        .increment(1);
    }

    Ok(Json(record))
}

async fn revoke_approval(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path(id): Path<String>,
    body: Result<Json<RevokeRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let body = json_body(body)?;
    require_approver(&state, &claims)?;
    let id = parse_id(&id)?;
    let admission = state
        .admission
        .as_ref()
        .ok_or_else(ApiError::unavailable)?;
    let actor = Actor {
        sub: claims.subject.clone(),
        iss: Some(claims.issuer.clone()),
    };
    let (record, job) = admission
        .revoke_and_fail(
            &claims.tenant_id,
            id,
            time::OffsetDateTime::now_utc(),
            actor.clone(),
            body.reason,
        )
        .await?;

    emit_approval(
        &state,
        &job,
        &record,
        "revoked",
        "runtime.job.approval_revoked",
        Some(actor),
        0,
    );
    metrics::counter!(metric_names::APPROVALS_REVOKED_TOTAL).increment(1);

    // Revocation is only a release gate before consumption. Once the worker is
    // executing, the event is recorded but it cannot stop the connector.
    let stopped = job.state == crate::domain::JobState::Failed
        && job
            .error
            .as_ref()
            .is_some_and(|error| error.code == "approval_revoked");
    if !stopped {
        return Err(ApiError::conflict(
            "the approval was revoked, but the job is already executing",
        ));
    }

    Ok((StatusCode::ACCEPTED, Json(JobView::from(job))).into_response())
}

/// Extractors reject missing content types and malformed bodies with plain
/// text and 415/422. The published contract is the JSON error envelope with a
/// 400, so normalize every rejection through one place.
fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(value)| value)
        .map_err(|rejection| {
            let status = if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "payload_too_large"
            } else {
                "bad_request"
            };
            ApiError::new(status, code, rejection.body_text())
        })
}

/// A tenant is not an authorization boundary for job reads. The requester and
/// approvers may see a job; everyone else gets the same 404 as a missing row.
fn require_job_access(state: &AppState, claims: &Claims, job: &Job) -> Result<(), ApiError> {
    if state.policy.is_approver(claims)
        || (job.subject.as_deref() == Some(claims.subject.as_str())
            && job.customer_id == claims.customer_id)
    {
        Ok(())
    } else {
        Err(ApiError::not_found())
    }
}

fn require_approver(state: &AppState, claims: &Claims) -> Result<(), ApiError> {
    if state.policy.is_approver(claims) {
        Ok(())
    } else {
        Err(ApiError::forbidden("an approver role is required"))
    }
}

async fn get_job(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path(id): Path<String>,
) -> Result<Json<JobView>, ApiError> {
    let id = parse_id(&id)?;
    let job = state
        .store
        .get(&claims.tenant_id, id)
        .await?;
    require_job_access(&state, &claims, &job)?;

    Ok(Json(JobView::from(job)))
}

async fn cancel_job(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id(&id)?;
    let job = state
        .store
        .get(&claims.tenant_id, id)
        .await?;
    require_job_access(&state, &claims, &job)?;
    let cancellation = state
        .store
        .cancel(&claims.tenant_id, id)
        .await?;
    let job = cancellation.job;

    // A terminal job is returned unchanged; only a real transition is a
    // cancellation event, so retrying DELETE cannot duplicate the evidence.
    if cancellation.transitioned {
        state
            .evidence
            .emit(&JobEvidence::for_job(
                "runtime.job.cancelled",
                &state.environment,
                &job,
                "cancelled",
            ));
        metrics::counter!(metric_names::JOBS_CANCELLED_TOTAL).increment(1);
    }

    Ok((StatusCode::ACCEPTED, Json(JobView::from(job))).into_response())
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<Claims, ApiError> {
    let value = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing authorization"))?;
    let (scheme, token) = value
        .split_once(' ')
        .ok_or_else(|| ApiError::unauthorized("expected a bearer token"))?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() {
        return Err(ApiError::unauthorized("expected a bearer token"));
    }

    state
        .tokens
        .validate(token)
        .await
        .map_err(ApiError::from)
}

fn parse_id(raw: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| ApiError::bad_request("job id must be a UUID"))
}

fn validate(body: &CreateJob) -> Result<(), ApiError> {
    if !job_type_is_valid(&body.job_type) {
        return Err(ApiError::bad_request(
            "`type` must match ^[a-z][a-z0-9_.-]*$ and be at most 128 characters",
        ));
    }

    if let Some(customer_id) = &body.customer_id
        && (customer_id.is_empty() || customer_id.chars().count() > 128)
    {
        return Err(ApiError::bad_request(
            "`customer_id` must be 1..=128 characters",
        ));
    }

    if !body.input.is_object() {
        return Err(ApiError::bad_request("`input` must be an object"));
    }

    Ok(())
}

/// Parse the W3C `traceparent` header. Invalid context is ignored rather than
/// rejecting an otherwise valid admission.
fn trace_context(headers: &HeaderMap) -> (Option<String>, Option<String>, Option<u8>) {
    let Some(value) = headers
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
    else {
        return (None, None, None);
    };

    let mut parts = value.split('-');
    let (Some("00"), Some(trace_id), Some(span_id), Some(flags)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return (None, None, None);
    };

    // Version 00 has exactly four fields, and W3C forbids the all-zero trace
    // and span ids. OTel would reject those too, which would silently start a
    // new trace instead of joining the gateway's.
    let valid = parts.next().is_none()
        && trace_id.len() == 32
        && span_id.len() == 16
        && flags.len() == 2
        && trace_id
            .chars()
            .all(|c| c.is_ascii_hexdigit())
        && span_id
            .chars()
            .all(|c| c.is_ascii_hexdigit())
        && flags
            .chars()
            .all(|c| c.is_ascii_hexdigit())
        && trace_id.chars().any(|c| c != '0')
        && span_id.chars().any(|c| c != '0');

    let Some(flags) = valid
        .then(|| u8::from_str_radix(flags, 16).ok())
        .flatten()
    else {
        return (None, None, None);
    };

    (
        Some(trace_id.to_ascii_lowercase()),
        Some(span_id.to_ascii_lowercase()),
        Some(flags),
    )
}

fn idempotency(headers: &HeaderMap, body: &CreateJob) -> Result<Option<Idempotency>, ApiError> {
    let Some(value) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let key = value
        .to_str()
        .map_err(|_| ApiError::bad_request("`Idempotency-Key` must be ASCII"))?;

    if key.is_empty() || key.chars().count() > 128 {
        return Err(ApiError::bad_request(
            "`Idempotency-Key` must be 1..=128 characters",
        ));
    }

    Ok(Some(Idempotency {
        key: key.to_owned(),
        request_hash: request_hash(body)?,
    }))
}

fn request_hash(body: &CreateJob) -> Result<[u8; 32], ApiError> {
    use sha2::Digest as _;

    // `serde_json::Map` is a `BTreeMap` by default, so this is canonical for
    // the same request regardless of key insertion order.
    let material = serde_json::json!({
        "type": body.job_type,
        "input": body.input,
        "customer_id": body.customer_id,
    });
    let bytes = serde_json::to_vec(&material)
        .map_err(|_| ApiError::internal("could not hash the request"))?;

    let mut hash = [0_u8; 32];
    hash.copy_from_slice(&sha2::Sha256::digest(&bytes));

    Ok(hash)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "job not found")
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }

    fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "runtime dependency unavailable",
        )
    }
}

impl From<ApprovalError> for ApiError {
    fn from(error: ApprovalError) -> Self {
        match error {
            ApprovalError::NotFound => Self::not_found(),
            ApprovalError::Invalid(_) => Self::bad_request("invalid approval"),
            ApprovalError::AlreadyDecided
            | ApprovalError::Expired
            | ApprovalError::Revoked
            | ApprovalError::AlreadyRevoked
            | ApprovalError::OutcomeAlreadyRecorded
            | ApprovalError::NotApproved
            | ApprovalError::AlreadyConsumed => Self::conflict("approval is not actionable"),
        }
    }
}

impl From<ApprovalStoreError> for ApiError {
    fn from(error: ApprovalStoreError) -> Self {
        match error {
            ApprovalStoreError::Approval(error) => error.into(),
            ApprovalStoreError::LeaseLost => Self::conflict("the job claim was lost"),
            ApprovalStoreError::SelfApproval => {
                Self::forbidden("the requester cannot approve their own action")
            }
            ApprovalStoreError::Corrupt(_) => Self::internal("stored approval is inconsistent"),
            ApprovalStoreError::Store(_) => Self::unavailable(),
        }
    }
}

impl From<AdmissionError> for ApiError {
    fn from(error: AdmissionError) -> Self {
        match error {
            AdmissionError::Approval(error) => error.into(),
            AdmissionError::Domain(error) => error.into(),
            AdmissionError::Job(error) => error.into(),
            AdmissionError::NotAwaiting => Self::conflict("job is not awaiting approval"),
            AdmissionError::NotRunning => Self::conflict("job is not running"),
            AdmissionError::Requester => Self::forbidden("requester does not own the job"),
            AdmissionError::SelfApproval => {
                Self::forbidden("the requester cannot approve their own action")
            }
            AdmissionError::Database(_) => Self::unavailable(),
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Missing => Self::unauthorized("missing authorization"),
            AuthError::Invalid => Self::unauthorized("invalid token"),
            AuthError::Unavailable => Self::unavailable(),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound => Self::not_found(),
            StoreError::Conflict { from, to } => {
                Self::conflict(format!("cannot move a job from {from:?} to {to:?}"))
            }
            StoreError::IdempotencyConflict => {
                Self::conflict("idempotency key was reused with a different request")
            }
            StoreError::TenantJobLimit => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "tenant_job_limit",
                "tenant has too many active jobs",
            ),
            StoreError::LeaseLost => Self::conflict("the job is owned by another worker"),
            StoreError::Store(_) | StoreError::Json(_) => {
                metrics::counter!(metric_names::STORE_ERRORS_TOTAL).increment(1);
                tracing::warn!("job store request failed");
                Self::unavailable()
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(ErrorView {
            code: self.code,
            message: self.message,
        });
        let mut response = (self.status, body).into_response();

        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }

        response
    }
}

#[cfg(test)]
mod tests;
