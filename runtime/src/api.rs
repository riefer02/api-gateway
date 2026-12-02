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
    pub admission: Option<Arc<dyn AdmissionStore>>,
    pub policy: ApprovalPolicy,
    pub tokens: Arc<dyn TokenValidator>,
    pub evidence: Arc<dyn EvidenceSink>,
    pub environment: String,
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

pub fn router(state: AppState) -> Router {
    let max_body_bytes = state.max_body_bytes;

    Router::new()
        .route("/dashboard", get(crate::dashboard::page))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics_endpoint))
        .route("/jobs", post(create_job))
        .route("/jobs/{id}", get(get_job).delete(cancel_job))
        .route("/jobs/{id}/approvals", get(job_approvals))
        .route("/approvals", get(pending_approvals))
        .route("/approvals/export", get(export_approvals))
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
    let Json(body) = body.map_err(|rejection| {
        // The contract documents 400 and 413 only. Extractor rejections also
        // carry 415/422; collapsing them keeps the published surface honest.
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
    })?;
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
        idempotency,
    };

    let (job, _approval) = if requires_approval {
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
        let (job, approval) = admission
            .create_with_approval(new, spec)
            .await?;
        emit_approval(
            &state,
            &job,
            &approval,
            "requested",
            "runtime.job.approval_requested",
            job.actor.clone(),
            0,
        );
        metrics::counter!(metric_names::APPROVALS_REQUESTED_TOTAL).increment(1);
        (job, Some(approval))
    } else {
        (state.store.create(new).await?, None)
    };

    if job.state != crate::domain::JobState::AwaitingApproval {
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

    Ok((
        StatusCode::ACCEPTED,
        [(axum::http::header::LOCATION, location)],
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
    before: Option<String>,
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
    let before = query
        .before
        .as_deref()
        .map(|value| {
            time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
                .map_err(|_| ApiError::bad_request("`before` must be RFC 3339"))
        })
        .transpose()?;
    Ok(Json(
        state
            .approvals
            .export(&claims.tenant_id, before, query.limit)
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
    Json(body): Json<DecisionRequest>,
) -> Result<Response, ApiError> {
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
    Json(body): Json<DecisionRequest>,
) -> Result<Json<crate::domain::ApprovalRecord>, ApiError> {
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
    Json(body): Json<RevokeRequest>,
) -> Result<Response, ApiError> {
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

    Ok((StatusCode::ACCEPTED, Json(JobView::from(job))).into_response())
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

    Ok(Json(JobView::from(job)))
}

async fn cancel_job(
    State(state): State<AppState>,
    Authenticated(claims): Authenticated,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id(&id)?;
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
            AdmissionError::MissingApproval => {
                Self::conflict("existing job has no approval record")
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
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    use crate::{auth::StaticValidator, store::memory::InMemoryJobStore};

    fn claims(tenant: &str, subject: &str) -> Claims {
        Claims {
            issuer: "https://issuer.test".to_owned(),
            subject: subject.to_owned(),
            tenant_id: tenant.to_owned(),
            customer_id: None,
            parent_request_id: Some("req-test".to_owned()),
            scopes: Vec::new(),
            roles: Vec::new(),
            actor: None,
        }
    }

    fn claims_with_customer(tenant: &str, subject: &str, customer: &str) -> Claims {
        Claims {
            customer_id: Some(customer.to_owned()),
            ..claims(tenant, subject)
        }
    }

    fn claims_with(tenant: &str, subject: &str, roles: &[&str], scopes: &[&str]) -> Claims {
        Claims {
            roles: roles
                .iter()
                .map(|role| (*role).to_owned())
                .collect(),
            scopes: scopes
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect(),
            ..claims(tenant, subject)
        }
    }

    fn app() -> Router {
        app_with_sink().0
    }

    fn test_metrics() -> PrometheusHandle {
        use std::sync::OnceLock;

        static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

        HANDLE
            .get_or_init(|| {
                let recorder =
                    metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
                let handle = recorder.handle();
                let _ = metrics::set_global_recorder(recorder);
                handle
            })
            .clone()
    }

    fn app_with_sink() -> (Router, Arc<crate::evidence::RecordingSink>) {
        app_with_heartbeat(Heartbeat::new())
    }

    fn app_with_heartbeat(heartbeat: Heartbeat) -> (Router, Arc<crate::evidence::RecordingSink>) {
        let tokens = StaticValidator::new([
            ("alpha".to_owned(), claims("acme", "user-1")),
            ("beta".to_owned(), claims("other", "user-2")),
            ("gamma".to_owned(), claims("acme", "user-3")),
            (
                "delta".to_owned(),
                claims_with_customer("acme", "user-4", "customer-1"),
            ),
            (
                "approver".to_owned(),
                claims_with("acme", "approver-1", &["approver"], &[]),
            ),
            (
                "scoped".to_owned(),
                claims_with("acme", "user-5", &[], &["data:read"]),
            ),
        ]);

        app_with_validator(Arc::new(tokens), heartbeat)
    }

    fn app_with_validator(
        tokens: Arc<dyn TokenValidator>,
        heartbeat: Heartbeat,
    ) -> (Router, Arc<crate::evidence::RecordingSink>) {
        app_with_policy(tokens, heartbeat, ApprovalPolicy::default())
    }

    fn app_with_policy(
        tokens: Arc<dyn TokenValidator>,
        heartbeat: Heartbeat,
        policy: ApprovalPolicy,
    ) -> (Router, Arc<crate::evidence::RecordingSink>) {
        let evidence = Arc::new(crate::evidence::RecordingSink::new());

        let app = router(AppState {
            store: Arc::new(InMemoryJobStore::new()),
            approvals: Arc::new(crate::store::InMemoryApprovalStore::new()),
            admission: None,
            policy,
            tokens,
            evidence: evidence.clone(),
            environment: "test".to_owned(),
            max_body_bytes: 1_048_576,
            metrics: test_metrics(),
            heartbeat,
            worker_stale: Duration::from_secs(60),
        });

        (app, evidence)
    }

    fn post_job(token: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/jobs")
            .header("content-type", "application/json");

        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }

        builder
            .body(Body::from(
                r#"{"type":"report.generate","input":{"secret":"not-a-response"}}"#,
            ))
            .expect("request")
    }

    fn post_with(token: &str, key: Option<&str>, body: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/jobs")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json");

        if let Some(key) = key {
            builder = builder.header("idempotency-key", key);
        }

        builder
            .body(Body::from(body.to_owned()))
            .expect("request")
    }

    fn get_job(token: &str, id: &str) -> Request<Body> {
        Request::builder()
            .uri(format!("/jobs/{id}"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("request")
    }

    #[tokio::test]
    async fn ready_checks_the_store() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_endpoint_renders_runtime_counters() {
        let (app, _) = app_with_sink();
        let created = app
            .clone()
            .oneshot(post_with("alpha", Some("metrics-1"), IDEMPOTENT_BODY))
            .await
            .expect("created");
        assert_eq!(created.status(), StatusCode::ACCEPTED);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("metrics");

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1_048_576)
            .await
            .expect("body");
        let text = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(text.contains("runtime_jobs_accepted_total"));
    }

    struct UnreadyValidator;

    #[async_trait::async_trait]
    impl TokenValidator for UnreadyValidator {
        async fn validate(&self, _token: &str) -> Result<Claims, AuthError> {
            Err(AuthError::Unavailable)
        }

        fn ready(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn readiness_fails_before_the_jwks_has_loaded() {
        let (app, _) = app_with_validator(Arc::new(UnreadyValidator), Heartbeat::new());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a replica that cannot validate tokens must stay out of rotation"
        );
    }

    #[tokio::test]
    async fn readiness_fails_when_the_worker_heartbeat_is_stale() {
        let (app, _) = app_with_heartbeat(Heartbeat::with_age(Duration::from_secs(120)));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn an_all_zero_trace_context_is_ignored() {
        let (app, evidence) = app_with_sink();
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jobs")
                    .header("authorization", "Bearer alpha")
                    .header("content-type", "application/json")
                    .header(
                        "traceparent",
                        "00-00000000000000000000000000000000-0000000000000000-01",
                    )
                    .body(Body::from(IDEMPOTENT_BODY))
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let event = evidence.last().expect("evidence");
        assert!(
            event.get("trace_id").is_none(),
            "an invalid parent must not be persisted as a join key"
        );
    }

    #[tokio::test]
    async fn admission_persists_w3c_trace_context() {
        let (app, evidence) = app_with_sink();
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jobs")
                    .header("authorization", "Bearer alpha")
                    .header("content-type", "application/json")
                    .header(
                        "traceparent",
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .body(Body::from(IDEMPOTENT_BODY))
                    .unwrap(),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let event = evidence.last().expect("accepted event");
        assert_eq!(event["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(event["span_id"], "00f067aa0ba902b7");
    }

    #[tokio::test]
    async fn admission_and_cancellation_emit_evidence() {
        let (app, evidence) = app_with_sink();

        let created = app
            .clone()
            .oneshot(post_with("alpha", Some("k1"), IDEMPOTENT_BODY))
            .await
            .expect("created");
        assert_eq!(created.status(), StatusCode::ACCEPTED);
        let body = to_bytes(created.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let id = body["id"]
            .as_str()
            .expect("id")
            .to_owned();

        let cancelled = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/jobs/{id}"))
                    .header("authorization", "Bearer alpha")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("cancelled");
        assert_eq!(cancelled.status(), StatusCode::ACCEPTED);

        assert_eq!(
            evidence.event_types(),
            ["runtime.job.accepted", "runtime.job.cancelled"]
        );
    }

    #[tokio::test]
    async fn a_repeated_cancellation_does_not_duplicate_evidence() {
        let (app, evidence) = app_with_sink();

        let created = app
            .clone()
            .oneshot(post_with("alpha", Some("k2"), IDEMPOTENT_BODY))
            .await
            .expect("created");
        let body = to_bytes(created.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let id = body["id"]
            .as_str()
            .expect("id")
            .to_owned();

        for _ in 0..2 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("DELETE")
                        .uri(format!("/jobs/{id}"))
                        .header("authorization", "Bearer alpha")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .expect("cancel");
            assert_eq!(response.status(), StatusCode::ACCEPTED);
        }

        assert_eq!(
            evidence.event_types(),
            ["runtime.job.accepted", "runtime.job.cancelled"]
        );
    }

    #[tokio::test]
    async fn approval_export_requires_an_approver_role() {
        let (app, _) = app_with_sink();
        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/approvals/export")
                    .header("authorization", "Bearer alpha")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("denied");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let allowed = app
            .oneshot(
                Request::builder()
                    .uri("/approvals/export?limit=10")
                    .header("authorization", "Bearer approver")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("allowed");
        assert_eq!(allowed.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn approval_queue_requires_an_approver_role() {
        let (app, _) = app_with_sink();

        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/approvals")
                    .header("authorization", "Bearer alpha")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("denied");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let allowed = app
            .oneshot(
                Request::builder()
                    .uri("/approvals")
                    .header("authorization", "Bearer approver")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("allowed");
        assert_eq!(allowed.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn admission_requires_the_action_scope() {
        let tokens = StaticValidator::new([
            ("alpha".to_owned(), claims("acme", "user-1")),
            (
                "scoped".to_owned(),
                claims_with("acme", "user-1", &[], &["invoice:write"]),
            ),
        ]);
        let mut action_scopes = HashMap::new();
        action_scopes.insert(
            "report.generate".to_owned(),
            vec!["invoice:write".to_owned()],
        );
        let policy = ApprovalPolicy {
            action_scopes,
            ..ApprovalPolicy::default()
        };
        let (app, _) = app_with_policy(Arc::new(tokens), Heartbeat::new(), policy);

        let denied = app
            .clone()
            .oneshot(post_with("alpha", None, IDEMPOTENT_BODY))
            .await
            .expect("denied");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let allowed = app
            .oneshot(post_with("scoped", None, IDEMPOTENT_BODY))
            .await
            .expect("allowed");
        assert_eq!(allowed.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn a_gated_job_type_requires_the_admission_store() {
        let policy = ApprovalPolicy {
            types: ["report.generate".to_owned()]
                .into_iter()
                .collect(),
            ..ApprovalPolicy::default()
        };
        let (app, _) = app_with_policy(
            Arc::new(StaticValidator::new([(
                "alpha".to_owned(),
                claims("acme", "user-1"),
            )])),
            Heartbeat::new(),
            policy,
        );

        let response = app
            .oneshot(post_with("alpha", None, IDEMPOTENT_BODY))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn admission_requires_the_configured_scope() {
        let tokens = StaticValidator::new([
            ("alpha".to_owned(), claims("acme", "user-1")),
            (
                "scoped".to_owned(),
                claims_with("acme", "user-1", &[], &["data:read"]),
            ),
        ]);
        let policy = ApprovalPolicy {
            required_scopes: vec!["data:read".to_owned()],
            ..ApprovalPolicy::default()
        };
        let (app, _) = app_with_policy(Arc::new(tokens), Heartbeat::new(), policy);

        let denied = app
            .clone()
            .oneshot(post_with("alpha", None, IDEMPOTENT_BODY))
            .await
            .expect("denied");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let allowed = app
            .oneshot(post_with("scoped", None, IDEMPOTENT_BODY))
            .await
            .expect("allowed");
        assert_eq!(allowed.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn the_dashboard_is_public_and_hardened() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/dashboard")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("content-security-policy")
                .and_then(|value| value.to_str().ok()),
            Some(
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; \
                 connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; \
                 frame-ancestors 'none'"
            )
        );
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
    }

    #[tokio::test]
    async fn health_is_public() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn creating_a_job_requires_a_token() {
        let response = app()
            .oneshot(post_job(None))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer")
        );
    }

    #[tokio::test]
    async fn approval_endpoints_require_the_approver_role() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/approvals")
                    .header("authorization", "Bearer alpha")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_missing_content_type_is_a_bad_request() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jobs")
                    .header("authorization", "Bearer alpha")
                    .body(Body::from(IDEMPOTENT_BODY))
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "the contract documents 400 and 413 only"
        );
    }

    #[tokio::test]
    async fn authentication_precedes_body_parsing() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"type":"report.generate""#))
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "an unauthenticated caller must not reach JSON parsing"
        );
    }

    #[tokio::test]
    async fn oversized_body_is_payload_too_large() {
        let oversized = "x".repeat(1_048_577);
        let response = app()
            .oneshot(post_with("alpha", None, &oversized))
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let body = to_bytes(response.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(body["code"], "payload_too_large");
    }

    #[tokio::test]
    async fn malformed_json_uses_the_error_envelope() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jobs")
                    .header("authorization", "Bearer alpha")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"type":"report.generate""#))
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body = to_bytes(response.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(body["code"], "bad_request");
    }

    #[tokio::test]
    async fn creating_a_job_returns_202_and_a_location() {
        let response = app()
            .oneshot(post_job(Some("alpha")))
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let location = response
            .headers()
            .get(axum::http::header::LOCATION)
            .expect("location")
            .to_str()
            .expect("ascii location")
            .to_owned();
        assert!(location.starts_with("/jobs/"));

        let body = to_bytes(response.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");

        assert_eq!(body["type"], "report.generate");
        assert_eq!(body["state"], "queued");
        assert_eq!(body["parent_request_id"], "req-test");
        assert!(
            body.get("input").is_none(),
            "job input must not be returned"
        );
    }

    #[tokio::test]
    async fn a_job_is_visible_only_inside_its_tenant() {
        let app = app();
        let created = app
            .clone()
            .oneshot(post_job(Some("alpha")))
            .await
            .expect("response");
        let body = to_bytes(created.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let id = body["id"]
            .as_str()
            .expect("id")
            .to_owned();

        let own = app
            .clone()
            .oneshot(get_job("alpha", &id))
            .await
            .expect("response");
        assert_eq!(own.status(), StatusCode::OK);

        let other = app
            .oneshot(get_job("beta", &id))
            .await
            .expect("response");
        assert_eq!(other.status(), StatusCode::NOT_FOUND);
    }

    const IDEMPOTENT_BODY: &str = r#"{"type":"report.generate","input":{}}"#;

    #[tokio::test]
    async fn a_customer_outside_the_token_grant_is_forbidden() {
        let app = app();
        let allowed = app
            .clone()
            .oneshot(post_with(
                "delta",
                None,
                r#"{"type":"report.generate","input":{},"customer_id":"customer-1"}"#,
            ))
            .await
            .expect("allowed");
        assert_eq!(allowed.status(), StatusCode::ACCEPTED);

        let denied = app
            .oneshot(post_with(
                "delta",
                None,
                r#"{"type":"report.generate","input":{},"customer_id":"customer-2"}"#,
            ))
            .await
            .expect("denied");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_token_customer_is_used_when_the_body_omits_it() {
        let response = app()
            .oneshot(post_with("delta", None, IDEMPOTENT_BODY))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let body = to_bytes(response.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(body["customer_id"], "customer-1");
    }

    #[tokio::test]
    async fn the_job_type_must_match_the_contract_pattern() {
        let response = app()
            .oneshot(post_with(
                "alpha",
                None,
                r#"{"type":"Bad Type","input":{}}"#,
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_input_must_be_an_object() {
        let response = app()
            .oneshot(post_with(
                "alpha",
                None,
                r#"{"type":"report.generate","input":42}"#,
            ))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn an_overlong_customer_id_is_a_bad_request() {
        let body = format!(
            r#"{{"type":"report.generate","input":{{}},"customer_id":"{}"}}"#,
            "c".repeat(129)
        );
        let response = app()
            .oneshot(post_with("alpha", None, &body))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_bearer_scheme_is_case_insensitive() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/jobs")
                    .header("authorization", "bearer alpha")
                    .header("content-type", "application/json")
                    .body(Body::from(IDEMPOTENT_BODY))
                    .unwrap(),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn a_replayed_idempotency_key_returns_the_same_job() {
        let app = app();
        let first = app
            .clone()
            .oneshot(post_with("alpha", Some("k1"), IDEMPOTENT_BODY))
            .await
            .expect("first");
        assert_eq!(first.status(), StatusCode::ACCEPTED);
        let first_body = to_bytes(first.into_body(), 16_384)
            .await
            .expect("body");
        let first_body: serde_json::Value = serde_json::from_slice(&first_body).expect("json");

        let replay = app
            .oneshot(post_with("alpha", Some("k1"), IDEMPOTENT_BODY))
            .await
            .expect("replay");
        assert_eq!(replay.status(), StatusCode::ACCEPTED);
        let replay_body = to_bytes(replay.into_body(), 16_384)
            .await
            .expect("body");
        let replay_body: serde_json::Value = serde_json::from_slice(&replay_body).expect("json");

        assert_eq!(first_body["id"], replay_body["id"]);
    }

    #[tokio::test]
    async fn a_replayed_key_with_a_different_body_is_a_conflict() {
        let app = app();
        let first = app
            .clone()
            .oneshot(post_with("alpha", Some("k1"), IDEMPOTENT_BODY))
            .await
            .expect("first");
        assert_eq!(first.status(), StatusCode::ACCEPTED);

        let conflict = app
            .oneshot(post_with(
                "alpha",
                Some("k1"),
                r#"{"type":"report.generate","input":{"x":1}}"#,
            ))
            .await
            .expect("conflict");
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        let body = to_bytes(conflict.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(body["code"], "conflict");
    }

    #[tokio::test]
    async fn an_idempotency_key_is_scoped_to_the_principal() {
        let app = app();
        let first = app
            .clone()
            .oneshot(post_with("alpha", Some("k1"), IDEMPOTENT_BODY))
            .await
            .expect("first");
        // `gamma` is a second subject in the same tenant as `alpha`.
        let second = app
            .oneshot(post_with("gamma", Some("k1"), IDEMPOTENT_BODY))
            .await
            .expect("second");

        assert_eq!(first.status(), StatusCode::ACCEPTED);
        assert_eq!(second.status(), StatusCode::ACCEPTED);

        let first_body = to_bytes(first.into_body(), 16_384)
            .await
            .expect("body");
        let second_body = to_bytes(second.into_body(), 16_384)
            .await
            .expect("body");
        let first_body: serde_json::Value = serde_json::from_slice(&first_body).expect("json");
        let second_body: serde_json::Value = serde_json::from_slice(&second_body).expect("json");

        assert_ne!(first_body["id"], second_body["id"]);
    }

    #[tokio::test]
    async fn cancelling_a_queued_job_returns_the_terminal_state() {
        let app = app();
        let created = app
            .clone()
            .oneshot(post_job(Some("alpha")))
            .await
            .expect("response");
        let body = to_bytes(created.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let id = body["id"]
            .as_str()
            .expect("id")
            .to_owned();

        let cancelled = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/jobs/{id}"))
                    .header("authorization", "Bearer alpha")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");

        assert_eq!(cancelled.status(), StatusCode::ACCEPTED);
        let body = to_bytes(cancelled.into_body(), 16_384)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(body["state"], "cancelled");
    }
}
