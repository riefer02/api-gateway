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
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            let _ = metrics::set_global_recorder(recorder);
            handle
        })
        .clone()
}

fn app_with_sink() -> (Router, Arc<crate::evidence::RecordingSink>) {
    app_with_heartbeat(Heartbeat::new())
}

fn test_tokens() -> Arc<dyn TokenValidator> {
    Arc::new(StaticValidator::new([
        ("alpha".to_owned(), claims("acme", "user-1")),
        ("beta".to_owned(), claims("other", "user-2")),
        (
            "delta-other".to_owned(),
            claims_with_customer("acme", "user-4", "customer-2"),
        ),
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
    ]))
}

fn state_with_sink() -> (AppState, Arc<crate::evidence::RecordingSink>) {
    state_with_policy(test_tokens(), Heartbeat::new(), ApprovalPolicy::default())
}

fn app_with_heartbeat(heartbeat: Heartbeat) -> (Router, Arc<crate::evidence::RecordingSink>) {
    app_with_validator(test_tokens(), heartbeat)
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
    let (state, evidence) = state_with_policy(tokens, heartbeat, policy);
    (router(state), evidence)
}

fn state_with_policy(
    tokens: Arc<dyn TokenValidator>,
    heartbeat: Heartbeat,
    policy: ApprovalPolicy,
) -> (AppState, Arc<crate::evidence::RecordingSink>) {
    let evidence = Arc::new(crate::evidence::RecordingSink::new());

    let state = AppState {
        store: Arc::new(InMemoryJobStore::new()),
        approvals: Arc::new(crate::store::InMemoryApprovalStore::new()),
        approval_feed: None,
        reconciliation: None,
        admission: None,
        policy,
        tokens,
        evidence: evidence.clone(),
        environment: "test".to_owned(),
        provenance: None,
        max_body_bytes: 1_048_576,
        metrics: test_metrics(),
        heartbeat,
        worker_stale: Duration::from_secs(60),
    };

    (state, evidence)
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

#[tokio::test]
async fn job_provenance_comes_from_deployment_and_survives_config_change() {
    let (mut state, evidence) =
        state_with_policy(test_tokens(), Heartbeat::new(), ApprovalPolicy::default());
    state.provenance = Some(crate::domain::job::Provenance {
        model_id: "executor-v1".to_owned(),
        prompt_revision: "prompt-v1".to_owned(),
        policy_version: "policy-v1".to_owned(),
    });
    let first = router(state.clone());
    let spoof = post_with(
        "alpha",
        None,
        r#"{"type":"report.generate","input":{},"provenance":{}}"#,
    );
    assert_eq!(
        first
            .clone()
            .oneshot(spoof)
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let created = first
        .oneshot(post_job(Some("alpha")))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["provenance"]["prompt_revision"], "prompt-v1");
    assert_eq!(evidence.last().unwrap()["provenance"], body["provenance"]);

    state
        .provenance
        .as_mut()
        .unwrap()
        .prompt_revision = "prompt-v2".to_owned();
    let old = state
        .store
        .get(
            "acme",
            Uuid::parse_str(body["id"].as_str().unwrap()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old.provenance.unwrap().prompt_revision, "prompt-v1");
    assert_eq!(
        router(state)
            .oneshot(post_job(Some("alpha")))
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        evidence.last().unwrap()["provenance"]["prompt_revision"],
        "prompt-v2"
    );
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
async fn readiness_returns_unavailable_when_the_database_probe_stalls() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a listener that never completes a database handshake");
    let database = format!(
        "postgres://test@{}/test?sslmode=disable",
        listener
            .local_addr()
            .expect("listener address")
    );
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(10))
        .connect_lazy(&database)
        .expect("build a pool for the stalled database");
    let (mut state, _) = state_with_sink();
    state.store = Arc::new(crate::store::postgres::PgJobStore::new(pool));

    let response = tokio::time::timeout(
        Duration::from_secs(2),
        router(state).oneshot(
            Request::get("/ready")
                .body(Body::empty())
                .expect("request"),
        ),
    )
    .await
    .expect("readiness has its own deadline")
    .expect("response");

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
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
async fn operational_endpoints_are_not_on_the_job_api_router() {
    let (state, _) = state_with_sink();
    let api = api_router(state.clone());
    let ops = ops_router(state);

    for path in ["/health", "/ready", "/metrics", "/dashboard"] {
        let response = api
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("api response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path} leaked");
    }

    let response = ops
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("ops response");
    assert_eq!(response.status(), StatusCode::OK);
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
        .clone()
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

    let orphan_cursor = app
        .oneshot(
            Request::builder()
                .uri("/approvals/export?after_id=00000000-0000-0000-0000-000000000001")
                .header("authorization", "Bearer approver")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("orphan cursor");
    assert_eq!(orphan_cursor.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_malformed_decision_body_uses_the_error_envelope() {
    let (app, _) = app_with_sink();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/approvals/00000000-0000-0000-0000-000000000001/decision")
                .header("authorization", "Bearer approver")
                .body(Body::from("not json"))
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
    let app = app();
    for (method, uri) in [
        ("GET", "/approvals"),
        ("GET", "/approvals/reconciliation"),
        ("POST", "/approvals/invalid/items/invalid/reconcile"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("authorization", "Bearer alpha")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }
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
    let (app, evidence) = app_with_sink();
    let first = app
        .clone()
        .oneshot(post_with("alpha", Some("k1"), IDEMPOTENT_BODY))
        .await
        .expect("first");
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    assert_eq!(first.headers()["x-runtime-job-created"], "true");
    let first_id = first.headers()["x-runtime-job-id"].clone();
    let first_body = to_bytes(first.into_body(), 16_384)
        .await
        .expect("body");
    let first_body: serde_json::Value = serde_json::from_slice(&first_body).expect("json");

    let replay = app
        .oneshot(post_with("alpha", Some("k1"), IDEMPOTENT_BODY))
        .await
        .expect("replay");
    assert_eq!(replay.status(), StatusCode::ACCEPTED);
    assert_eq!(replay.headers()["x-runtime-job-created"], "false");
    assert_eq!(replay.headers()["x-runtime-job-id"], first_id);
    let replay_body = to_bytes(replay.into_body(), 16_384)
        .await
        .expect("body");
    let replay_body: serde_json::Value = serde_json::from_slice(&replay_body).expect("json");

    assert_eq!(first_body["id"], replay_body["id"]);
    assert_eq!(evidence.event_types(), ["runtime.job.accepted"]);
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
async fn a_job_is_not_readable_by_another_subject_in_the_same_tenant() {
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

    let other = app
        .clone()
        .oneshot(get_job("gamma", &id))
        .await
        .expect("other");
    assert_eq!(other.status(), StatusCode::NOT_FOUND);

    let approver = app
        .oneshot(get_job("approver", &id))
        .await
        .expect("approver");
    assert_eq!(approver.status(), StatusCode::OK);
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

#[tokio::test]
async fn job_replay_and_owner_access_require_the_effective_customer() {
    let app = app();
    let first = app
        .clone()
        .oneshot(post_with("delta", Some("k1"), IDEMPOTENT_BODY))
        .await
        .expect("create");
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let body = to_bytes(first.into_body(), 16_384)
        .await
        .expect("body");
    let job: serde_json::Value = serde_json::from_slice(&body).expect("job");
    let id = job["id"].as_str().expect("id");
    let conflict = app
        .clone()
        .oneshot(post_with("delta-other", Some("k1"), IDEMPOTENT_BODY))
        .await
        .expect("replay");
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let read = app
        .oneshot(get_job("delta-other", id))
        .await
        .expect("read");
    assert_eq!(read.status(), StatusCode::NOT_FOUND);
}
