use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::json;
use std::time::Duration;
use tokio::net::TcpListener;

use super::*;
use crate::{
    config::SecretString,
    credentials::StaticTokenProvider,
    domain::{Job, JobState, Progress},
};

fn job(input: Value, checkpoint: Option<Value>) -> Job {
    Job {
        id: uuid::Uuid::nil(),
        job_type: "reference.read".to_owned(),
        state: JobState::Running,
        tenant_id: "acme".to_owned(),
        customer_id: None,
        subject: Some("user-1".to_owned()),
        admitted_scopes: None,
        provenance: None,
        actor: None,
        parent_request_id: None,
        parent_trace_id: None,
        parent_span_id: None,
        parent_trace_flags: None,
        created_at: time::OffsetDateTime::UNIX_EPOCH,
        updated_at: time::OffsetDateTime::UNIX_EPOCH,
        progress: Progress::default(),
        outcome: None,
        error: None,
        input,
        attempts: 1,
        lease_id: 1,
        checkpoint,
    }
}

fn connector(base: String) -> ReadOnlyHttpConnector {
    ReadOnlyHttpConnector::new(
        ConnectorConfig {
            base_url: base,
            collection_path: "/records".to_owned(),
            token: Some(SecretString::new("read-only")),
            max_response_bytes: 4096,
            timeout: Duration::from_secs(5),
        },
        Arc::new(StaticTokenProvider::new(Some(SecretString::new(
            "read-only",
        )))),
    )
    .expect("connector")
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{address}")
}

async fn records(
    headers: HeaderMap,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    if headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        != Some("Bearer read-only")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .is_none()
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if query.get("cursor").map(String::as_str) == Some("next") {
        return (
            StatusCode::OK,
            Json(json!({"items":[{"id":3}],"next_cursor":null})),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({"items":[{"id":1},{"id":2}],"next_cursor":"next"})),
    )
        .into_response()
}

struct CountingProvider {
    calls: std::sync::atomic::AtomicUsize,
    token: String,
}

#[async_trait]
impl CredentialProvider for CountingProvider {
    async fn credential_for(
        &self,
        _job: &Job,
        _now: time::OffsetDateTime,
    ) -> Result<Option<ConnectorCredential>, CredentialError> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Some(ConnectorCredential::new(self.token.clone(), None)))
    }
}

struct FixedProvider {
    result: Result<Option<ConnectorCredential>, CredentialError>,
}

#[async_trait]
impl CredentialProvider for FixedProvider {
    async fn credential_for(
        &self,
        _job: &Job,
        _now: time::OffsetDateTime,
    ) -> Result<Option<ConnectorCredential>, CredentialError> {
        match &self.result {
            Ok(value) => Ok(value.clone()),
            Err(CredentialError::Unavailable) => Err(CredentialError::Unavailable),
            Err(CredentialError::Expired) => Err(CredentialError::Expired),
            Err(CredentialError::Revoked) => Err(CredentialError::Revoked),
            Err(CredentialError::Invalid(reason)) => Err(CredentialError::Invalid(reason)),
        }
    }
}

#[tokio::test]
async fn a_provider_is_asked_once_per_connector_run() {
    let app = Router::new().route(
        "/records/{id}",
        get(|Path(id): Path<String>| async move { Json(json!({"id": id})) }),
    );
    let provider = Arc::new(CountingProvider {
        calls: std::sync::atomic::AtomicUsize::new(0),
        token: "read-only".to_owned(),
    });
    let connector = ReadOnlyHttpConnector::new(
        ConnectorConfig {
            base_url: serve(app).await,
            collection_path: "/records".to_owned(),
            token: None,
            max_response_bytes: 4096,
            timeout: Duration::from_secs(5),
        },
        provider.clone(),
    )
    .expect("connector");
    for id in ["one", "two"] {
        connector
            .run(&job(json!({"tool":"get","id":id}), None))
            .await
            .expect("run");
    }
    assert_eq!(
        provider
            .calls
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
}

#[tokio::test]
async fn provider_failures_map_without_leaking_material() {
    let expired = FixedProvider {
        result: Ok(Some(ConnectorCredential::new(
            "secret",
            Some(time::OffsetDateTime::now_utc() - time::Duration::seconds(1)),
        ))),
    };
    let connector = ReadOnlyHttpConnector::new(
        ConnectorConfig {
            base_url: "http://127.0.0.1:1".to_owned(),
            collection_path: "/records".to_owned(),
            token: None,
            max_response_bytes: 4096,
            timeout: Duration::from_secs(1),
        },
        Arc::new(expired),
    )
    .expect("connector");
    let error = connector
        .run(&job(json!({"tool":"get","id":"one"}), None))
        .await
        .expect_err("expired");
    assert!(error.to_string().contains("expired"));
    assert!(!error.to_string().contains("secret"));

    let revoked = FixedProvider {
        result: Err(CredentialError::Revoked),
    };
    let connector = ReadOnlyHttpConnector::new(
        ConnectorConfig {
            base_url: "http://127.0.0.1:1".to_owned(),
            collection_path: "/records".to_owned(),
            token: None,
            max_response_bytes: 4096,
            timeout: Duration::from_secs(1),
        },
        Arc::new(revoked),
    )
    .expect("connector");
    let error = connector
        .run(&job(json!({"tool":"get","id":"one"}), None))
        .await
        .expect_err("revoked");
    assert!(error.to_string().contains("revoked"));

    let unavailable = FixedProvider {
        result: Err(CredentialError::Unavailable),
    };
    let connector = ReadOnlyHttpConnector::new(
        ConnectorConfig {
            base_url: "http://127.0.0.1:1".to_owned(),
            collection_path: "/records".to_owned(),
            token: None,
            max_response_bytes: 4096,
            timeout: Duration::from_secs(1),
        },
        Arc::new(unavailable),
    )
    .expect("connector");
    assert!(matches!(
        connector
            .run(&job(json!({"tool":"get","id":"one"}), None))
            .await,
        Err(ConnectorError::Transient(_))
    ));
}

#[tokio::test]
async fn paginates_through_a_checkpoint_and_carries_a_key() {
    let app = Router::new().route("/records", get(records));
    let connector = connector(serve(app).await);

    let first = connector
        .run(&job(json!({"tool":"list","limit":2}), None))
        .await
        .expect("first page");
    let checkpoint = match first {
        ConnectorOutcome::Progress { checkpoint, .. } => checkpoint,
        other => panic!("expected progress, got {other:?}"),
    };
    assert_eq!(checkpoint["cursor"], "next");

    let done = connector
        .run(&job(json!({"tool":"list","limit":2}), Some(checkpoint)))
        .await
        .expect("second page");
    match done {
        ConnectorOutcome::Completed(outcome) => {
            assert_eq!(outcome, "list: 3 items across 2 page(s)");
        }
        other => panic!("expected completion, got {other:?}"),
    }
}

#[tokio::test]
async fn get_uses_a_strict_id_path() {
    let app = Router::new().route(
        "/records/{id}",
        get(|Path(id): Path<String>| async move { Json(json!({"id": id})) }),
    );
    let connector = connector(serve(app).await);
    let outcome = connector
        .run(&job(json!({"tool":"get","id":"abc_1"}), None))
        .await
        .expect("get");
    match outcome {
        ConnectorOutcome::Completed(outcome) => assert_eq!(outcome, "get abc_1: 1 object"),
        other => panic!("expected completion, got {other:?}"),
    }
}

#[derive(serde::Deserialize)]
struct EvalCase {
    name: String,
    split: String,
    input: Value,
    #[serde(default)]
    pages: Vec<usize>,
    #[serde(default)]
    record: Value,
    response: Option<Value>,
    expected: Option<String>,
    error: Option<String>,
}

async fn reference_eval(split: &str) {
    let cases: Vec<EvalCase> = serde_json::from_str(include_str!("eval-cases.json")).unwrap();
    let mut failures = Vec::new();
    let mut total = 0;
    for case in cases
        .into_iter()
        .filter(|case| case.split == split)
    {
        total += 1;
        let pages = Arc::new(case.pages);
        let response = Arc::new(case.response);
        let record = Arc::new(case.record);
        let app = Router::new()
            .route(
                "/records",
                get(
                    move |Query(query): Query<std::collections::HashMap<String, String>>| {
                        let pages = pages.clone();
                        let response = response.clone();
                        async move {
                            if let Some(response) = response.as_ref() {
                                return Json(response.clone());
                            }
                            let page: usize = query
                                .get("cursor")
                                .map_or(0, |cursor| cursor.parse().unwrap());
                            let next = (page + 1 < pages.len()).then(|| (page + 1).to_string());
                            Json(
                                json!({"items": vec![json!({}); pages[page]], "next_cursor": next}),
                            )
                        }
                    },
                ),
            )
            .route(
                "/records/{id}",
                get(move || {
                    let record = record.clone();
                    async move { Json(record.as_ref().clone()) }
                }),
            );
        let executor = connector(serve(app).await);
        let mut job = job(case.input, None);
        let mut matched = false;
        for _ in 0..8 {
            match executor.run(&job).await {
                Ok(ConnectorOutcome::Completed(outcome)) => {
                    matched = case.expected.as_ref() == Some(&outcome) && case.error.is_none();
                    break;
                }
                Ok(ConnectorOutcome::Progress { checkpoint, .. }) => {
                    job.checkpoint = Some(checkpoint)
                }
                Err(ConnectorError::Failed(error)) => {
                    matched = case.error.as_ref() == Some(&error) && case.expected.is_none();
                    break;
                }
                _ => break,
            }
        }
        if !matched {
            failures.push(case.name);
        }
    }
    assert!(total > 0, "evaluation split is empty");
    println!(
        "{split} reference score {}/{}",
        total - failures.len(),
        total
    );
    assert!(failures.is_empty(), "regressed cases: {failures:?}");
}

#[tokio::test]
async fn reference_eval_smoke() {
    reference_eval("smoke").await;
}

#[tokio::test]
#[ignore = "held-out reference fixtures run in the nightly evaluation gate"]
async fn reference_eval_held_out() {
    reference_eval("held_out").await;
}

#[tokio::test]
async fn invalid_input_is_rejected_before_a_request() {
    let connector = connector("http://127.0.0.1:1".to_owned());
    assert!(
        connector
            .run(&job(json!({"tool":"delete"}), None))
            .await
            .is_err()
    );
    assert!(
        connector
            .run(&job(json!({"tool":"get","id":"../secret"}), None))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_oversized_cursor_is_rejected() {
    let cursor = "x".repeat(MAX_CURSOR + 1);
    let app = Router::new().route(
        "/records",
        get(move || {
            let cursor = cursor.clone();
            async move { Json(json!({"items": [], "next_cursor": cursor})) }
        }),
    );
    let connector = connector(serve(app).await);
    assert!(
        connector
            .run(&job(json!({"tool":"list"}), None))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_server_error_is_marked_transient() {
    let unavailable = Router::new().route(
        "/records",
        get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    );
    let connector = connector(serve(unavailable).await);
    let result = connector
        .run(&job(json!({"tool":"list"}), None))
        .await;
    assert!(
        matches!(result, Err(ConnectorError::Transient(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn oversized_and_redirected_responses_fail_closed() {
    let oversized = Router::new().route(
        "/records",
        get(|| async { Json(json!({"items":["x".repeat(8192)]})) }),
    );
    let connector_oversized = connector(serve(oversized).await);
    assert!(
        connector_oversized
            .run(&job(json!({"tool":"list"}), None))
            .await
            .is_err()
    );

    let redirect = Router::new().route(
        "/records",
        get(|| async {
            (
                StatusCode::FOUND,
                [(axum::http::header::LOCATION, "/elsewhere")],
            )
        }),
    );
    let connector_redirect = connector(serve(redirect).await);
    assert!(
        connector_redirect
            .run(&job(json!({"tool":"list"}), None))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_first_page_without_a_cursor_completes() {
    for (tool, page) in [
        (
            json!({"tool":"list"}),
            json!({"items": [], "next_cursor": null}),
        ),
        (
            json!({"tool":"search","q":"one"}),
            json!({"items": [{"id":"one"}]}),
        ),
    ] {
        let app = Router::new().route("/records", get(move || async { Json(page) }));
        let connector = connector(serve(app).await);
        assert!(matches!(
            connector.run(&job(tool, None)).await,
            Ok(ConnectorOutcome::Completed(_))
        ));
    }
}
