//! A deliberately small, read-only HTTP JSON connector.
//!
//! It is the reference shape for a real connector: one configured origin, an
//! explicit tool surface, GET only, no redirects, no caller-supplied hosts, a
//! bounded response, and a checkpoint for pagination. The configured token is
//! a dedicated read-only credential, never the gateway admin token.

use async_trait::async_trait;
use reqwest::{
    Client, Url,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    redirect::Policy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    config::ConnectorConfig,
    credentials::{ConnectorCredential, CredentialError, CredentialProvider},
    domain::{ActionIntent, Job, Progress},
    engine::{Connector, ConnectorError, ConnectorOutcome},
};

const MAX_PAGES: u32 = 10_000;
const MAX_CURSOR: usize = 1024;
const MAX_QUERY: usize = 256;
const MAX_ID: usize = 128;
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;

pub struct ReadOnlyHttpConnector {
    client: Client,
    base: Url,
    collection: String,
    credentials: std::sync::Arc<dyn CredentialProvider>,
    max_response_bytes: usize,
}

impl ReadOnlyHttpConnector {
    pub fn new(
        config: ConnectorConfig,
        credentials: std::sync::Arc<dyn CredentialProvider>,
    ) -> Result<Self, String> {
        let base = Url::parse(&config.base_url).map_err(|_| "invalid connector base URL")?;
        let client = Client::builder()
            .redirect(Policy::none())
            .timeout(config.timeout)
            .user_agent(concat!("api-runtime/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| {
                format!("could not build connector client: {}", error.without_url())
            })?;

        Ok(Self {
            client,
            base,
            collection: config.collection_path,
            credentials,
            max_response_bytes: config.max_response_bytes,
        })
    }

    fn url(&self, request: &ToolRequest, cursor: Option<&str>) -> Result<Url, ConnectorError> {
        let mut url = match request {
            ToolRequest::Get { id } => {
                let path = format!("{}/{}", self.collection.trim_end_matches('/'), id);
                self.base
                    .join(&path)
                    .map_err(|_| ConnectorError::Failed("connector path is invalid".to_owned()))?
            }
            ToolRequest::List { .. } | ToolRequest::Search { .. } => self
                .base
                .join(&self.collection)
                .map_err(|_| ConnectorError::Failed("connector path is invalid".to_owned()))?,
        };

        {
            let mut query = url.query_pairs_mut();
            match request {
                ToolRequest::List { limit } | ToolRequest::Search { limit, .. } => {
                    query.append_pair("limit", &limit.to_string());
                    if let Some(cursor) = cursor {
                        query.append_pair("cursor", cursor);
                    }
                    if let ToolRequest::Search { q, .. } = request {
                        query.append_pair("q", q);
                    }
                }
                ToolRequest::Get { .. } => {}
            }
        }

        Ok(url)
    }

    async fn send(
        &self,
        url: Url,
        idempotency_key: &str,
        credential: Option<&ConnectorCredential>,
    ) -> Result<Value, ConnectorError> {
        let mut request = self
            .client
            .get(url)
            .header(ACCEPT, "application/json");
        if let Some(credential) = credential {
            if credential.is_expired(time::OffsetDateTime::now_utc()) {
                return Err(ConnectorError::Failed(
                    "connector credential has expired".to_owned(),
                ));
            }
            let value = HeaderValue::from_str(&format!("Bearer {}", credential.expose()))
                .map_err(|_| ConnectorError::Failed("connector token is invalid".to_owned()))?;
            request = request.header(AUTHORIZATION, value);
        }
        let idempotency = HeaderValue::from_str(idempotency_key)
            .map_err(|_| ConnectorError::Failed("idempotency key is invalid".to_owned()))?;
        request = request.header("idempotency-key", idempotency);

        let response = request.send().await.map_err(|error| {
            ConnectorError::Transient(format!("connector request failed: {}", error.without_url()))
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let message = format!("connector returned HTTP {}", status.as_u16());
            return Err(if status.as_u16() == 429 || status.is_server_error() {
                ConnectorError::Transient(message)
            } else {
                ConnectorError::Failed(message)
            });
        }
        if !response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json") || value.contains("+json"))
        {
            return Err(ConnectorError::Failed(
                "connector response is not JSON".to_owned(),
            ));
        }

        let body = self.body(response).await?;
        serde_json::from_slice(&body)
            .map_err(|_| ConnectorError::Failed("connector response is not valid JSON".to_owned()))
    }

    /// Read the body in chunks and stop before a hostile or accidental response
    /// can exhaust the worker's memory.
    async fn body(&self, mut response: reqwest::Response) -> Result<Vec<u8>, ConnectorError> {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| {
                ConnectorError::Transient(format!(
                    "connector response failed: {}",
                    error.without_url()
                ))
            })?
        {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(ConnectorError::Failed(format!(
                    "connector response exceeds {} bytes",
                    self.max_response_bytes
                )));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(body)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case", deny_unknown_fields)]
enum ToolRequest {
    List {
        #[serde(default = "default_limit")]
        limit: u32,
    },
    Search {
        q: String,
        #[serde(default = "default_limit")]
        limit: u32,
    },
    Get {
        id: String,
    },
}

fn default_limit() -> u32 {
    DEFAULT_LIMIT
}

impl ToolRequest {
    fn tool(&self) -> &'static str {
        match self {
            Self::List { .. } => "list",
            Self::Search { .. } => "search",
            Self::Get { .. } => "get",
        }
    }

    fn validate(&self) -> Result<(), ConnectorError> {
        match self {
            Self::List { limit } => {
                if !(1..=MAX_LIMIT).contains(limit) {
                    return Err(ConnectorError::Failed(format!(
                        "limit must be 1..={MAX_LIMIT}"
                    )));
                }
            }
            Self::Search { q, limit } => {
                if !(1..=MAX_LIMIT).contains(limit) {
                    return Err(ConnectorError::Failed(format!(
                        "limit must be 1..={MAX_LIMIT}"
                    )));
                }
                if q.is_empty() || q.chars().count() > MAX_QUERY || q.chars().any(char::is_control)
                {
                    return Err(ConnectorError::Failed(
                        "q must be 1..=256 printable characters".to_owned(),
                    ));
                }
            }
            Self::Get { id } => {
                if id.is_empty()
                    || id.len() > MAX_ID
                    || !id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    return Err(ConnectorError::Failed(
                        "id must be 1..=128 ascii letters, digits, `-`, `_`, or `.`".to_owned(),
                    ));
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    version: u8,
    tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    q: Option<String>,
    limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    pages: u32,
    items: u64,
}

impl Cursor {
    fn start(request: &ToolRequest) -> Self {
        match request {
            ToolRequest::List { limit } => Self {
                version: 1,
                tool: "list".to_owned(),
                q: None,
                limit: *limit,
                cursor: None,
                pages: 0,
                items: 0,
            },
            ToolRequest::Search { q, limit } => Self {
                version: 1,
                tool: "search".to_owned(),
                q: Some(q.clone()),
                limit: *limit,
                cursor: None,
                pages: 0,
                items: 0,
            },
            ToolRequest::Get { .. } => Self {
                version: 1,
                tool: "get".to_owned(),
                q: None,
                limit: DEFAULT_LIMIT,
                cursor: None,
                pages: 0,
                items: 0,
            },
        }
    }

    fn from_checkpoint(value: &Value, request: &ToolRequest) -> Result<Self, ConnectorError> {
        let cursor: Self = serde_json::from_value(value.clone())
            .map_err(|_| ConnectorError::Failed("checkpoint is invalid".to_owned()))?;
        let expected = Self::start(request);
        if cursor.version != 1 || cursor.tool != expected.tool || cursor.limit != expected.limit {
            return Err(ConnectorError::Failed(
                "checkpoint does not match the job input".to_owned(),
            ));
        }
        if cursor.q != expected.q {
            return Err(ConnectorError::Failed(
                "checkpoint does not match the search query".to_owned(),
            ));
        }
        if cursor
            .cursor
            .as_ref()
            .is_some_and(|value| value.len() > MAX_CURSOR || value.chars().any(char::is_control))
        {
            return Err(ConnectorError::Failed(
                "checkpoint cursor is invalid".to_owned(),
            ));
        }

        Ok(cursor)
    }
}

#[async_trait]
impl Connector for ReadOnlyHttpConnector {
    async fn run(
        &self,
        job: &Job,
        _approved: &[ActionIntent],
    ) -> Result<ConnectorOutcome, ConnectorError> {
        let request: ToolRequest = serde_json::from_value(job.input.clone()).map_err(|_| {
            ConnectorError::Failed("input must be {\"tool\":\"list|search|get\", ...}".to_owned())
        })?;
        request.validate()?;
        let credential = self
            .credentials
            .credential_for(job, time::OffsetDateTime::now_utc())
            .await
            .map_err(credential_error)?;

        match request {
            ToolRequest::Get { ref id } => {
                let url = self.url(&request, None)?;
                let _ = self
                    .send(url, &format!("{}:get:{}", job.id, id), credential.as_ref())
                    .await?;
                Ok(ConnectorOutcome::Completed(format!("get {id}: 1 object")))
            }
            ToolRequest::List { .. } | ToolRequest::Search { .. } => {
                let mut cursor = match &job.checkpoint {
                    Some(value) => Cursor::from_checkpoint(value, &request)?,
                    None => Cursor::start(&request),
                };
                if cursor.pages >= MAX_PAGES {
                    return Err(ConnectorError::Failed(
                        "connector exceeded the pagination limit".to_owned(),
                    ));
                }

                let url = self.url(&request, cursor.cursor.as_deref())?;
                let idempotency = format!(
                    "{}:{}:{}",
                    job.id,
                    request.tool(),
                    cursor
                        .cursor
                        .as_deref()
                        .unwrap_or("start")
                );
                let page = self
                    .send(url, &idempotency, credential.as_ref())
                    .await?;
                let items = page
                    .get("items")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        ConnectorError::Failed("response is missing an items array".to_owned())
                    })?;
                let next = match page.get("next_cursor") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(value))
                        if !value.is_empty()
                            && value.len() <= MAX_CURSOR
                            && !value.chars().any(char::is_control) =>
                    {
                        Some(value.clone())
                    }
                    Some(Value::String(_)) => {
                        return Err(ConnectorError::Failed(
                            "next_cursor must be 1..=1024 printable characters".to_owned(),
                        ));
                    }
                    Some(_) => {
                        return Err(ConnectorError::Failed(
                            "next_cursor must be a string or null".to_owned(),
                        ));
                    }
                };
                if next.as_deref() == cursor.cursor.as_deref() {
                    return Err(ConnectorError::Failed(
                        "connector returned a repeating cursor".to_owned(),
                    ));
                }

                cursor.pages = cursor.pages.saturating_add(1);
                cursor.items = cursor
                    .items
                    .saturating_add(items.len() as u64);
                match next {
                    Some(next) => {
                        cursor.cursor = Some(next);
                        Ok(ConnectorOutcome::Progress {
                            progress: Progress {
                                steps_completed: cursor.pages,
                                steps_total: None,
                                current_step: Some(request.tool().to_owned()),
                            },
                            checkpoint: serde_json::to_value(&cursor).map_err(|_| {
                                ConnectorError::Failed("could not encode the checkpoint".to_owned())
                            })?,
                        })
                    }
                    None => Ok(ConnectorOutcome::Completed(format!(
                        "{}: {} items across {} page(s)",
                        request.tool(),
                        cursor.items,
                        cursor.pages
                    ))),
                }
            }
        }
    }
}

fn credential_error(error: CredentialError) -> ConnectorError {
    match error {
        CredentialError::Unavailable => {
            ConnectorError::Transient("connector credential is unavailable".to_owned())
        }
        CredentialError::Expired => {
            ConnectorError::Failed("connector credential has expired".to_owned())
        }
        CredentialError::Revoked => {
            ConnectorError::Failed("connector credential was revoked".to_owned())
        }
        CredentialError::Invalid(reason) => {
            ConnectorError::Failed(format!("connector credential is invalid: {reason}"))
        }
    }
}

#[cfg(test)]
mod tests {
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
                .run(&job(json!({"tool":"get","id":id}), None), &[])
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
            .run(&job(json!({"tool":"get","id":"one"}), None), &[])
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
            .run(&job(json!({"tool":"get","id":"one"}), None), &[])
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
                .run(&job(json!({"tool":"get","id":"one"}), None), &[])
                .await,
            Err(ConnectorError::Transient(_))
        ));
    }

    #[tokio::test]
    async fn paginates_through_a_checkpoint_and_carries_a_key() {
        let app = Router::new().route("/records", get(records));
        let connector = connector(serve(app).await);

        let first = connector
            .run(&job(json!({"tool":"list","limit":2}), None), &[])
            .await
            .expect("first page");
        let checkpoint = match first {
            ConnectorOutcome::Progress { checkpoint, .. } => checkpoint,
            other => panic!("expected progress, got {other:?}"),
        };
        assert_eq!(checkpoint["cursor"], "next");

        let done = connector
            .run(
                &job(json!({"tool":"list","limit":2}), Some(checkpoint)),
                &[],
            )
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
            .run(&job(json!({"tool":"get","id":"abc_1"}), None), &[])
            .await
            .expect("get");
        match outcome {
            ConnectorOutcome::Completed(outcome) => assert_eq!(outcome, "get abc_1: 1 object"),
            other => panic!("expected completion, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn invalid_input_is_rejected_before_a_request() {
        let connector = connector("http://127.0.0.1:1".to_owned());
        assert!(
            connector
                .run(&job(json!({"tool":"delete"}), None), &[])
                .await
                .is_err()
        );
        assert!(
            connector
                .run(&job(json!({"tool":"get","id":"../secret"}), None), &[])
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
                .run(&job(json!({"tool":"list"}), None), &[])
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
            .run(&job(json!({"tool":"list"}), None), &[])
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
                .run(&job(json!({"tool":"list"}), None), &[])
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
                .run(&job(json!({"tool":"list"}), None), &[])
                .await
                .is_err()
        );
    }
}
