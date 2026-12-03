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
                    || id == "."
                    || id == ".."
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
    async fn run(&self, job: &Job) -> Result<ConnectorOutcome, ConnectorError> {
        self.run_read(job, &job.input, &job.id.to_string())
            .await
    }

    async fn run_approved(
        &self,
        job: &Job,
        action: &ActionIntent,
    ) -> Result<ConnectorOutcome, ConnectorError> {
        if action.job_id != job.id
            || action.target != job.customer_id
            || action.tool_name != job.job_type
        {
            return Err(ConnectorError::Failed(
                "approved action does not match the reference job".to_owned(),
            ));
        }
        self.run_read(job, &action.arguments, action.id.as_str())
            .await
    }

    fn approved_replay_safe(&self) -> bool {
        true
    }
}

impl ReadOnlyHttpConnector {
    async fn run_read(
        &self,
        job: &Job,
        input: &Value,
        idempotency_namespace: &str,
    ) -> Result<ConnectorOutcome, ConnectorError> {
        let request: ToolRequest = serde_json::from_value(input.clone()).map_err(|_| {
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
                let record = self
                    .send(
                        url,
                        &format!("{idempotency_namespace}:get:{id}"),
                        credential.as_ref(),
                    )
                    .await?;
                if !record.is_object() {
                    return Err(ConnectorError::Failed(
                        "response is not a single object".to_owned(),
                    ));
                }
                Ok(ConnectorOutcome::Completed(summary(
                    include_str!("connector/get-summary.txt"),
                    &[("{id}", id)],
                )))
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
                // Hash a typed cursor so the initial page cannot share its key
                // with a later cursor, and the header remains ASCII.
                use sha2::Digest as _;
                let cursor_identity = serde_json::to_vec(&cursor.cursor).map_err(|_| {
                    ConnectorError::Failed("could not encode the cursor".to_owned())
                })?;
                let digest: [u8; 32] = sha2::Sha256::digest(cursor_identity).into();
                let idempotency = format!(
                    "{idempotency_namespace}:{}:{}",
                    request.tool(),
                    crate::domain::approval::hex(&digest)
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
                if next.is_some() && next == cursor.cursor {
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
                    None => Ok(ConnectorOutcome::Completed(summary(
                        include_str!("connector/collection-summary.txt"),
                        &[
                            ("{tool}", request.tool()),
                            ("{items}", &cursor.items.to_string()),
                            ("{pages}", &cursor.pages.to_string()),
                        ],
                    ))),
                }
            }
        }
    }
}

fn summary(template: &str, fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .fold(template.trim_end().to_owned(), |text, (field, value)| {
            text.replace(field, value)
        })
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
mod tests;
