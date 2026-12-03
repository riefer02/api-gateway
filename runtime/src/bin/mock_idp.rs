//! Development-only identity provider for the gateway and runtime.
//!
//! It serves discovery and a JWKS, mints user tokens for local runs, and
//! implements the RFC 8693 token-exchange grant the gateway uses. It is a
//! **development fixture**: a fixed key, no client authentication, and a
//! loopback bind by default. Never deploy it.
//!
//! Start it with `just mock-idp` (or
//! `cargo run --features mock-idp --bin mock-idp`).

use std::{collections::HashSet, error::Error, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Form, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode, jwk::JwkSet,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

const KID: &str = "mock-idp";
const KEY_PEM: &[u8] = include_bytes!("../../fixtures/mock-idp-key.pem");
const JWKS_JSON: &str = include_str!("../../fixtures/mock-idp-jwks.json");

const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

struct Config {
    bind: SocketAddr,
    issuer: String,
    gateway_audience: String,
    runtime_audience: String,
    tenant: String,
    queue_probe_tenant: Option<String>,
    customer_id: Option<String>,
    scope: String,
    roles: Vec<String>,
    ttl: Duration,
    allow_remote: bool,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let bind: SocketAddr = env("MOCK_IDP_BIND")
            .unwrap_or_else(|| "127.0.0.1:8099".to_owned())
            .parse()
            .map_err(|_| "MOCK_IDP_BIND is not a socket address".to_owned())?;
        let issuer = env("MOCK_IDP_ISSUER")
            .unwrap_or_else(|| format!("http://{bind}"))
            .trim_end_matches('/')
            .to_owned();
        let customer_id = match env("MOCK_IDP_CUSTOMER").as_deref() {
            None => Some("customer-1".to_owned()),
            Some("none") => None,
            Some(value) => Some(value.to_owned()),
        };
        let ttl_secs: u64 = env("MOCK_IDP_TOKEN_TTL_SECS")
            .unwrap_or_else(|| "900".to_owned())
            .parse()
            .map_err(|_| "MOCK_IDP_TOKEN_TTL_SECS is not a number".to_owned())?;

        let config = Self {
            bind,
            issuer,
            gateway_audience: env("MOCK_IDP_GATEWAY_AUDIENCE")
                .unwrap_or_else(|| "http://127.0.0.1:8080/mcp".to_owned()),
            runtime_audience: env("MOCK_IDP_RUNTIME_AUDIENCE")
                .unwrap_or_else(|| "runtime".to_owned()),
            tenant: env("MOCK_IDP_TENANT").unwrap_or_else(|| "acme".to_owned()),
            queue_probe_tenant: env("MOCK_IDP_QUEUE_PROBE_TENANT"),
            customer_id,
            scope: env("MOCK_IDP_SCOPE").unwrap_or_else(|| "mcp:read".to_owned()),
            roles: env("MOCK_IDP_ROLES")
                .unwrap_or_else(|| "approver".to_owned())
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            ttl: Duration::from_secs(ttl_secs),
            allow_remote: env("MOCK_IDP_ALLOW_REMOTE").as_deref() == Some("true"),
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if std::env::var("APP_ENV").as_deref() == Ok("production") {
            return Err("the mock IdP refuses to run with APP_ENV=production".to_owned());
        }
        if !self.issuer.starts_with("http://") && !self.issuer.starts_with("https://") {
            return Err("MOCK_IDP_ISSUER must be an http(s) URL".to_owned());
        }
        clean_identifier(&self.issuer, "MOCK_IDP_ISSUER", 512)
            .map_err(|error| format!("{error} (use the address callers see, not 0.0.0.0)"))?;
        let issuer = reqwest::Url::parse(&self.issuer)
            .map_err(|_| "MOCK_IDP_ISSUER must be a valid URL".to_owned())?;
        if !matches!(issuer.scheme(), "http" | "https") || issuer.host_str().is_none() {
            return Err("MOCK_IDP_ISSUER must be an http(s) URL with a host".to_owned());
        }
        clean_identifier(&self.gateway_audience, "MOCK_IDP_GATEWAY_AUDIENCE", 512)?;
        clean_identifier(&self.runtime_audience, "MOCK_IDP_RUNTIME_AUDIENCE", 512)?;
        clean_identifier(&self.tenant, "MOCK_IDP_TENANT", 128)?;
        if let Some(tenant) = &self.queue_probe_tenant {
            clean_identifier(tenant, "MOCK_IDP_QUEUE_PROBE_TENANT", 128)?;
            if tenant == &self.tenant {
                return Err("the queue probe tenant must differ from the default tenant".to_owned());
            }
        }
        clean_scope(&self.scope, "MOCK_IDP_SCOPE", 1024)?;
        if let Some(customer) = &self.customer_id {
            clean_identifier(customer, "MOCK_IDP_CUSTOMER", 128)?;
        }
        if self.issuer.contains("0.0.0.0") {
            return Err("MOCK_IDP_ISSUER must be the address callers use, not 0.0.0.0".to_owned());
        }
        if !self.bind.ip().is_loopback() && !self.allow_remote {
            return Err(format!(
                "refusing to bind {}; set MOCK_IDP_ALLOW_REMOTE=true only on an isolated network",
                self.bind
            ));
        }
        if self.ttl.is_zero() || self.ttl > Duration::from_secs(3_600) {
            return Err("MOCK_IDP_TOKEN_TTL_SECS must be 1..=3600".to_owned());
        }
        Ok(())
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

struct AppState {
    config: Config,
    encoding: EncodingKey,
    decoding: DecodingKey,
    jwks_json: Value,
}

impl AppState {
    fn new(config: Config) -> Result<Self, Box<dyn Error>> {
        let encoding = EncodingKey::from_rsa_pem(KEY_PEM)?;
        let jwks_set: JwkSet = serde_json::from_str(JWKS_JSON)?;
        let jwks_json: Value = serde_json::from_str(JWKS_JSON)?;
        let key = jwks_set
            .keys
            .first()
            .ok_or("fixture jwks has no keys")?;
        let decoding = DecodingKey::from_jwk(key)?;

        Ok(Self {
            config,
            encoding,
            decoding,
            jwks_json,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    #[serde(default)]
    jti: String,
    tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    customer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    azp: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    act: Option<Actor>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Actor {
    sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    iss: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenRequest {
    grant_type: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    parent_request_id: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    subject_token: Option<String>,
    #[serde(default)]
    subject_token_type: Option<String>,
    #[serde(default)]
    requested_token_type: Option<String>,
}

#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_token_type: Option<&'static str>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    error: &'static str,
    description: String,
}

impl ApiError {
    fn invalid(description: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_request",
            description: description.into(),
        }
    }

    fn server() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error",
            description: "could not mint a token".to_owned(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": self.error,
                "error_description": self.description,
            })),
        )
            .into_response()
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// Trimmed, non-empty, printable identifier. The mock must not mint a token
/// that a real validator will reject for an avoidable reason.
fn clean_identifier(value: &str, field: &str, max: usize) -> Result<String, String> {
    let value = value.trim();

    if value.is_empty()
        || value.chars().count() > max
        || value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(format!(
            "`{field}` must be 1..={max} printable characters without whitespace"
        ));
    }

    Ok(value.to_owned())
}

fn clean_scope(value: &str, field: &str, max: usize) -> Result<String, String> {
    let value = value.trim();

    if value.is_empty() || value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(format!("`{field}` must be 1..={max} printable characters"));
    }

    Ok(value.to_owned())
}

fn request_identifier(value: &str, field: &str, max: usize) -> Result<String, ApiError> {
    clean_identifier(value, field, max).map_err(ApiError::invalid)
}

fn request_scope(value: &str, field: &str, max: usize) -> Result<String, ApiError> {
    clean_scope(value, field, max).map_err(ApiError::invalid)
}

fn base_claims(
    state: &AppState,
    subject: &str,
    audience: &str,
    scope: Option<String>,
    parent_request_id: Option<String>,
    client_id: Option<String>,
) -> Claims {
    let issued_at = now();

    Claims {
        sub: subject.to_owned(),
        iss: state.config.issuer.clone(),
        aud: audience.to_owned(),
        exp: issued_at + i64::try_from(state.config.ttl.as_secs()).unwrap_or(i64::MAX),
        iat: issued_at,
        jti: Uuid::new_v4().to_string(),
        tenant: state.config.tenant.clone(),
        customer_id: state.config.customer_id.clone(),
        parent_request_id,
        scope,
        azp: Some(client_id.unwrap_or_else(|| "mock-client".to_owned())),
        roles: state.config.roles.clone(),
        act: None,
    }
}

fn password_claims(state: &AppState, request: &TokenRequest) -> Result<Claims, ApiError> {
    let subject = request_identifier(
        request
            .username
            .as_deref()
            .unwrap_or("user-1"),
        "username",
        512,
    )?;
    let audience = request_identifier(
        request
            .audience
            .as_deref()
            .unwrap_or(&state.config.gateway_audience),
        "audience",
        512,
    )?;
    let scope = match request.scope.as_deref() {
        Some(value) => Some(request_scope(value, "scope", 1024)?),
        None => Some(state.config.scope.clone()),
    };
    let parent_request_id = match request.parent_request_id.as_deref() {
        Some(value) => Some(request_identifier(value, "parent_request_id", 128)?),
        None => Some("req-mock".to_owned()),
    };
    let client_id = match request.client_id.as_deref() {
        Some(value) => Some(request_identifier(value, "client_id", 128)?),
        None => None,
    };

    let mut claims = base_claims(
        state,
        &subject,
        &audience,
        scope,
        parent_request_id,
        client_id,
    );
    if subject == "queue-probe"
        && let Some(tenant) = &state.config.queue_probe_tenant
    {
        claims.tenant = tenant.clone();
    }
    Ok(claims)
}

fn exchange_claims(state: &AppState, request: &TokenRequest) -> Result<Claims, ApiError> {
    if let Some(kind) = &request.subject_token_type
        && kind != ACCESS_TOKEN_TYPE
    {
        return Err(ApiError::invalid(format!(
            "unsupported subject_token_type `{kind}`"
        )));
    }
    if let Some(kind) = &request.requested_token_type
        && kind != ACCESS_TOKEN_TYPE
    {
        return Err(ApiError::invalid(format!(
            "unsupported requested_token_type `{kind}`"
        )));
    }

    let subject_token = request
        .subject_token
        .as_deref()
        .ok_or_else(|| ApiError::invalid("subject_token is required"))?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[&state.config.issuer]);
    // Exchange changes the audience; the subject token was addressed elsewhere.
    validation.validate_aud = false;
    validation.leeway = 30;
    validation.required_spec_claims =
        HashSet::from(["exp".to_owned(), "iss".to_owned(), "sub".to_owned()]);

    let subject = decode::<Claims>(subject_token, &state.decoding, &validation)
        .map_err(|error| ApiError::invalid(format!("subject_token is not valid: {error}")))?;
    let subject = subject.claims;

    let audience = match request.audience.as_deref() {
        Some(value) => request_identifier(value, "audience", 512)?,
        None => state.config.runtime_audience.clone(),
    };
    let scope = match request.scope.as_deref() {
        Some(value) => Some(request_scope(value, "scope", 1024)?),
        None => subject
            .scope
            .clone()
            .or_else(|| Some(state.config.scope.clone())),
    };

    let mut claims = base_claims(
        state,
        &subject.sub,
        &audience,
        scope,
        subject.parent_request_id.clone(),
        subject.azp.clone(),
    );

    if !subject.tenant.trim().is_empty() {
        claims.tenant = subject.tenant;
    }
    claims.customer_id = subject.customer_id;
    // The runtime is the current actor; the user remains the subject.
    claims.act = Some(Actor {
        sub: "api-runtime".to_owned(),
        iss: Some(state.config.issuer.clone()),
    });

    Ok(claims)
}

fn mint(state: &AppState, claims: &Claims) -> Result<String, jsonwebtoken::errors::Error> {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KID.to_owned());
    header.typ = Some("at+jwt".to_owned());

    encode(&header, claims, &state.encoding)
}

async fn token(
    State(state): State<Arc<AppState>>,
    Form(request): Form<TokenRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let (claims, issued_token_type) = match request.grant_type.as_str() {
        "password" => (password_claims(&state, &request)?, None),
        TOKEN_EXCHANGE => (exchange_claims(&state, &request)?, Some(ACCESS_TOKEN_TYPE)),
        other => {
            return Err(ApiError::invalid(format!(
                "unsupported grant_type `{other}`"
            )));
        }
    };

    let access_token = mint(&state, &claims).map_err(|_| ApiError::server())?;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: state.config.ttl.as_secs(),
        scope: claims.scope,
        issued_token_type,
    }))
}

async fn discovery(State(state): State<Arc<AppState>>) -> Json<Value> {
    let issuer = &state.config.issuer;

    Json(json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/jwks"),
        "token_endpoint": format!("{issuer}/token"),
        "grant_types_supported": ["password", TOKEN_EXCHANGE],
        "token_endpoint_auth_methods_supported": ["none"],
        "response_types_supported": ["token"],
        "scopes_supported": [state.config.scope],
    }))
}

async fn jwks(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(state.jwks_json.clone())
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = Config::from_env().map_err(|error| format!("configuration: {error}"))?;
    let bind = config.bind;
    let issuer = config.issuer.clone();
    let gateway_audience = config.gateway_audience.clone();
    let runtime_audience = config.runtime_audience.clone();
    let state = Arc::new(AppState::new(config)?);
    let listener = tokio::net::TcpListener::bind(bind).await?;

    eprintln!("mock IdP: development only; fixed key; do not deploy");
    eprintln!("  issuer:   {issuer}");
    eprintln!("  jwks:     {issuer}/jwks");
    eprintln!("  token:    {issuer}/token");
    eprintln!("  gateway audience: {gateway_audience}");
    eprintln!("  runtime audience: {runtime_audience}");
    eprintln!(
        "  user token: curl -s -X POST {issuer}/token -d grant_type=password -d username=user-1 -d audience={gateway_audience}"
    );

    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use api_runtime::auth::{JwksProvider, JwtConfig, JwtValidator, TokenValidator};
    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    fn config() -> Config {
        Config {
            bind: "127.0.0.1:8099".parse().expect("bind"),
            issuer: "http://127.0.0.1:8099".to_owned(),
            gateway_audience: "gateway".to_owned(),
            runtime_audience: "runtime".to_owned(),
            tenant: "acme".to_owned(),
            queue_probe_tenant: None,
            customer_id: Some("customer-1".to_owned()),
            scope: "mcp:read".to_owned(),
            roles: vec!["approver".to_owned()],
            ttl: Duration::from_secs(900),
            allow_remote: false,
        }
    }

    fn state() -> Arc<AppState> {
        Arc::new(AppState::new(config()).expect("state"))
    }

    #[test]
    fn only_the_queue_probe_subject_uses_the_second_tenant() {
        let mut config = config();
        config.queue_probe_tenant = Some("queue-secondary".to_owned());
        let state = AppState::new(config).expect("state");
        for (username, expected) in [("queue-probe", "queue-secondary"), ("user-1", "acme")] {
            let request = serde_json::from_value(json!({
                "grant_type": "password", "username": username
            }))
            .expect("token request");
            assert_eq!(
                password_claims(&state, &request)
                    .expect("claims")
                    .tenant,
                expected
            );
        }
    }

    fn jwks_set(state: &AppState) -> JwkSet {
        serde_json::from_value(state.jwks_json.clone()).expect("fixture jwks")
    }

    fn request(grant_type: &str) -> TokenRequest {
        TokenRequest {
            grant_type: grant_type.to_owned(),
            username: Some("user-1".to_owned()),
            audience: Some("runtime".to_owned()),
            scope: Some("data:read".to_owned()),
            parent_request_id: Some("req-1".to_owned()),
            client_id: Some("client-1".to_owned()),
            subject_token: None,
            subject_token_type: None,
            requested_token_type: None,
        }
    }

    struct StaticJwks(JwkSet);

    #[async_trait]
    impl JwksProvider for StaticJwks {
        fn has_keys(&self) -> bool {
            true
        }

        async fn keys(&self, _refresh: bool) -> Result<JwkSet, api_runtime::auth::AuthError> {
            Ok(self.0.clone())
        }
    }

    fn validator(state: &AppState) -> JwtValidator {
        JwtValidator::new(
            JwtConfig {
                issuer: state.config.issuer.clone(),
                audience: "runtime".to_owned(),
                leeway: 30,
                tenant_claim: "tenant".to_owned(),
                customer_claim: "customer_id".to_owned(),
                parent_request_claim: "parent_request_id".to_owned(),
                scope_claim: "scope".to_owned(),
                roles_claim: "roles".to_owned(),
            },
            Arc::new(StaticJwks(jwks_set(state))),
        )
    }

    #[tokio::test]
    async fn a_password_token_passes_the_runtime_validator() {
        let state = state();
        let claims = password_claims(&state, &request("password")).expect("claims");
        let token = mint(&state, &claims).expect("token");

        let mapped = validator(&state)
            .validate(&token)
            .await
            .expect("runtime accepts the token");

        assert_eq!(mapped.subject, "user-1");
        assert_eq!(mapped.tenant_id, "acme");
        assert_eq!(mapped.customer_id.as_deref(), Some("customer-1"));
        assert_eq!(mapped.parent_request_id.as_deref(), Some("req-1"));
    }

    #[tokio::test]
    async fn an_exchange_sets_the_actor_and_keeps_the_subject() {
        let state = state();
        let subject = mint(
            &state,
            &password_claims(&state, &request("password")).expect("claims"),
        )
        .expect("subject token");

        let mut exchange = request(TOKEN_EXCHANGE);
        exchange.subject_token = Some(subject);
        exchange.audience = Some("runtime".to_owned());
        let claims = exchange_claims(&state, &exchange).expect("exchange");
        let token = mint(&state, &claims).expect("token");

        let mapped = validator(&state)
            .validate(&token)
            .await
            .expect("runtime accepts the exchanged token");

        assert_eq!(mapped.subject, "user-1");
        assert_eq!(mapped.tenant_id, "acme");
        assert_eq!(mapped.customer_id.as_deref(), Some("customer-1"));
        assert_eq!(mapped.parent_request_id.as_deref(), Some("req-1"));
        assert_eq!(
            mapped
                .actor
                .as_ref()
                .map(|actor| actor.sub.as_str()),
            Some("api-runtime")
        );
    }

    #[test]
    fn a_non_loopback_bind_needs_an_explicit_opt_in() {
        let mut config = config();
        config.bind = "0.0.0.0:8099".parse().expect("bind");
        assert!(config.validate().is_err());

        config.allow_remote = true;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn empty_identifiers_are_rejected() {
        let state = state();

        let mut empty_user = request("password");
        empty_user.username = Some("   ".to_owned());
        assert!(password_claims(&state, &empty_user).is_err());

        let mut empty_audience = request("password");
        empty_audience.audience = Some(String::new());
        assert!(password_claims(&state, &empty_audience).is_err());

        let mut control_client = request("password");
        control_client.client_id = Some("bad\u{0}client".to_owned());
        assert!(password_claims(&state, &control_client).is_err());
    }

    #[tokio::test]
    async fn the_token_endpoint_round_trips() {
        let state = state();
        let response = router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "grant_type=password&username=user-1&audience=runtime",
                    ))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body");
        let parsed: Value = serde_json::from_slice(&body).expect("json");
        let token = parsed["access_token"]
            .as_str()
            .expect("token");

        validator(&state)
            .validate(token)
            .await
            .expect("runtime accepts the HTTP-issued token");
    }

    #[test]
    fn an_invalid_subject_token_is_rejected() {
        let state = state();
        let mut exchange = request(TOKEN_EXCHANGE);
        exchange.subject_token = Some("not-a-token".to_owned());

        assert!(exchange_claims(&state, &exchange).is_err());
    }
}
