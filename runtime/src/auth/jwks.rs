//! JWKS-backed access-token validation.
//!
//! The runtime validates the exchanged token itself: signature against the
//! IdP's JWKS, issuer, audience, `exp`, `nbf`, a clock-skew leeway, and the
//! configured claim mapping. It never trusts a forwarded identity header.

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    errors::ErrorKind,
    jwk::{Jwk, JwkSet},
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

use super::{AuthError, Claims, TokenValidator};
use crate::domain::Actor;

const MAX_JWKS_BYTES: usize = 1024 * 1024;
/// Bounds how often a stale key set is refetched. Key rotation is rare, so a
/// failed issuer must not be hit once per request.
const REFRESH_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_SUBJECT_LEN: usize = 512;
const MAX_TENANT_LEN: usize = 128;
const MAX_CUSTOMER_LEN: usize = 128;
const MAX_REQUEST_LEN: usize = 128;
const MAX_ISSUER_LEN: usize = 512;
const MAX_SCOPES: usize = 64;
const MAX_SCOPE_LEN: usize = 256;
const MAX_ROLES: usize = 64;
const MAX_ROLE_LEN: usize = 128;

#[async_trait]
pub trait JwksProvider: Send + Sync {
    /// The current key set. `refresh` forces a fetch; callers use it once after
    /// an unknown `kid` before rejecting the token.
    async fn keys(&self, refresh: bool) -> Result<JwkSet, AuthError>;

    /// Whether a usable key set is cached. Readiness uses this so a replica that
    /// cannot validate any token stays out of rotation.
    fn has_keys(&self) -> bool;
}

pub struct HttpJwks {
    url: String,
    client: reqwest::Client,
    ttl: Duration,
    max_age: Duration,
    cache: Arc<Mutex<Cache>>,
    refreshing: Arc<AtomicBool>,
}

#[derive(Default)]
struct Cache {
    set: Option<JwkSet>,
    fetched: Option<Instant>,
    last_attempt: Option<Instant>,
}

impl HttpJwks {
    pub fn new(url: String, ttl: Duration) -> Result<Self, reqwest::Error> {
        Self::with_max_age(url, ttl, ttl.max(Duration::from_secs(3600)))
    }

    pub fn with_max_age(
        url: String,
        ttl: Duration,
        max_age: Duration,
    ) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;

        Ok(Self {
            url,
            client,
            ttl,
            max_age,
            cache: Arc::new(Mutex::new(Cache::default())),
            refreshing: Arc::new(AtomicBool::new(false)),
        })
    }

    async fn cached(&self, max_age: Duration) -> Option<JwkSet> {
        let cache = self.cache.lock().await;

        cache.set.clone().filter(|set| {
            !set.keys.is_empty()
                && cache
                    .fetched
                    .is_some_and(|fetched| fetched.elapsed() < max_age)
        })
    }

    async fn store(&self, set: JwkSet) {
        let mut cache = self.cache.lock().await;
        cache.set = Some(set);
        cache.fetched = Some(Instant::now());
    }

    async fn fetch(&self) -> Result<JwkSet, AuthError> {
        fetch_set(&self.client, &self.url).await
    }

    /// Refreshes behind a request when the cached set is stale. One refresh is
    /// in flight at a time and attempts are at least [`REFRESH_COOLDOWN`] apart,
    /// so an unavailable issuer costs one slow request, not one per request.
    async fn refresh_in_background(&self) {
        {
            let mut cache = self.cache.lock().await;
            if cache
                .last_attempt
                .is_some_and(|at| at.elapsed() < REFRESH_COOLDOWN)
            {
                return;
            }
            cache.last_attempt = Some(Instant::now());
        }

        if self
            .refreshing
            .swap(true, Ordering::AcqRel)
        {
            return;
        }

        let client = self.client.clone();
        let url = self.url.clone();
        let cache = Arc::clone(&self.cache);
        let refreshing = Arc::clone(&self.refreshing);

        tokio::spawn(async move {
            match fetch_set(&client, &url).await {
                Ok(set) => {
                    let mut state = cache.lock().await;
                    state.set = Some(set);
                    state.fetched = Some(Instant::now());
                }
                Err(_) => {
                    tracing::warn!("background JWKS refresh failed; keeping the cached key set");
                }
            }
            refreshing.store(false, Ordering::Release);
        });
    }
}

impl HttpJwks {
    pub async fn refresh_if_stale(&self) {
        if self.keys(false).await.is_err() {
            tracing::warn!("JWKS is unavailable; will retry");
        }
        self.has_keys();
    }

    /// Loads the key set until the issuer answers. Readiness requires a loaded
    /// set, so a replica cannot rely on inbound traffic to warm it.
    #[cfg(test)]
    async fn warm_until_loaded(self: Arc<Self>, retry: Duration) {
        loop {
            match self.keys(false).await {
                Ok(_) => {
                    tracing::info!("JWKS loaded");
                    return;
                }
                Err(_) => tracing::warn!("JWKS is not available yet; retrying"),
            }

            tokio::time::sleep(retry).await;
        }
    }
}

async fn fetch_set(client: &reqwest::Client, url: &str) -> Result<JwkSet, AuthError> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|length| length > MAX_JWKS_BYTES as u64)
    {
        return Err(AuthError::Unavailable);
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| AuthError::Unavailable)?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_JWKS_BYTES {
            return Err(AuthError::Unavailable);
        }
        bytes.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&bytes).map_err(|_| AuthError::Unavailable)
}

#[async_trait]
impl JwksProvider for HttpJwks {
    fn has_keys(&self) -> bool {
        self.cache
            .try_lock()
            .map(|cache| {
                if let Some(fetched) = cache.fetched {
                    metrics::gauge!(crate::metric_names::JWKS_AGE_SECONDS)
                        .set(fetched.elapsed().as_secs_f64());
                }
                cache
                    .set
                    .as_ref()
                    .is_some_and(|set| !set.keys.is_empty())
                    && cache
                        .fetched
                        .is_some_and(|at| at.elapsed() < self.max_age)
            })
            .unwrap_or(false)
    }

    async fn keys(&self, refresh: bool) -> Result<JwkSet, AuthError> {
        if !refresh {
            if let Some(set) = self.cached(self.ttl).await {
                return Ok(set);
            }

            // Serve stale keys during a brief outage while refreshing asynchronously.
            if let Some(set) = self.cached(self.max_age).await {
                self.refresh_in_background().await;
                return Ok(set);
            }
        }

        {
            // Unknown keys and an expired cache both share the fetch cooldown.
            let mut cache = self.cache.lock().await;
            if cache
                .last_attempt
                .is_some_and(|at| at.elapsed() < REFRESH_COOLDOWN)
            {
                drop(cache);
                return self
                    .cached(self.max_age)
                    .await
                    .ok_or(AuthError::Unavailable);
            }
            cache.last_attempt = Some(Instant::now());
        }

        match self.fetch().await {
            Ok(set) => {
                self.store(set.clone()).await;
                Ok(set)
            }
            Err(error) => {
                // An unknown `kid` forces a refresh; if the issuer is down, the
                // validator still rejects the token because the key is absent.
                if let Some(set) = self.cached(self.max_age).await {
                    tracing::warn!("JWKS refresh failed; serving the cached key set");
                    Ok(set)
                } else {
                    Err(error)
                }
            }
        }
    }
}

pub struct JwtConfig {
    pub issuer: String,
    pub audience: String,
    pub leeway: u64,
    pub tenant_claim: String,
    pub customer_claim: String,
    pub parent_request_claim: String,
    pub scope_claim: String,
    pub roles_claim: String,
}

pub struct JwtValidator {
    config: JwtConfig,
    jwks: Arc<dyn JwksProvider>,
}

impl JwtValidator {
    pub fn new(config: JwtConfig, jwks: Arc<dyn JwksProvider>) -> Self {
        Self { config, jwks }
    }

    fn map(&self, raw: RawClaims) -> Result<Claims, AuthError> {
        let tenant_id = raw
            .extra
            .get(&self.config.tenant_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or(AuthError::Invalid)?;
        let customer_id = match raw
            .extra
            .get(&self.config.customer_claim)
        {
            None => None,
            Some(Value::String(value)) => {
                let value = value.trim();
                if value.is_empty() || value.chars().count() > MAX_CUSTOMER_LEN {
                    return Err(AuthError::Invalid);
                }
                Some(value.to_owned())
            }
            // A present but non-string customer is a malformed mapping, not an
            // absent one: treating it as absent would widen the grant.
            Some(_) => return Err(AuthError::Invalid),
        };
        let parent_request_id = raw
            .extra
            .get(&self.config.parent_request_claim)
            .and_then(Value::as_str)
            .map(str::to_owned);
        let scopes = claim_list(
            &raw.extra,
            &self.config.scope_claim,
            MAX_SCOPES,
            MAX_SCOPE_LEN,
        )?;
        let roles = claim_list(
            &raw.extra,
            &self.config.roles_claim,
            MAX_ROLES,
            MAX_ROLE_LEN,
        )?;

        let actor_ok = raw.act.as_ref().is_none_or(|actor| {
            !actor.sub.trim().is_empty()
                && actor.sub.len() <= MAX_SUBJECT_LEN
                && actor
                    .iss
                    .as_ref()
                    .is_none_or(|iss| iss.len() <= MAX_SUBJECT_LEN)
        });

        let within_bounds = !raw.iss.is_empty()
            && raw.iss.len() <= MAX_ISSUER_LEN
            && !raw.iss.chars().any(char::is_control)
            && !raw.sub.is_empty()
            && raw.sub.len() <= MAX_SUBJECT_LEN
            && tenant_id.len() <= MAX_TENANT_LEN
            && parent_request_id
                .as_ref()
                .is_none_or(|value| value.len() <= MAX_REQUEST_LEN)
            && actor_ok;
        if !within_bounds {
            return Err(AuthError::Invalid);
        }

        Ok(Claims {
            issuer: raw.iss,
            subject: raw.sub,
            tenant_id,
            customer_id,
            parent_request_id,
            scopes,
            roles,
            actor: raw.act,
        })
    }
}

fn claim_list(
    extra: &serde_json::Map<String, Value>,
    name: &str,
    max_items: usize,
    max_len: usize,
) -> Result<Vec<String>, AuthError> {
    let Some(value) = extra.get(name) else {
        return Ok(Vec::new());
    };

    let raw: Vec<&str> = match value {
        Value::String(value) => value.split_whitespace().collect(),
        Value::Array(values) => values
            .iter()
            .map(|value| value.as_str().ok_or(AuthError::Invalid))
            .collect::<Result<_, _>>()?,
        _ => return Err(AuthError::Invalid),
    };
    if raw.len() > max_items {
        return Err(AuthError::Invalid);
    }

    let mut seen = std::collections::HashSet::new();
    let mut items = Vec::with_capacity(raw.len());
    for item in raw {
        let item = item.trim();
        if item.is_empty()
            || item.len() > max_len
            || item.chars().any(char::is_control)
            || !seen.insert(item.to_owned())
        {
            return Err(AuthError::Invalid);
        }
        items.push(item.to_owned());
    }

    Ok(items)
}

#[derive(Deserialize)]
struct RawClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    act: Option<Actor>,
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

#[async_trait]
impl TokenValidator for JwtValidator {
    fn ready(&self) -> bool {
        self.jwks.has_keys()
    }

    async fn validate(&self, token: &str) -> Result<Claims, AuthError> {
        let header = decode_header(token).map_err(|_| AuthError::Invalid)?;
        if !matches!(
            header.alg,
            Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::ES256
                | Algorithm::ES384
        ) {
            return Err(AuthError::Invalid);
        }

        let mut set = self.jwks.keys(false).await?;
        let mut key = find_key(&set, header.kid.as_deref()).cloned();
        if key.is_none() {
            set = self.jwks.keys(true).await?;
            key = find_key(&set, header.kid.as_deref()).cloned();
        }
        let jwk = key.ok_or(AuthError::Invalid)?;

        if let Some(key_algorithm) = jwk.common.key_algorithm
            && !key_algorithm_matches(key_algorithm, header.alg)
        {
            return Err(AuthError::Invalid);
        }

        let key = DecodingKey::from_jwk(&jwk).map_err(|_| AuthError::Invalid)?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.audience]);
        validation.leeway = self.config.leeway;
        validation.validate_nbf = true;
        validation.required_spec_claims = HashSet::from([
            "exp".to_owned(),
            "iss".to_owned(),
            "aud".to_owned(),
            "sub".to_owned(),
        ]);

        let data = decode::<RawClaims>(token, &key, &validation).map_err(|error| {
            if !matches!(
                error.kind(),
                ErrorKind::InvalidSignature | ErrorKind::ExpiredSignature
            ) {
                tracing::debug!(kind = ?error.kind(), "runtime token rejected");
            }
            AuthError::Invalid
        })?;

        self.map(data.claims)
    }
}

fn find_key<'a>(set: &'a JwkSet, kid: Option<&str>) -> Option<&'a Jwk> {
    match kid {
        Some(kid) => set
            .keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == Some(kid)),
        None if set.keys.len() == 1 => set.keys.first(),
        None => None,
    }
}

fn key_algorithm_matches(key: jsonwebtoken::jwk::KeyAlgorithm, header: Algorithm) -> bool {
    use jsonwebtoken::jwk::KeyAlgorithm;

    matches!(
        (key, header),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::RS384, Algorithm::RS384)
            | (KeyAlgorithm::RS512, Algorithm::RS512)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
    )
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;
    use time::OffsetDateTime;

    use super::*;

    const ISSUER: &str = "https://issuer.test";
    const AUDIENCE: &str = "runtime";

    struct StaticJwks(JwkSet);

    #[async_trait]
    impl JwksProvider for StaticJwks {
        fn has_keys(&self) -> bool {
            true
        }

        async fn keys(&self, _refresh: bool) -> Result<JwkSet, AuthError> {
            Ok(self.0.clone())
        }
    }

    /// The checked-in development key. The mock IdP signs with the same
    /// fixture, so a token it mints validates here without a second key.
    const FIXTURE_JWKS: &str = include_str!("../../fixtures/mock-idp-jwks.json");

    fn jwks() -> JwkSet {
        let mut set: JwkSet = serde_json::from_str(FIXTURE_JWKS).expect("fixture jwks");
        for key in &mut set.keys {
            key.common.key_id = Some("test-key".to_owned());
        }
        set
    }

    fn encoding() -> EncodingKey {
        EncodingKey::from_rsa_pem(include_bytes!("../../fixtures/mock-idp-key.pem"))
            .expect("fixture key")
    }

    fn config() -> JwtConfig {
        JwtConfig {
            issuer: ISSUER.to_owned(),
            audience: AUDIENCE.to_owned(),
            leeway: 30,
            tenant_claim: "tenant".to_owned(),
            customer_claim: "customer_id".to_owned(),
            parent_request_claim: "parent_request_id".to_owned(),
            scope_claim: "scope".to_owned(),
            roles_claim: "roles".to_owned(),
        }
    }

    fn validator() -> JwtValidator {
        JwtValidator::new(config(), Arc::new(StaticJwks(jwks())))
    }

    fn claims() -> serde_json::Value {
        json!({
            "sub": "user-1",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "exp": OffsetDateTime::now_utc().unix_timestamp() + 300,
            "tenant": "acme",
            "customer_id": "customer-1",
            "parent_request_id": "req-1",
            "act": {"sub": "runtime"},
        })
    }

    fn token(claims: &serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".to_owned());
        encode(&header, claims, &encoding()).expect("token")
    }

    #[tokio::test]
    async fn a_valid_token_maps_the_configured_claims() {
        let claims = validator()
            .validate(&token(&claims()))
            .await
            .expect("valid");

        assert_eq!(claims.subject, "user-1");
        assert_eq!(claims.tenant_id, "acme");
        assert_eq!(claims.customer_id.as_deref(), Some("customer-1"));
        assert_eq!(claims.parent_request_id.as_deref(), Some("req-1"));
        assert_eq!(
            claims
                .actor
                .as_ref()
                .map(|actor| actor.sub.as_str()),
            Some("runtime")
        );
    }

    #[tokio::test]
    async fn scopes_and_roles_are_bounded_and_parsed() {
        let mut raw = claims();
        raw["scope"] = json!("mcp:read data:read");
        raw["roles"] = json!(["approver", "viewer"]);
        let mapped = validator()
            .validate(&token(&raw))
            .await
            .expect("valid");
        assert_eq!(mapped.scopes, ["mcp:read", "data:read"]);
        assert_eq!(mapped.roles, ["approver", "viewer"]);
        assert_eq!(mapped.issuer, ISSUER);

        let mut too_many = claims();
        too_many["roles"] = json!(
            (0..65)
                .map(|index| format!("role-{index}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            validator()
                .validate(&token(&too_many))
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    #[tokio::test]
    async fn an_expired_token_beyond_the_leeway_is_rejected() {
        let mut claims = claims();
        claims["exp"] = json!(OffsetDateTime::now_utc().unix_timestamp() - 60);

        assert_eq!(
            validator()
                .validate(&token(&claims))
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    #[tokio::test]
    async fn a_token_for_another_audience_is_rejected() {
        let mut claims = claims();
        claims["aud"] = json!("other");

        assert_eq!(
            validator()
                .validate(&token(&claims))
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    #[tokio::test]
    async fn a_missing_tenant_claim_is_rejected() {
        let mut claims = claims();
        claims
            .as_object_mut()
            .expect("object")
            .remove("tenant");

        assert_eq!(
            validator()
                .validate(&token(&claims))
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    #[tokio::test]
    async fn an_unknown_kid_is_rejected_after_a_refresh() {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("missing".to_owned());
        let token = encode(&header, &claims(), &encoding()).expect("token");

        assert_eq!(
            validator()
                .validate(&token)
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    /// Serves the key set once, then accepts connections and never answers, so
    /// a foreground refresh would sit on the client timeout.
    async fn stalling_jwks() -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let body = serde_json::to_vec(&jwks()).expect("jwks json");

        let server = tokio::spawn(async move {
            let (mut first, _) = listener
                .accept()
                .await
                .expect("first request");
            let mut buffer = [0u8; 4096];
            let _ = first.read(&mut buffer).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            first
                .write_all(head.as_bytes())
                .await
                .expect("head");
            first
                .write_all(&body)
                .await
                .expect("body");

            loop {
                let (mut stalled, _) = listener
                    .accept()
                    .await
                    .expect("next request");
                tokio::spawn(async move {
                    let _ = stalled.read(&mut buffer).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });

        (format!("http://{address}/jwks"), server)
    }

    #[tokio::test]
    async fn rejects_oversized_jwks_before_the_stream_ends() {
        use futures_util::{StreamExt as _, stream};

        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(|| async {
                let chunks =
                    stream::iter([Ok::<_, std::io::Error>(vec![b' '; MAX_JWKS_BYTES + 1])])
                        .chain(stream::pending());
                axum::body::Body::from_stream(chunks)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .unwrap()
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), fetch_set(&client, &url)).await;
        server.abort();

        assert!(matches!(
            result.expect("oversized body rejected before EOF"),
            Err(AuthError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn too_old_keys_fail_even_during_a_refresh_cooldown() {
        let provider = HttpJwks::with_max_age(
            "http://127.0.0.1:1/jwks".to_owned(),
            Duration::from_secs(5),
            Duration::from_secs(10),
        )
        .expect("provider");
        {
            let mut cache = provider.cache.lock().await;
            cache.set = Some(jwks());
            cache.fetched = Some(Instant::now() - Duration::from_secs(11));
            cache.last_attempt = Some(Instant::now());
        }
        assert!(!provider.has_keys());
        for force in [false, true] {
            assert!(matches!(
                provider.keys(force).await,
                Err(AuthError::Unavailable)
            ));
        }
    }

    #[tokio::test]
    async fn a_stale_key_set_is_served_through_an_issuer_outage() {
        let (url, server) = stalling_jwks().await;
        let jwks = HttpJwks::new(url, Duration::ZERO).expect("client");

        let first = jwks
            .keys(false)
            .await
            .expect("initial fetch");
        assert_eq!(first.keys.len(), 1);

        // A zero TTL makes the cached set stale immediately. The next call must
        // serve it and refresh behind the request, not wait on the issuer.
        let second = tokio::time::timeout(Duration::from_millis(500), jwks.keys(false))
            .await
            .expect("a stale key set must be served without waiting")
            .expect("cached keys");
        assert_eq!(second.keys.len(), 1);

        server.abort();
    }

    #[tokio::test]
    async fn an_empty_or_non_string_customer_claim_is_rejected() {
        let mut empty = claims();
        empty["customer_id"] = json!("");
        assert_eq!(
            validator()
                .validate(&token(&empty))
                .await
                .unwrap_err(),
            AuthError::Invalid
        );

        let mut wrong_type = claims();
        wrong_type["customer_id"] = json!(42);
        assert_eq!(
            validator()
                .validate(&token(&wrong_type))
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    #[tokio::test]
    async fn an_actor_without_a_subject_is_rejected() {
        let mut claims = claims();
        claims["act"] = json!({"sub": "  "});

        assert_eq!(
            validator()
                .validate(&token(&claims))
                .await
                .unwrap_err(),
            AuthError::Invalid
        );
    }

    #[tokio::test]
    async fn warming_loads_the_key_set_without_an_inbound_request() {
        let (url, server) = stalling_jwks().await;
        let jwks = Arc::new(HttpJwks::new(url, Duration::from_secs(300)).expect("client"));

        assert!(!jwks.has_keys());
        Arc::clone(&jwks)
            .warm_until_loaded(Duration::from_millis(10))
            .await;
        assert!(jwks.has_keys());

        server.abort();
    }

    #[tokio::test]
    async fn a_forced_refresh_is_throttled() {
        let (url, server) = stalling_jwks().await;
        let jwks = HttpJwks::new(url, Duration::ZERO).expect("client");

        jwks.keys(false)
            .await
            .expect("initial fetch");
        // This arms the background refresh and the cooldown window.
        jwks.keys(false)
            .await
            .expect("stale key set");

        let forced = tokio::time::timeout(Duration::from_millis(500), jwks.keys(true))
            .await
            .expect("a forced refresh inside the cooldown must not wait")
            .expect("cached key set");
        assert_eq!(forced.keys.len(), 1);

        server.abort();
    }

    #[tokio::test]
    async fn the_tenant_claim_is_configurable() {
        let mut config = config();
        config.tenant_claim = "org".to_owned();
        let validator = JwtValidator::new(config, Arc::new(StaticJwks(jwks())));

        let mut claims = claims();
        claims
            .as_object_mut()
            .expect("object")
            .remove("tenant");
        claims["org"] = json!("acme");

        let mapped = validator
            .validate(&token(&claims))
            .await
            .expect("valid");
        assert_eq!(mapped.tenant_id, "acme");
    }
}
