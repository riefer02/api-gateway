//! Runtime configuration. The same discipline as the gateway: every setting is
//! read here, validated here, and has a test.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    time::Duration,
};

use crate::domain::{RiskClass, job_type_is_valid};

/// A database URL that redacts itself in `Debug`, so a `?` or a log line
/// cannot leak the credential it carries.
#[derive(Clone, PartialEq, Eq)]
pub struct DatabaseUrl(String);

impl DatabaseUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for DatabaseUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DatabaseUrl(<redacted>)")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

#[derive(Clone)]
pub struct ConnectorConfig {
    pub base_url: String,
    pub collection_path: String,
    pub token: Option<SecretString>,
    pub max_response_bytes: usize,
    pub timeout: Duration,
}

impl std::fmt::Debug for ConnectorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorConfig")
            .field("base_url", &self.base_url)
            .field("collection_path", &self.collection_path)
            .field("token", &self.token)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    pub database_url: DatabaseUrl,
    pub runtime_audience: String,
    pub issuer: String,
    pub jwks_url: String,
    pub clock_skew: Duration,
    pub jwks_ttl: Duration,
    pub tenant_claim: String,
    pub customer_claim: String,
    pub parent_request_claim: String,
    pub scope_claim: String,
    pub roles_claim: String,
    pub approval_types: HashSet<String>,
    pub action_scopes: HashMap<String, Vec<String>>,
    pub approval_risk: RiskClass,
    pub approval_ttl: Duration,
    pub approver_role: String,
    pub required_scopes: Vec<String>,
    pub environment: String,
    pub connector: Option<ConnectorConfig>,
    pub worker_id: String,
    /// How many jobs this process executes concurrently. One is a scalability
    /// bug: agent jobs are minutes-to-hours long.
    pub worker_concurrency: usize,
    pub worker_idle: Duration,
    /// A connector that hangs must not hold the worker forever.
    pub job_timeout: Duration,
    /// The lease a worker holds on a claimed job. Must outlive `job_timeout`.
    pub job_lease: Duration,
    /// The pool must serve the concurrent workers and at least one API query.
    pub db_max_connections: u32,
    /// A poison job fails after this many claims instead of retrying forever.
    pub max_attempts: u32,
    /// Terminal jobs older than this are deleted. `0` keeps them forever.
    pub job_retention: Duration,
    /// Approvals outlive the job by this long. `None` keeps jobs with
    /// approvals forever.
    pub approval_retention: Option<Duration>,
    /// How often the retention sweep runs.
    pub retention_interval: Duration,
    /// Admission request body ceiling. Job input is caller-controlled.
    pub max_body_bytes: usize,
    /// How long the process waits for in-flight work after a shutdown signal.
    pub shutdown_drain: Duration,
    /// OTLP/gRPC endpoint; logs only when unset.
    pub otlp_endpoint: Option<String>,
    /// A worker heartbeat older than this makes `/ready` fail.
    pub worker_stale: Duration,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("`{0}` is required")]
    Missing(&'static str),
    #[error("`{0}` is invalid")]
    Invalid(&'static str),
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_source(|key| std::env::var(key).ok())
    }

    pub fn from_source(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        // Never fall back to the gateway's `DATABASE_URL`: a runtime boot with
        // the wrong URL would apply `runtime/migrations` to the gateway
        // database. A missing runtime URL is a configuration error.
        let database_url = required(&get, "RUNTIME_DATABASE_URL")?;
        if !database_url.starts_with("postgres://") && !database_url.starts_with("postgresql://") {
            return Err(ConfigError::Invalid("RUNTIME_DATABASE_URL"));
        }

        let bind = get("RUNTIME_BIND")
            .unwrap_or_else(|| "127.0.0.1:8081".to_owned())
            .parse()
            .map_err(|_| ConfigError::Invalid("RUNTIME_BIND"))?;

        let runtime_audience = required(&get, "RUNTIME_AUDIENCE")?;
        let issuer = required(&get, "RUNTIME_ISSUER")?;
        let jwks_url = required(&get, "RUNTIME_JWKS_URL")?;
        if !jwks_url.starts_with("https://") && !jwks_url.starts_with("http://") {
            return Err(ConfigError::Invalid("RUNTIME_JWKS_URL"));
        }

        let clock_skew = Duration::from_secs(parse_or(&get, "RUNTIME_CLOCK_SKEW_SECS", 30_u64)?);
        if clock_skew > Duration::from_secs(300) {
            return Err(ConfigError::Invalid("RUNTIME_CLOCK_SKEW_SECS"));
        }

        let jwks_ttl = Duration::from_secs(parse_or(&get, "RUNTIME_JWKS_TTL_SECS", 300_u64)?);
        if jwks_ttl.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_JWKS_TTL_SECS"));
        }

        let tenant_claim = claim_name(&get, "RUNTIME_TENANT_CLAIM", "tenant")?;
        let customer_claim = claim_name(&get, "RUNTIME_CUSTOMER_CLAIM", "customer_id")?;
        let parent_request_claim =
            claim_name(&get, "RUNTIME_PARENT_REQUEST_CLAIM", "parent_request_id")?;
        let scope_claim = claim_name(&get, "RUNTIME_SCOPE_CLAIM", "scope")?;
        let roles_claim = claim_name(&get, "RUNTIME_ROLES_CLAIM", "roles")?;
        let approval_types = list(&get, "RUNTIME_APPROVAL_TYPES")
            .into_iter()
            .map(|job_type| {
                if !job_type_is_valid(&job_type) {
                    return Err(ConfigError::Invalid("RUNTIME_APPROVAL_TYPES"));
                }
                Ok(job_type)
            })
            .collect::<Result<HashSet<_>, _>>()?;
        let action_scopes = action_scope_map(&get)?;
        if action_scopes
            .keys()
            .any(|job_type| !approval_types.contains(job_type))
        {
            return Err(ConfigError::Invalid("RUNTIME_ACTION_SCOPES"));
        }
        let approval_risk = match get("RUNTIME_APPROVAL_RISK").as_deref() {
            None => RiskClass::ArtifactWrite,
            Some(value) => {
                RiskClass::parse(value).ok_or(ConfigError::Invalid("RUNTIME_APPROVAL_RISK"))?
            }
        };
        let approval_ttl =
            Duration::from_secs(parse_or(&get, "RUNTIME_APPROVAL_TTL_SECS", 86_400_u64)?);
        if approval_ttl.is_zero() || approval_ttl > Duration::from_secs(7 * 86_400) {
            return Err(ConfigError::Invalid("RUNTIME_APPROVAL_TTL_SECS"));
        }
        let approver_role = claim_name(&get, "RUNTIME_APPROVER_ROLE", "approver")?;
        let required_scopes = list(&get, "RUNTIME_REQUIRED_SCOPES");
        if required_scopes
            .iter()
            .any(|scope| !valid_scope(scope))
        {
            return Err(ConfigError::Invalid("RUNTIME_REQUIRED_SCOPES"));
        }

        let environment = get("APP_ENV").unwrap_or_else(|| "development".to_owned());
        let environment = environment.trim().to_owned();
        if environment.is_empty() {
            return Err(ConfigError::Invalid("APP_ENV"));
        }
        let connector = connector_config(&get, &environment)?;

        if environment == "production"
            && (!jwks_url.starts_with("https://") || !issuer.starts_with("https://"))
        {
            // A plaintext JWKS can be substituted by anyone on the path,
            // which would let them mint accepted tokens.
            return Err(ConfigError::Invalid("RUNTIME_JWKS_URL"));
        }

        let worker_idle = duration_ms(&get, "RUNTIME_WORKER_IDLE_MS", Duration::from_secs(1))?;
        if worker_idle.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_WORKER_IDLE_MS"));
        }

        let job_timeout = duration_ms(&get, "RUNTIME_JOB_TIMEOUT_MS", Duration::from_secs(300))?;
        if job_timeout.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_JOB_TIMEOUT_MS"));
        }

        let job_lease = duration_ms(&get, "RUNTIME_JOB_LEASE_MS", Duration::from_secs(600))?;
        if job_lease.is_zero() || job_timeout >= job_lease {
            return Err(ConfigError::Invalid("RUNTIME_JOB_LEASE_MS"));
        }

        let worker_id = get("RUNTIME_WORKER_ID").unwrap_or_else(|| {
            // PID 1 is every container; add entropy so `claimed_by` identifies
            // one replica. Fencing still uses `lease_id`.
            format!("runtime-{}-{:08x}", std::process::id(), fastrand::u32(..))
        });
        let worker_id = worker_id.trim().to_owned();
        // The database column is 128; the worker suffix is appended per slot.
        if worker_id.is_empty() || worker_id.chars().count() > 100 {
            return Err(ConfigError::Invalid("RUNTIME_WORKER_ID"));
        }

        let worker_concurrency: usize = parse_or(&get, "RUNTIME_WORKER_CONCURRENCY", 4)?;
        if !(1..=64).contains(&worker_concurrency) {
            return Err(ConfigError::Invalid("RUNTIME_WORKER_CONCURRENCY"));
        }

        let db_max_connections: u32 = parse_or(&get, "RUNTIME_DB_MAX_CONNECTIONS", 10)?;
        if db_max_connections <= worker_concurrency as u32 {
            return Err(ConfigError::Invalid("RUNTIME_DB_MAX_CONNECTIONS"));
        }

        let max_attempts: u32 = parse_or(&get, "RUNTIME_MAX_ATTEMPTS", 3)?;
        if !(1..=100).contains(&max_attempts) {
            return Err(ConfigError::Invalid("RUNTIME_MAX_ATTEMPTS"));
        }

        let retention_days: u64 = parse_or(&get, "RUNTIME_JOB_RETENTION_DAYS", 30)?;
        let job_retention = Duration::from_secs(retention_days.saturating_mul(86_400));
        let approval_days: u64 = parse_or(&get, "RUNTIME_APPROVAL_RETENTION_DAYS", 90)?;
        let approval_retention =
            (approval_days > 0).then(|| Duration::from_secs(approval_days.saturating_mul(86_400)));
        if !job_retention.is_zero()
            && approval_retention.is_some_and(|retention| retention < job_retention)
        {
            return Err(ConfigError::Invalid("RUNTIME_APPROVAL_RETENTION_DAYS"));
        }

        let retention_interval = duration_ms(
            &get,
            "RUNTIME_RETENTION_INTERVAL_MS",
            Duration::from_secs(6 * 60 * 60),
        )?;
        if retention_interval.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_RETENTION_INTERVAL_MS"));
        }

        let max_body_bytes: usize = parse_or(&get, "RUNTIME_MAX_BODY_BYTES", 1_048_576)?;
        if max_body_bytes < 1024 {
            return Err(ConfigError::Invalid("RUNTIME_MAX_BODY_BYTES"));
        }

        let shutdown_drain =
            duration_ms(&get, "RUNTIME_SHUTDOWN_DRAIN_MS", Duration::from_secs(25))?;
        if shutdown_drain.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_SHUTDOWN_DRAIN_MS"));
        }

        let worker_stale = duration_ms(&get, "RUNTIME_WORKER_STALE_MS", Duration::from_secs(600))?;
        if worker_stale <= job_timeout {
            return Err(ConfigError::Invalid("RUNTIME_WORKER_STALE_MS"));
        }

        let otlp_endpoint =
            get("OTEL_EXPORTER_OTLP_ENDPOINT").filter(|value| !value.trim().is_empty());

        Ok(Self {
            bind,
            database_url: DatabaseUrl(database_url),
            runtime_audience,
            issuer,
            jwks_url,
            clock_skew,
            jwks_ttl,
            tenant_claim,
            customer_claim,
            parent_request_claim,
            scope_claim,
            roles_claim,
            approval_types,
            action_scopes,
            approval_risk,
            approval_ttl,
            approver_role,
            required_scopes,
            environment,
            connector,
            worker_id,
            worker_concurrency,
            worker_idle,
            job_timeout,
            job_lease,
            db_max_connections,
            max_attempts,
            job_retention,
            approval_retention,
            retention_interval,
            max_body_bytes,
            shutdown_drain,
            otlp_endpoint,
            worker_stale,
        })
    }
}

/// Remove the connection string from a database error before it reaches a log.
/// A URL parse or configuration error can embed the URL, including its
/// password; the runtime applies the same redaction discipline as the gateway.
pub fn redact_database_error(message: &str, url: &str) -> String {
    message.replace(url, "<redacted-database-url>")
}

fn parse_or<T>(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: T,
) -> Result<T, ConfigError>
where
    T: std::str::FromStr,
{
    match get(key) {
        None => Ok(default),
        Some(raw) => raw
            .parse()
            .map_err(|_| ConfigError::Invalid(key)),
    }
}

fn claim_name(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: &str,
) -> Result<String, ConfigError> {
    let value = get(key).unwrap_or_else(|| default.to_owned());
    let value = value.trim();
    if value.is_empty() {
        return Err(ConfigError::Invalid(key));
    }
    Ok(value.to_owned())
}

fn duration_ms(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: Duration,
) -> Result<Duration, ConfigError> {
    match get(key) {
        None => Ok(default),
        Some(raw) => raw
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|_| ConfigError::Invalid(key)),
    }
}

fn connector_config(
    get: &impl Fn(&str) -> Option<String>,
    environment: &str,
) -> Result<Option<ConnectorConfig>, ConfigError> {
    let Some(raw) = get("RUNTIME_CONNECTOR_BASE_URL") else {
        return Ok(None);
    };
    let raw = raw.trim();
    let url =
        reqwest::Url::parse(raw).map_err(|_| ConfigError::Invalid("RUNTIME_CONNECTOR_BASE_URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(ConfigError::Invalid("RUNTIME_CONNECTOR_BASE_URL"));
    }
    if environment == "production" && url.scheme() != "https" {
        let loopback = url
            .host_str()
            .is_some_and(|host| matches!(host, "127.0.0.1" | "localhost" | "::1"));
        if !loopback {
            return Err(ConfigError::Invalid("RUNTIME_CONNECTOR_BASE_URL"));
        }
    }

    let collection_path =
        get("RUNTIME_CONNECTOR_COLLECTION_PATH").unwrap_or_else(|| "/records".to_owned());
    let collection_path = collection_path.trim().to_owned();
    if !collection_path.starts_with('/')
        || collection_path.starts_with("//")
        || collection_path.len() > 512
        || collection_path.contains("..")
        || collection_path.contains(['?', '#', '\\'])
        || collection_path
            .chars()
            .any(char::is_control)
    {
        return Err(ConfigError::Invalid("RUNTIME_CONNECTOR_COLLECTION_PATH"));
    }

    let token = get("RUNTIME_CONNECTOR_TOKEN")
        .map(|token| token.trim().to_owned())
        .filter(|token| !token.is_empty());
    if token.as_ref().is_some_and(|token| {
        token
            .chars()
            .any(|c| !c.is_ascii_graphic())
    }) {
        return Err(ConfigError::Invalid("RUNTIME_CONNECTOR_TOKEN"));
    }
    if environment == "production"
        && token.is_some()
        && get("RUNTIME_CONNECTOR_ALLOW_STATIC_TOKEN").as_deref() != Some("true")
    {
        return Err(ConfigError::Invalid("RUNTIME_CONNECTOR_TOKEN"));
    }

    let max_response_bytes: usize =
        parse_or(get, "RUNTIME_CONNECTOR_MAX_RESPONSE_BYTES", 1_048_576)?;
    if !(1024..=64 * 1024 * 1024).contains(&max_response_bytes) {
        return Err(ConfigError::Invalid("RUNTIME_CONNECTOR_MAX_RESPONSE_BYTES"));
    }
    let timeout = duration_ms(get, "RUNTIME_CONNECTOR_TIMEOUT_MS", Duration::from_secs(30))?;
    if timeout.is_zero() {
        return Err(ConfigError::Invalid("RUNTIME_CONNECTOR_TIMEOUT_MS"));
    }

    Ok(Some(ConnectorConfig {
        base_url: url.origin().ascii_serialization(),
        collection_path,
        token: token.map(SecretString::new),
        max_response_bytes,
        timeout,
    }))
}

pub fn duration_seconds(value: Duration) -> i64 {
    i64::try_from(value.as_secs()).unwrap_or(i64::MAX)
}

fn valid_scope(scope: &str) -> bool {
    !scope.is_empty() && scope.len() <= 256 && !scope.chars().any(char::is_control)
}

fn action_scope_map(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<HashMap<String, Vec<String>>, ConfigError> {
    let Some(value) = get("RUNTIME_ACTION_SCOPES") else {
        return Ok(HashMap::new());
    };

    let mut map = HashMap::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (job_type, scopes) = entry
            .split_once('=')
            .ok_or(ConfigError::Invalid("RUNTIME_ACTION_SCOPES"))?;
        let job_type = job_type.trim();
        if !job_type_is_valid(job_type) {
            return Err(ConfigError::Invalid("RUNTIME_ACTION_SCOPES"));
        }
        let scopes: Vec<String> = scopes
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if scopes.is_empty()
            || scopes
                .iter()
                .any(|scope| !valid_scope(scope))
        {
            return Err(ConfigError::Invalid("RUNTIME_ACTION_SCOPES"));
        }
        map.insert(job_type.to_owned(), scopes);
    }

    Ok(map)
}

fn list(get: &impl Fn(&str) -> Option<String>, key: &'static str) -> Vec<String> {
    get(key)
        .map(|value| {
            value
                .split([',', ' '])
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn required(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<String, ConfigError> {
    let value = get(key).ok_or(ConfigError::Missing(key))?;
    let value = value.trim();
    if value.is_empty() {
        return Err(ConfigError::Invalid(key));
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |key| pairs.get(key).cloned()
    }

    fn base() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "RUNTIME_DATABASE_URL",
                "postgres://user:pass@localhost/runtime",
            ),
            ("RUNTIME_AUDIENCE", "runtime"),
            ("RUNTIME_ISSUER", "https://issuer.test"),
            ("RUNTIME_JWKS_URL", "https://issuer.test/jwks"),
        ]
    }

    #[test]
    fn a_minimal_configuration_is_accepted() {
        let config = Config::from_source(source(&base())).expect("config");
        assert_eq!(config.bind.port(), 8081);
        assert_eq!(config.runtime_audience, "runtime");
        assert_eq!(config.environment, "development");
        assert!(config.connector.is_none());
        assert_eq!(config.worker_idle, Duration::from_secs(1));
        assert_eq!(config.issuer, "https://issuer.test");
        assert_eq!(config.jwks_url, "https://issuer.test/jwks");
        assert_eq!(config.clock_skew, Duration::from_secs(30));
        assert_eq!(config.jwks_ttl, Duration::from_secs(300));
        assert_eq!(config.tenant_claim, "tenant");
        assert_eq!(config.customer_claim, "customer_id");
        assert_eq!(config.parent_request_claim, "parent_request_id");
        assert_eq!(config.scope_claim, "scope");
        assert_eq!(config.roles_claim, "roles");
        assert!(config.approval_types.is_empty());
        assert!(config.action_scopes.is_empty());
        assert_eq!(config.approval_risk, RiskClass::ArtifactWrite);
        assert_eq!(config.approval_ttl, Duration::from_secs(86_400));
        assert_eq!(config.approver_role, "approver");
        assert!(config.required_scopes.is_empty());
        assert_eq!(config.job_timeout, Duration::from_secs(300));
        assert_eq!(config.job_lease, Duration::from_secs(600));
        assert_eq!(config.worker_concurrency, 4);
        assert_eq!(config.db_max_connections, 10);
        assert_eq!(config.max_attempts, 3);
        assert_eq!(config.job_retention, Duration::from_secs(30 * 86_400));
        assert_eq!(
            config.approval_retention,
            Some(Duration::from_secs(90 * 86_400))
        );
        assert_eq!(config.retention_interval, Duration::from_secs(6 * 60 * 60));
        assert_eq!(config.max_body_bytes, 1_048_576);
        assert_eq!(config.shutdown_drain, Duration::from_secs(25));
        assert_eq!(config.worker_stale, Duration::from_secs(600));
        assert_eq!(config.otlp_endpoint, None);
        assert!(!config.worker_id.is_empty());
    }

    #[test]
    fn the_database_url_is_required_and_must_be_postgres() {
        assert_eq!(
            Config::from_source(source(&[("RUNTIME_AUDIENCE", "runtime")])).unwrap_err(),
            ConfigError::Missing("RUNTIME_DATABASE_URL")
        );
        assert_eq!(
            Config::from_source(source(&[
                ("RUNTIME_DATABASE_URL", "mysql://localhost/runtime"),
                ("RUNTIME_AUDIENCE", "runtime"),
            ]))
            .unwrap_err(),
            ConfigError::Invalid("RUNTIME_DATABASE_URL")
        );
    }

    #[test]
    fn invalid_numbers_and_an_empty_audience_are_rejected() {
        let mut pairs = base();
        pairs.push(("RUNTIME_WORKER_IDLE_MS", "soon"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_WORKER_IDLE_MS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_AUDIENCE", "   "));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_AUDIENCE")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_JOB_TIMEOUT_MS", "0"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_JOB_TIMEOUT_MS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_JOB_TIMEOUT_MS", "600000"));
        pairs.push(("RUNTIME_JOB_LEASE_MS", "600000"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_JOB_LEASE_MS"),
            "the execution timeout must be shorter than the lease"
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_WORKER_CONCURRENCY", "0"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_WORKER_CONCURRENCY")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_WORKER_CONCURRENCY", "8"));
        pairs.push(("RUNTIME_DB_MAX_CONNECTIONS", "8"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_DB_MAX_CONNECTIONS"),
            "the pool must leave a connection for the API"
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_MAX_ATTEMPTS", "0"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_MAX_ATTEMPTS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_JOB_RETENTION_DAYS", "0"));
        let config = Config::from_source(source(&pairs)).expect("retention can be disabled");
        assert_eq!(config.job_retention, Duration::ZERO);

        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVAL_RETENTION_DAYS", "0"));
        let config = Config::from_source(source(&pairs)).expect("approvals can be kept");
        assert!(config.approval_retention.is_none());

        let mut pairs = base();
        pairs.push(("RUNTIME_JOB_RETENTION_DAYS", "30"));
        pairs.push(("RUNTIME_APPROVAL_RETENTION_DAYS", "7"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_APPROVAL_RETENTION_DAYS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_MAX_BODY_BYTES", "512"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_MAX_BODY_BYTES")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_SHUTDOWN_DRAIN_MS", "0"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_SHUTDOWN_DRAIN_MS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_WORKER_STALE_MS", "1000"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_WORKER_STALE_MS"),
            "the heartbeat threshold must exceed the job timeout"
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_JWKS_URL", "ftp://issuer.test/jwks"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_JWKS_URL")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_CLOCK_SKEW_SECS", "301"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_CLOCK_SKEW_SECS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_TENANT_CLAIM", "  "));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_TENANT_CLAIM")
        );
    }

    #[test]
    fn surrounding_whitespace_in_required_settings_is_trimmed() {
        let mut pairs = base();
        pairs.push(("RUNTIME_AUDIENCE", " runtime "));
        pairs.push(("RUNTIME_TENANT_CLAIM", " tenant "));
        pairs.push(("APP_ENV", " production "));

        let config = Config::from_source(source(&pairs)).expect("config");
        assert_eq!(config.runtime_audience, "runtime");
        assert_eq!(config.tenant_claim, "tenant");
        assert_eq!(config.environment, "production");
    }

    #[test]
    fn approval_policy_settings_are_validated() {
        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVAL_TYPES", "report.generate, invoice.update"));
        pairs.push(("RUNTIME_APPROVAL_RISK", "artifact_write"));
        pairs.push(("RUNTIME_APPROVER_ROLE", "approver"));
        pairs.push(("RUNTIME_REQUIRED_SCOPES", "data:read mcp:read"));
        pairs.push((
            "RUNTIME_ACTION_SCOPES",
            "report.generate=data:read, invoice.update=invoice:write",
        ));
        let config = Config::from_source(source(&pairs)).expect("policy");
        assert_eq!(config.approval_types.len(), 2);
        assert_eq!(config.required_scopes.len(), 2);
        assert_eq!(
            config
                .action_scopes
                .get("invoice.update")
                .map(Vec::as_slice),
            Some(["invoice:write".to_owned()].as_slice())
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVAL_TYPES", "Bad Type"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_APPROVAL_TYPES")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVAL_RISK", "maybe"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_APPROVAL_RISK")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVAL_TTL_SECS", "0"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_APPROVAL_TTL_SECS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_RETENTION_INTERVAL_MS", "0"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_RETENTION_INTERVAL_MS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVAL_TTL_SECS", "604801"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_APPROVAL_TTL_SECS")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVER_ROLE", " "));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_APPROVER_ROLE")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_REQUIRED_SCOPES", "data:read\nmcp:read"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_REQUIRED_SCOPES")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_ACTION_SCOPES", "report.generate=data:read"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_ACTION_SCOPES")
        );

        let mut pairs = base();
        pairs.push(("RUNTIME_APPROVAL_TYPES", "report.generate"));
        pairs.push(("RUNTIME_ACTION_SCOPES", "report.generate"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_ACTION_SCOPES")
        );
    }

    #[test]
    fn connector_settings_are_validated() {
        let mut pairs = base();
        pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com"));
        pairs.push(("RUNTIME_CONNECTOR_COLLECTION_PATH", "/v1/records"));
        pairs.push(("RUNTIME_CONNECTOR_TOKEN", "read-only-token"));
        pairs.push(("RUNTIME_CONNECTOR_MAX_RESPONSE_BYTES", "65536"));
        let config = Config::from_source(source(&pairs)).expect("connector");
        let connector = config.connector.expect("configured");
        assert_eq!(connector.base_url, "https://api.example.com");
        assert_eq!(connector.collection_path, "/v1/records");
        assert_eq!(connector.max_response_bytes, 65_536);
        assert!(
            !format!("{connector:?}").contains("read-only-token"),
            "the token must not appear in Debug"
        );

        for (key, value) in [
            ("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com/path"),
            ("RUNTIME_CONNECTOR_BASE_URL", "ftp://api.example.com"),
            ("RUNTIME_CONNECTOR_COLLECTION_PATH", "records"),
            ("RUNTIME_CONNECTOR_COLLECTION_PATH", "/records?x=1"),
            ("RUNTIME_CONNECTOR_COLLECTION_PATH", "//evil.example"),
            ("RUNTIME_CONNECTOR_TOKEN", "bad\ntoken"),
            ("RUNTIME_CONNECTOR_MAX_RESPONSE_BYTES", "512"),
        ] {
            let mut pairs = base();
            pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com"));
            pairs.push((key, value));
            assert!(
                Config::from_source(source(&pairs)).is_err(),
                "{key}={value} should be rejected"
            );
        }

        let mut pairs = base();
        pairs.push(("APP_ENV", "production"));
        pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "http://api.example.com"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_CONNECTOR_BASE_URL")
        );

        let mut pairs = base();
        pairs.push(("APP_ENV", "production"));
        pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com"));
        pairs.push(("RUNTIME_CONNECTOR_TOKEN", "read-only-token"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_CONNECTOR_TOKEN")
        );

        let mut pairs = base();
        pairs.push(("APP_ENV", "production"));
        pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com"));
        pairs.push(("RUNTIME_CONNECTOR_TOKEN", "read-only-token"));
        pairs.push(("RUNTIME_CONNECTOR_ALLOW_STATIC_TOKEN", "true"));
        assert!(Config::from_source(source(&pairs)).is_ok());
    }

    #[test]
    fn production_requires_https_for_the_issuer_and_jwks() {
        let mut pairs = base();
        pairs.push(("APP_ENV", "production"));
        pairs.push(("RUNTIME_JWKS_URL", "http://issuer.test/jwks"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_JWKS_URL")
        );

        let mut pairs = base();
        pairs.push(("APP_ENV", "production"));
        pairs.push(("RUNTIME_ISSUER", "http://issuer.test"));
        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_JWKS_URL")
        );

        let mut pairs = base();
        pairs.push(("APP_ENV", "production"));
        assert!(Config::from_source(source(&pairs)).is_ok());
    }

    #[test]
    fn an_overlong_worker_id_is_rejected() {
        let overlong = "w".repeat(101);
        let mut pairs = base();
        pairs.push(("RUNTIME_WORKER_ID", overlong.as_str()));

        assert_eq!(
            Config::from_source(source(&pairs)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_WORKER_ID")
        );
    }

    #[test]
    fn the_default_worker_id_is_not_just_the_pid() {
        let config = Config::from_source(source(&base())).expect("config");
        assert!(
            config.worker_id.len() > format!("runtime-{}", std::process::id()).len(),
            "the default must distinguish replicas that all run as PID 1"
        );
    }

    #[test]
    fn database_errors_lose_the_connection_string() {
        let url = "postgres://user:secret@localhost/runtime";
        let message = format!("could not connect to {url}: refused");
        let redacted = redact_database_error(&message, url);

        assert!(!redacted.contains("secret"));
        assert!(redacted.contains("<redacted-database-url>"));
    }

    #[test]
    fn the_database_url_never_appears_in_debug_output() {
        let config = Config::from_source(source(&base())).expect("config");
        let rendered = format!("{config:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("user:pass"));
    }
}
