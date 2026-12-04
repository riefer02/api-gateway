//! Runtime configuration. The same discipline as the gateway: every setting is
//! read here, validated here, and has a test.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    time::Duration,
};

use crate::domain::{RiskClass, job_type_is_valid};

pub(crate) const DEFAULT_TENANT_JOB_LIMIT: u32 = 1_000;
pub(crate) const DEFAULT_TENANT_RUNNING_LIMIT: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppEnvironment {
    Development,
    Production,
}

impl AppEnvironment {
    fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
        }
    }
}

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
    /// Separate listener for `/health`, `/ready`, `/metrics`, and the
    /// dashboard. `None` keeps the single-listener layout for local runs.
    pub ops_bind: Option<SocketAddr>,
    pub database_url: DatabaseUrl,
    pub migrate_on_startup: bool,
    pub runtime_audience: String,
    pub issuer: String,
    pub jwks_url: String,
    pub clock_skew: Duration,
    pub jwks_ttl: Duration,
    pub jwks_max_age: Duration,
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
    pub provenance: Option<crate::domain::job::Provenance>,
    pub environment: AppEnvironment,
    pub connector: Option<ConnectorConfig>,
    pub connector_partition: Option<(String, String)>,
    pub worker_id: String,
    /// How many jobs this process executes concurrently. One is a scalability
    /// bug: agent jobs are minutes-to-hours long.
    pub worker_concurrency: usize,
    pub tenant_job_limit: u32,
    pub tenant_running_limit: u32,
    pub worker_idle: Duration,
    /// A connector that hangs must not hold the worker forever.
    pub job_timeout: Duration,
    /// The lease a worker holds on a claimed job. The worker renews it while
    /// executing, so it can be shorter than `job_timeout`.
    pub job_lease: Duration,
    /// How often the lease sweep requeues expired claims.
    pub lease_sweep_interval: Duration,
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

    pub fn migration_database_url() -> Result<DatabaseUrl, ConfigError> {
        let get = |key: &str| std::env::var(key).ok();
        database_url(&get, environment(&get)?)
    }

    pub fn from_source(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let environment = environment(&get)?;
        let database_url = database_url(&get, environment)?;
        let migrate_on_startup = parse_or(
            &get,
            "RUNTIME_DB_MIGRATE_ON_STARTUP",
            !environment.is_production(),
        )?;

        let bind = get("RUNTIME_BIND")
            .unwrap_or_else(|| "127.0.0.1:8081".to_owned())
            .parse()
            .map_err(|_| ConfigError::Invalid("RUNTIME_BIND"))?;
        let ops_bind = get("RUNTIME_OPS_BIND")
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| ConfigError::Invalid("RUNTIME_OPS_BIND"))
            })
            .transpose()?;
        if ops_bind == Some(bind) || (environment.is_production() && ops_bind.is_none()) {
            return Err(ConfigError::Invalid("RUNTIME_OPS_BIND"));
        }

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

        let jwks_max_age =
            Duration::from_secs(parse_or(&get, "RUNTIME_JWKS_MAX_AGE_SECS", 3600_u64)?);
        if jwks_max_age < jwks_ttl || jwks_max_age > Duration::from_secs(86_400) {
            return Err(ConfigError::Invalid("RUNTIME_JWKS_MAX_AGE_SECS"));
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

        let provenance = provenance(&get)?;
        let connector = connector_config(&get, environment)?;
        if environment.is_production() && connector.is_none() {
            return Err(ConfigError::Missing("RUNTIME_CONNECTOR_BASE_URL"));
        }
        let connector_partition = if connector.is_some() {
            let tenant = get("RUNTIME_CONNECTOR_TENANT");
            let customer = get("RUNTIME_CONNECTOR_CUSTOMER");
            let valid = |value: &str| {
                !value.is_empty()
                    && value.chars().count() <= 128
                    && value.trim() == value
                    && !value.chars().any(char::is_control)
            };
            match (tenant, customer) {
                (Some(tenant), Some(customer)) if valid(&tenant) && valid(&customer) => {
                    Some((tenant, customer))
                }
                (None, None) if !environment.is_production() => None,
                _ => {
                    return Err(ConfigError::Invalid(
                        "RUNTIME_CONNECTOR_TENANT / RUNTIME_CONNECTOR_CUSTOMER",
                    ));
                }
            }
        } else {
            None
        };

        if environment.is_production()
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

        let job_lease = duration_ms(&get, "RUNTIME_JOB_LEASE_MS", Duration::from_secs(60))?;
        if job_lease.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_JOB_LEASE_MS"));
        }
        let lease_sweep_interval =
            duration_ms(&get, "RUNTIME_LEASE_SWEEP_MS", Duration::from_secs(30))?;
        if lease_sweep_interval.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_LEASE_SWEEP_MS"));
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

        let tenant_job_limit =
            parse_or(&get, "RUNTIME_TENANT_JOB_LIMIT", DEFAULT_TENANT_JOB_LIMIT)?;
        if !(1..=100_000).contains(&tenant_job_limit) {
            return Err(ConfigError::Invalid("RUNTIME_TENANT_JOB_LIMIT"));
        }
        let tenant_running_limit = parse_or(
            &get,
            "RUNTIME_TENANT_RUNNING_LIMIT",
            DEFAULT_TENANT_RUNNING_LIMIT.min(tenant_job_limit),
        )?;
        if !(1..=tenant_job_limit).contains(&tenant_running_limit) {
            return Err(ConfigError::Invalid("RUNTIME_TENANT_RUNNING_LIMIT"));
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
            ops_bind,
            database_url,
            migrate_on_startup,
            runtime_audience,
            issuer,
            jwks_url,
            clock_skew,
            jwks_ttl,
            jwks_max_age,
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
            provenance,
            environment,
            connector,
            connector_partition,
            worker_id,
            worker_concurrency,
            tenant_job_limit,
            tenant_running_limit,
            worker_idle,
            job_timeout,
            job_lease,
            lease_sweep_interval,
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

fn environment(get: &impl Fn(&str) -> Option<String>) -> Result<AppEnvironment, ConfigError> {
    match get("APP_ENV").as_deref().map(str::trim) {
        None | Some("development") => Ok(AppEnvironment::Development),
        Some("production") => Ok(AppEnvironment::Production),
        _ => Err(ConfigError::Invalid("APP_ENV")),
    }
}

fn database_url(
    get: &impl Fn(&str) -> Option<String>,
    environment: AppEnvironment,
) -> Result<DatabaseUrl, ConfigError> {
    // Keep the migration command and server tied to the runtime database name.
    let raw = required(get, "RUNTIME_DATABASE_URL")?;
    if !(raw.starts_with("postgres://") || raw.starts_with("postgresql://")) {
        return Err(ConfigError::Invalid("RUNTIME_DATABASE_URL"));
    }
    let options = raw
        .parse::<sqlx::postgres::PgConnectOptions>()
        .map_err(|_| ConfigError::Invalid("RUNTIME_DATABASE_URL"))?;
    if environment.is_production()
        && !matches!(
            options.get_ssl_mode(),
            sqlx::postgres::PgSslMode::VerifyFull
        )
    {
        return Err(ConfigError::Invalid("RUNTIME_DATABASE_URL"));
    }
    Ok(DatabaseUrl(raw))
}

fn provenance(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<crate::domain::job::Provenance>, ConfigError> {
    const KEYS: [&str; 3] = [
        "RUNTIME_MODEL_ID",
        "RUNTIME_PROMPT_REVISION",
        "RUNTIME_TOOL_POLICY_VERSION",
    ];
    if KEYS
        .iter()
        .all(|key| get(key).is_none())
    {
        return Ok(None);
    }
    let identifier = |key| {
        let value = required(get, key)?;
        if value.len() > 128
            || !value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:/@+-".contains(&byte))
        {
            return Err(ConfigError::Invalid(key));
        }
        Ok(value)
    };
    Ok(Some(crate::domain::job::Provenance {
        model_id: identifier(KEYS[0])?,
        prompt_revision: identifier(KEYS[1])?,
        policy_version: identifier(KEYS[2])?,
    }))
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
    environment: AppEnvironment,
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
    if environment.is_production() && url.scheme() != "https" {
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
    if environment.is_production()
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
mod tests;
