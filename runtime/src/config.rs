//! Runtime configuration. The same discipline as the gateway: every setting is
//! read here, validated here, and has a test.

use std::{net::SocketAddr, time::Duration};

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

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    pub database_url: DatabaseUrl,
    pub runtime_audience: String,
    pub environment: String,
    pub worker_id: String,
    pub worker_idle: Duration,
    /// A connector that hangs must not hold the worker forever.
    pub job_timeout: Duration,
    /// The lease a worker holds on a claimed job. Must outlive `job_timeout`.
    pub job_lease: Duration,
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
        let database_url = required(&get, "DATABASE_URL")?;
        if !database_url.starts_with("postgres://") && !database_url.starts_with("postgresql://") {
            return Err(ConfigError::Invalid("DATABASE_URL"));
        }

        let bind = get("RUNTIME_BIND")
            .unwrap_or_else(|| "127.0.0.1:8081".to_owned())
            .parse()
            .map_err(|_| ConfigError::Invalid("RUNTIME_BIND"))?;

        let runtime_audience = required(&get, "RUNTIME_AUDIENCE")?;

        let environment = get("APP_ENV").unwrap_or_else(|| "development".to_owned());
        if environment.trim().is_empty() {
            return Err(ConfigError::Invalid("APP_ENV"));
        }

        let worker_idle = match get("RUNTIME_WORKER_IDLE_MS") {
            None => Duration::from_secs(1),
            Some(raw) => Duration::from_millis(
                raw.parse()
                    .map_err(|_| ConfigError::Invalid("RUNTIME_WORKER_IDLE_MS"))?,
            ),
        };
        if worker_idle.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_WORKER_IDLE_MS"));
        }

        let job_timeout = match get("RUNTIME_JOB_TIMEOUT_MS") {
            None => Duration::from_secs(300),
            Some(raw) => Duration::from_millis(
                raw.parse()
                    .map_err(|_| ConfigError::Invalid("RUNTIME_JOB_TIMEOUT_MS"))?,
            ),
        };
        if job_timeout.is_zero() {
            return Err(ConfigError::Invalid("RUNTIME_JOB_TIMEOUT_MS"));
        }

        let job_lease = match get("RUNTIME_JOB_LEASE_MS") {
            None => Duration::from_secs(600),
            Some(raw) => Duration::from_millis(
                raw.parse()
                    .map_err(|_| ConfigError::Invalid("RUNTIME_JOB_LEASE_MS"))?,
            ),
        };
        if job_lease.is_zero() || job_timeout >= job_lease {
            return Err(ConfigError::Invalid("RUNTIME_JOB_LEASE_MS"));
        }

        let worker_id =
            get("RUNTIME_WORKER_ID").unwrap_or_else(|| format!("runtime-{}", std::process::id()));
        if worker_id.trim().is_empty() {
            return Err(ConfigError::Invalid("RUNTIME_WORKER_ID"));
        }

        Ok(Self {
            bind,
            database_url: DatabaseUrl(database_url),
            runtime_audience,
            environment,
            worker_id,
            worker_idle,
            job_timeout,
            job_lease,
        })
    }
}

/// Remove the connection string from a database error before it reaches a log.
/// A URL parse or configuration error can embed the URL, including its
/// password; the runtime applies the same redaction discipline as the gateway.
pub fn redact_database_error(message: &str, url: &str) -> String {
    message.replace(url, "<redacted-database-url>")
}

fn required(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<String, ConfigError> {
    let value = get(key).ok_or(ConfigError::Missing(key))?;
    if value.trim().is_empty() {
        return Err(ConfigError::Invalid(key));
    }
    Ok(value)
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
            ("DATABASE_URL", "postgres://user:pass@localhost/runtime"),
            ("RUNTIME_AUDIENCE", "runtime"),
        ]
    }

    #[test]
    fn a_minimal_configuration_is_accepted() {
        let config = Config::from_source(source(&base())).expect("config");
        assert_eq!(config.bind.port(), 8081);
        assert_eq!(config.runtime_audience, "runtime");
        assert_eq!(config.environment, "development");
        assert_eq!(config.worker_idle, Duration::from_secs(1));
        assert_eq!(config.job_timeout, Duration::from_secs(300));
        assert_eq!(config.job_lease, Duration::from_secs(600));
        assert!(!config.worker_id.is_empty());
    }

    #[test]
    fn the_database_url_is_required_and_must_be_postgres() {
        assert_eq!(
            Config::from_source(source(&[("RUNTIME_AUDIENCE", "runtime")])).unwrap_err(),
            ConfigError::Missing("DATABASE_URL")
        );
        assert_eq!(
            Config::from_source(source(&[
                ("DATABASE_URL", "mysql://localhost/runtime"),
                ("RUNTIME_AUDIENCE", "runtime"),
            ]))
            .unwrap_err(),
            ConfigError::Invalid("DATABASE_URL")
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
