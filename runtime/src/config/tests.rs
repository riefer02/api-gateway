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

fn production() -> Vec<(&'static str, &'static str)> {
    let mut pairs = base();
    pairs.extend([
        ("APP_ENV", "production"),
        (
            "RUNTIME_DATABASE_URL",
            "postgres://user:pass@localhost/runtime?sslmode=verify-full",
        ),
        ("RUNTIME_OPS_BIND", "127.0.0.1:8082"),
        ("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com"),
        ("RUNTIME_CONNECTOR_TENANT", "tenant-a"),
        ("RUNTIME_CONNECTOR_CUSTOMER", "customer-a"),
    ]);
    pairs
}

#[test]
fn a_minimal_configuration_is_accepted() {
    let config = Config::from_source(source(&base())).expect("config");
    assert_eq!(config.bind.port(), 8081);
    assert_eq!(config.ops_bind, None);
    assert_eq!(config.runtime_audience, "runtime");
    assert_eq!(config.environment, AppEnvironment::Development);
    assert_eq!(config.environment.as_str(), "development");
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
    assert_eq!(config.job_lease, Duration::from_secs(60));
    assert_eq!(config.lease_sweep_interval, Duration::from_secs(30));
    assert_eq!(config.worker_concurrency, 4);
    assert_eq!(config.tenant_running_limit, 4);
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
fn tenant_running_limit_cannot_exceed_admission_capacity() {
    let mut values = base();
    values.push(("RUNTIME_TENANT_JOB_LIMIT", "2"));
    assert_eq!(
        Config::from_source(source(&values))
            .unwrap()
            .tenant_running_limit,
        2
    );
    for limit in ["0", "3"] {
        let mut configured = values.clone();
        configured.push(("RUNTIME_TENANT_RUNNING_LIMIT", limit));
        assert_eq!(
            Config::from_source(source(&configured)).unwrap_err(),
            ConfigError::Invalid("RUNTIME_TENANT_RUNNING_LIMIT")
        );
    }
}

#[test]
fn provenance_is_optional_but_requires_three_safe_labels_when_enabled() {
    assert!(
        Config::from_source(source(&base()))
            .unwrap()
            .provenance
            .is_none()
    );
    let mut values = base();
    values.push(("RUNTIME_MODEL_ID", "reference/v1"));
    assert!(matches!(
        Config::from_source(source(&values)),
        Err(ConfigError::Missing("RUNTIME_PROMPT_REVISION"))
    ));
    values.push(("RUNTIME_PROMPT_REVISION", "summary-v1"));
    values.push(("RUNTIME_TOOL_POLICY_VERSION", "policy-v2"));
    assert_eq!(
        Config::from_source(source(&values))
            .unwrap()
            .provenance
            .unwrap()
            .prompt_revision,
        "summary-v1"
    );
    values.push(("RUNTIME_PROMPT_REVISION", "invalid\nrevision"));
    assert!(matches!(
        Config::from_source(source(&values)),
        Err(ConfigError::Invalid("RUNTIME_PROMPT_REVISION"))
    ));
}

#[test]
fn the_ops_listener_must_differ_from_the_api_listener() {
    let mut values = base();
    values.push(("RUNTIME_OPS_BIND", "0.0.0.0:8082"));
    let config = Config::from_source(source(&values)).expect("config");
    assert_eq!(
        config
            .ops_bind
            .expect("ops bind")
            .port(),
        8082
    );

    let mut same = base();
    same.push(("RUNTIME_OPS_BIND", "127.0.0.1:8081"));
    assert_eq!(
        Config::from_source(source(&same)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_OPS_BIND")
    );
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
    pairs.push(("RUNTIME_JOB_TIMEOUT_MS", "300000"));
    pairs.push(("RUNTIME_JOB_LEASE_MS", "60000"));
    assert!(
        Config::from_source(source(&pairs)).is_ok(),
        "a short lease is safe because the worker renews it"
    );

    let mut pairs = base();
    pairs.push(("RUNTIME_JOB_LEASE_MS", "0"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_JOB_LEASE_MS")
    );

    let mut pairs = base();
    pairs.push(("RUNTIME_LEASE_SWEEP_MS", "0"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_LEASE_SWEEP_MS")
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
    let mut pairs = production();
    pairs.push(("RUNTIME_AUDIENCE", " runtime "));
    pairs.push(("RUNTIME_TENANT_CLAIM", " tenant "));
    pairs.push(("APP_ENV", " production "));

    let config = Config::from_source(source(&pairs)).expect("config");
    assert_eq!(config.runtime_audience, "runtime");
    assert_eq!(config.tenant_claim, "tenant");
    assert_eq!(config.environment, AppEnvironment::Production);
    assert_eq!(config.environment.as_str(), "production");
    assert!(!config.migrate_on_startup);
}

#[test]
fn production_requires_database_identity_and_a_connector() {
    let mut pairs = production();
    pairs.retain(|(name, _)| *name != "RUNTIME_CONNECTOR_BASE_URL");
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Missing("RUNTIME_CONNECTOR_BASE_URL")
    );
    pairs.push((
        "RUNTIME_DATABASE_URL",
        "postgres://user:pass@localhost/runtime?sslmode=require",
    ));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_DATABASE_URL")
    );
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

    let mut pairs = production();
    pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "http://api.example.com"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_CONNECTOR_BASE_URL")
    );

    let mut pairs = production();
    pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com"));
    pairs.push(("RUNTIME_CONNECTOR_TOKEN", "read-only-token"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_CONNECTOR_TOKEN")
    );

    let mut pairs = production();
    pairs.push(("RUNTIME_CONNECTOR_BASE_URL", "https://api.example.com"));
    pairs.push(("RUNTIME_CONNECTOR_TOKEN", "read-only-token"));
    pairs.push(("RUNTIME_CONNECTOR_ALLOW_STATIC_TOKEN", "true"));
    pairs.retain(|(key, _)| *key != "RUNTIME_CONNECTOR_TENANT");
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_CONNECTOR_TENANT / RUNTIME_CONNECTOR_CUSTOMER")
    );
    pairs.push(("RUNTIME_CONNECTOR_TENANT", "tenant-a"));
    pairs.push(("RUNTIME_CONNECTOR_CUSTOMER", "customer-a"));
    assert!(Config::from_source(source(&pairs)).is_ok());
}

#[test]
fn production_requires_https_for_the_issuer_and_jwks() {
    let mut pairs = production();
    pairs.push(("RUNTIME_JWKS_URL", "http://issuer.test/jwks"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_JWKS_URL")
    );

    let mut pairs = production();
    pairs.push(("RUNTIME_ISSUER", "http://issuer.test"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_JWKS_URL")
    );

    let pairs = production();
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

#[test]
fn queue_capacity_must_be_positive() {
    let mut pairs = base();
    pairs.push(("RUNTIME_TENANT_JOB_LIMIT", "0"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_TENANT_JOB_LIMIT")
    );
}

#[test]
fn jwks_maximum_age_cannot_precede_the_refresh_age() {
    let mut pairs = base();
    pairs.push(("RUNTIME_JWKS_MAX_AGE_SECS", "299"));
    assert_eq!(
        Config::from_source(source(&pairs)).unwrap_err(),
        ConfigError::Invalid("RUNTIME_JWKS_MAX_AGE_SECS")
    );
}
