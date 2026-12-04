//! Runtime bootstrap.
//!
//! The binary owns composition only: configuration, database, token validator,
//! connector, worker, and the HTTP server. Logic lives in the modules.

use std::sync::Arc;

use api_runtime::{
    api, auth,
    config::{self, Config},
    connector, credentials,
    domain::approval::APPROVAL_POLICY_VERSION,
    engine, evidence, observability, store, worker,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("api-runtime {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    dotenvy::dotenv().ok();

    if std::env::args().nth(1).as_deref() == Some("migrate") {
        let url = Config::migration_database_url()?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(url.as_str())
            .await
            .map_err(|_| "cannot connect to the runtime migration database")?;
        store::postgres::PgJobStore::migrate(&pool).await?;
        println!("runtime migrations applied");
        return Ok(());
    }

    let config = Config::from_env()?;
    let environment = config.environment.as_str();
    let telemetry = observability::init(config.otlp_endpoint.as_deref(), environment)
        .map_err(|error| error.to_string())?;

    let pool = match sqlx::postgres::PgPoolOptions::new()
        .max_connections(config.db_max_connections)
        .acquire_timeout(std::time::Duration::from_secs(5))
        // A lock wait or a hung statement must not pin a pooled connection
        // until the process is restarted. These are server-side deadlines, so
        // they also bound work done after the client stops waiting.
        .after_connect(|connection, _| {
            Box::pin(async move {
                use sqlx::Executor as _;

                for statement in [
                    "SET statement_timeout = '15s'",
                    "SET lock_timeout = '5s'",
                    "SET idle_in_transaction_session_timeout = '30s'",
                ] {
                    connection.execute(statement).await?;
                }

                Ok(())
            })
        })
        .connect(config.database_url.as_str())
        .await
    {
        Ok(pool) => pool,
        Err(error) => {
            let message =
                config::redact_database_error(&error.to_string(), config.database_url.as_str());
            tracing::error!(%message, "cannot connect to the runtime database");
            return Err("cannot connect to the runtime database".into());
        }
    };
    if config.migrate_on_startup {
        store::postgres::PgJobStore::migrate(&pool).await?;
    } else {
        store::postgres::PgJobStore::verify_schema(&pool).await?;
    }

    let jobs_concrete = Arc::new(
        store::postgres::PgJobStore::with_tenant_job_limit(pool.clone(), config.tenant_job_limit)
            .with_tenant_running_limit(config.tenant_running_limit),
    );
    let jobs: Arc<dyn store::JobStore> = jobs_concrete;
    let approval_feed = Arc::new(store::approval_feed::PgApprovalFeed::new(pool.clone()));
    let approvals_concrete = Arc::new(store::PgApprovalStore::with_tenant_job_limit(
        pool,
        config.tenant_job_limit,
    ));
    let approvals: Arc<dyn store::ApprovalStore> = approvals_concrete.clone();
    let reconciliation: Arc<dyn store::approval::reconciliation::ReconciliationStore> =
        approvals_concrete.clone();
    let policy = api::ApprovalPolicy::from_config(&config);
    // Always available: old approvals must remain decidable/revocable even if
    // the current deployment has an empty gated-type set. `create_job` only
    // consults it for a type that the policy actually gates.
    let admission: Option<Arc<dyn store::AdmissionStore>> = {
        let admission: Arc<dyn store::AdmissionStore> = approvals_concrete;
        Some(admission)
    };

    let jwks = Arc::new(
        auth::HttpJwks::with_max_age(
            config.jwks_url.clone(),
            config.jwks_ttl,
            config.jwks_max_age,
        )
        .map_err(|error| format!("could not build the JWKS client: {}", error.without_url()))?,
    );

    // Readiness requires a loaded key set, so the process must fetch it without
    // waiting for the traffic that readiness is holding back.
    let jwks_refresh = Arc::clone(&jwks);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            jwks_refresh.refresh_if_stale().await;
        }
    });
    let tokens: Arc<dyn auth::TokenValidator> = Arc::new(auth::JwtValidator::new(
        auth::JwtConfig {
            issuer: config.issuer.clone(),
            audience: config.runtime_audience.clone(),
            leeway: config.clock_skew.as_secs(),
            tenant_claim: config.tenant_claim.clone(),
            customer_claim: config.customer_claim.clone(),
            parent_request_claim: config.parent_request_claim.clone(),
            scope_claim: config.scope_claim.clone(),
            roles_claim: config.roles_claim.clone(),
        },
        jwks,
    ));
    tracing::info!(
        issuer = %config.issuer,
        audience = %config.runtime_audience,
        "JWKS token validation configured"
    );

    let connector: Arc<dyn engine::Connector> = match config.connector.clone() {
        Some(connector_config) => {
            let token = connector_config.token.clone();
            let provider: Arc<dyn credentials::CredentialProvider> =
                Arc::new(match config.connector_partition.clone() {
                    Some((tenant, customer)) => {
                        credentials::StaticTokenProvider::for_partition(token, tenant, customer)
                    }
                    None => credentials::StaticTokenProvider::new(token),
                });
            Arc::new(
                connector::ReadOnlyHttpConnector::new(connector_config, provider)
                    .map_err(|error| format!("could not build the connector: {error}"))?,
            )
        }
        None => Arc::new(engine::UnconfiguredConnector),
    };
    let engine = Arc::new(engine::Engine::new(connector));
    let evidence: Arc<dyn evidence::EvidenceSink> = Arc::new(evidence::StdoutEvidenceSink);
    let base_worker = worker::WorkerConfig {
        id: config.worker_id.clone(),
        environment: environment.to_owned(),
        timeout: config.job_timeout,
        lease: config.job_lease,
        max_attempts: config.max_attempts,
        approval_ttl: config.approval_ttl,
        approval_types: config.approval_types.clone(),
        policy_version: APPROVAL_POLICY_VERSION.to_owned(),
        action_scopes: config.action_scopes.clone(),
        required_scopes: config.required_scopes.clone(),
        provenance: config.provenance.clone(),
    };

    // Install the recorder before the workers start so early counters are kept.
    let metrics = metrics_exporter_prometheus::PrometheusBuilder::new()
        .install_recorder()
        .map_err(|error| format!("could not install metrics: {error}"))?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let heartbeat = worker::Heartbeat::new();
    let mut workers = Vec::new();

    for index in 0..config.worker_concurrency {
        let mut worker_config = base_worker.clone();
        worker_config.id = format!("{}-{index}", config.worker_id);
        workers.push(tokio::spawn(worker::supervise(
            Arc::clone(&jobs),
            Arc::clone(&approvals),
            admission.clone(),
            Arc::clone(&engine),
            Arc::clone(&evidence),
            Arc::new(worker_config),
            config.worker_idle,
            heartbeat.clone(),
            shutdown_rx.clone(),
        )));
    }

    let sweep = tokio::spawn(worker::run_lease_sweep(
        Arc::clone(&jobs),
        config.lease_sweep_interval,
        shutdown_rx.clone(),
    ));

    let retention = if config.job_retention.is_zero() {
        None
    } else {
        Some(tokio::spawn(worker::run_retention(
            Arc::clone(&jobs),
            config.job_retention,
            config.approval_retention,
            config.retention_interval,
            shutdown_rx.clone(),
        )))
    };

    let approval_expiry = admission.as_ref().map(|admission| {
        tokio::spawn(worker::run_approval_expiry(
            Arc::clone(admission),
            Arc::clone(&evidence),
            environment.to_owned(),
            std::time::Duration::from_secs(30),
            shutdown_rx,
        ))
    });

    let state = api::AppState {
        store: jobs,
        approvals,
        admission,
        approval_feed: Some(approval_feed),
        reconciliation: Some(reconciliation),
        policy,
        tokens,
        evidence: Arc::clone(&evidence),
        provenance: config.provenance,
        environment: environment.to_owned(),
        max_body_bytes: config.max_body_bytes,
        metrics,
        heartbeat,
        worker_stale: config.worker_stale,
    };
    let (api_app, ops_app) = match config.ops_bind {
        Some(_) => (api::api_router(state.clone()), Some(api::ops_router(state))),
        None => (api::router(state), None),
    };

    let api_listener = tokio::net::TcpListener::bind(config.bind).await?;
    tracing::info!(bind = %config.bind, "runtime API listening");

    let shutdown_at = std::sync::Arc::new(std::sync::OnceLock::new());
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    // Record the signal instant and stop the workers and the listener at once.
    // The HTTP drain must not delay the worker signal, or workers keep taking
    // jobs they cannot finish.
    let signal_task = {
        let shutdown_at = std::sync::Arc::clone(&shutdown_at);
        let stop_tx = stop_tx.clone();
        let workers = shutdown_tx.clone();

        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_at.set(std::time::Instant::now());
            let _ = stop_tx.send(true);
            let _ = workers.send(true);
        })
    };

    let mut stop_rx = stop_rx;
    let api_server = axum::serve(api_listener, api_app).with_graceful_shutdown(async move {
        let _ = stop_rx.wait_for(|stop| *stop).await;
    });

    // The drain clock starts on the signal, not at startup. A stuck client must
    // not hold the process open forever.
    let drain = config.shutdown_drain;
    let mut deadline_rx = stop_tx.subscribe();
    let drain_deadline = async move {
        let _ = deadline_rx.wait_for(|stop| *stop).await;
        tokio::time::sleep(drain).await;
    };

    match (config.ops_bind, ops_app) {
        (Some(ops_bind), Some(ops_app)) => {
            let ops_listener = tokio::net::TcpListener::bind(ops_bind).await?;
            tracing::info!(bind = %ops_bind, "runtime operations listening");
            let mut ops_stop = stop_tx.subscribe();
            let ops_server =
                axum::serve(ops_listener, ops_app).with_graceful_shutdown(async move {
                    let _ = ops_stop.wait_for(|stop| *stop).await;
                });

            tokio::select! {
                result = api_server => match result {
                    Ok(()) => {}
                    Err(error) => tracing::error!(%error, "runtime API server stopped with an error"),
                },
                result = ops_server => match result {
                    Ok(()) => {}
                    Err(error) => tracing::error!(%error, "runtime operations server stopped with an error"),
                },
                _ = drain_deadline => tracing::warn!(
                    "runtime HTTP drain timed out after {} ms; closing open connections",
                    config.shutdown_drain.as_millis()
                ),
            }
        }
        _ => {
            tokio::select! {
                result = api_server => match result {
                    Ok(()) => {}
                    Err(error) => tracing::error!(%error, "runtime HTTP server stopped with an error"),
                },
                _ = drain_deadline => tracing::warn!(
                    "runtime HTTP drain timed out after {} ms; closing open connections",
                    config.shutdown_drain.as_millis()
                ),
            }
        }
    }
    // Also covers a serve error before any signal arrived.
    let _ = shutdown_tx.send(true);
    signal_task.abort();

    // HTTP, workers, and the background loops share one budget: independent
    // timeouts add up and outlive an orchestrator's grace period.
    let deadline = shutdown_at
        .get()
        .copied()
        .unwrap_or_else(std::time::Instant::now)
        + config.shutdown_drain;
    let drain = tokio::time::timeout(remaining(deadline), async {
        for handle in workers {
            let _ = handle.await;
        }
        let _ = sweep.await;
        if let Some(handle) = retention {
            let _ = handle.await;
        }
        if let Some(handle) = approval_expiry {
            let _ = handle.await;
        }
    })
    .await;

    if drain.is_err() {
        tracing::warn!(
            "runtime drain timed out after {} ms; in-flight leases will recover",
            config.shutdown_drain.as_millis()
        );
    }

    telemetry
        .shutdown()
        .map_err(|error| error.to_string())?;

    Ok(())
}

/// The part of the shutdown budget that is still available.
fn remaining(deadline: std::time::Instant) -> std::time::Duration {
    deadline.saturating_duration_since(std::time::Instant::now())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(error) => {
                tracing::error!(%error, "could not install the SIGTERM handler; waiting for Ctrl-C");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        // Containers and orchestrators terminate with SIGTERM; on non-Unix
        // platforms Ctrl-C is the only portable signal.
        let _ = tokio::signal::ctrl_c().await;
    }
}
