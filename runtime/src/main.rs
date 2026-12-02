//! Runtime bootstrap.
//!
//! The binary owns composition only: configuration, database, token validator,
//! connector, worker, and the HTTP server. Logic lives in the modules.

use std::sync::Arc;

use api_runtime::{
    api, auth,
    config::{self, Config},
    engine, evidence, observability, store, worker,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("api-runtime {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    dotenvy::dotenv().ok();

    let config = Config::from_env()?;
    let telemetry = observability::init(config.otlp_endpoint.as_deref(), &config.environment)
        .map_err(|error| error.to_string())?;

    let pool = match sqlx::postgres::PgPoolOptions::new()
        .max_connections(config.db_max_connections)
        .acquire_timeout(std::time::Duration::from_secs(5))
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
    store::postgres::PgJobStore::migrate(&pool).await?;

    let jobs: Arc<dyn store::JobStore> = Arc::new(store::postgres::PgJobStore::new(pool));

    let jwks = Arc::new(
        auth::HttpJwks::new(config.jwks_url.clone(), config.jwks_ttl)
            .map_err(|error| format!("could not build the JWKS client: {error}"))?,
    );
    let tokens: Arc<dyn auth::TokenValidator> = Arc::new(auth::JwtValidator::new(
        auth::JwtConfig {
            issuer: config.issuer.clone(),
            audience: config.runtime_audience.clone(),
            leeway: config.clock_skew.as_secs(),
            tenant_claim: config.tenant_claim.clone(),
            customer_claim: config.customer_claim.clone(),
            parent_request_claim: config.parent_request_claim.clone(),
        },
        jwks,
    ));
    tracing::info!(
        issuer = %config.issuer,
        audience = %config.runtime_audience,
        "JWKS token validation configured"
    );

    let engine = Arc::new(engine::Engine::new(Arc::new(engine::UnconfiguredConnector)));
    let evidence: Arc<dyn evidence::EvidenceSink> = Arc::new(evidence::TracingEvidenceSink);
    let base_worker = worker::WorkerConfig {
        id: config.worker_id.clone(),
        environment: config.environment.clone(),
        timeout: config.job_timeout,
        lease: config.job_lease,
        max_attempts: config.max_attempts,
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let heartbeat = worker::Heartbeat::new();
    let mut workers = Vec::new();

    for index in 0..config.worker_concurrency {
        let mut worker_config = base_worker.clone();
        worker_config.id = format!("{}-{index}", config.worker_id);
        workers.push(tokio::spawn(worker::supervise(
            Arc::clone(&jobs),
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
        std::time::Duration::from_secs(30),
        shutdown_rx.clone(),
    ));

    let retention = if config.job_retention.is_zero() {
        None
    } else {
        Some(tokio::spawn(worker::run_retention(
            Arc::clone(&jobs),
            config.job_retention,
            std::time::Duration::from_secs(6 * 60 * 60),
            shutdown_rx,
        )))
    };

    let metrics = metrics_exporter_prometheus::PrometheusBuilder::new()
        .install_recorder()
        .map_err(|error| format!("could not install metrics: {error}"))?;

    let app = api::router(api::AppState {
        store: jobs,
        tokens,
        evidence: Arc::clone(&evidence),
        environment: config.environment.clone(),
        max_body_bytes: config.max_body_bytes,
        metrics,
        heartbeat,
        worker_stale: config.worker_stale,
    });

    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    tracing::info!(bind = %config.bind, "runtime listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(shutdown_tx.clone()))
        .await?;

    // Stop claiming new work and let in-flight jobs finish within the budget.
    // A job that outlives the budget is recovered by its lease.
    let _ = shutdown_tx.send(true);
    let drain = tokio::time::timeout(config.shutdown_drain, async {
        for handle in workers {
            let _ = handle.await;
        }
        let _ = sweep.await;
        if let Some(handle) = retention {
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

async fn shutdown_signal(shutdown: tokio::sync::watch::Sender<bool>) {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::warn!(%error, "could not install the shutdown signal");
    }
    let _ = shutdown.send(true);
}
