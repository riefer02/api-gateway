//! Runtime bootstrap.
//!
//! The binary owns composition only: configuration, database, token validator,
//! connector, worker, and the HTTP server. Logic lives in the modules.

use std::sync::Arc;

use api_runtime::{
    api, auth,
    config::{self, Config},
    engine, evidence, store, worker,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("api-runtime {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();

    let config = Config::from_env()?;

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

    // Token validation is the next slice. Until then every authenticated route
    // refuses the caller rather than trusting a header.
    let tokens: Arc<dyn auth::TokenValidator> = Arc::new(auth::DenyAll);
    tracing::warn!("token validation is not configured; authenticated routes return 503");

    let engine = Arc::new(engine::Engine::new(Arc::new(engine::UnconfiguredConnector)));
    let evidence: Arc<dyn evidence::EvidenceSink> = Arc::new(evidence::TracingEvidenceSink);
    let base_worker = worker::WorkerConfig {
        id: config.worker_id.clone(),
        environment: config.environment.clone(),
        timeout: config.job_timeout,
        lease: config.job_lease,
        max_attempts: config.max_attempts,
    };

    for index in 0..config.worker_concurrency {
        let mut worker_config = base_worker.clone();
        worker_config.id = format!("{}-{index}", config.worker_id);
        tokio::spawn(worker::run_forever(
            Arc::clone(&jobs),
            Arc::clone(&engine),
            Arc::clone(&evidence),
            Arc::new(worker_config),
            config.worker_idle,
        ));
    }

    tokio::spawn(worker::run_lease_sweep(
        Arc::clone(&jobs),
        std::time::Duration::from_secs(30),
    ));

    if !config.job_retention.is_zero() {
        tokio::spawn(worker::run_retention(
            Arc::clone(&jobs),
            config.job_retention,
            std::time::Duration::from_secs(6 * 60 * 60),
        ));
    }

    let app = api::router(api::AppState {
        store: jobs,
        tokens,
        evidence: Arc::clone(&evidence),
        environment: config.environment.clone(),
        max_body_bytes: config.max_body_bytes,
    });

    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    tracing::info!(bind = %config.bind, "runtime listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;

    Ok(())
}

async fn shutdown() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::warn!(%error, "could not install the shutdown signal");
    }
}
