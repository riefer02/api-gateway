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
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .json()
        .init();

    let config = Config::from_env()?;

    let pool = match sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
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
    let worker_config = Arc::new(worker::WorkerConfig {
        id: config.worker_id.clone(),
        environment: config.environment.clone(),
        timeout: config.job_timeout,
        lease: config.job_lease,
    });

    tokio::spawn(worker::run_forever(
        Arc::clone(&jobs),
        Arc::clone(&engine),
        evidence,
        worker_config,
        config.worker_idle,
    ));

    let app = api::router(api::AppState {
        store: jobs,
        tokens,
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
