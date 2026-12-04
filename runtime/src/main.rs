//! Runtime bootstrap.
//!
//! The binary owns composition only: configuration, database, token validator,
//! connector, worker, and the HTTP server. Logic lives in the modules.

use std::{sync::Arc, time::Duration};

use axum::Router;
use tokio::{net::TcpListener, sync::watch, time::Instant};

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
    let api_listener = TcpListener::bind(config.bind).await?;
    tracing::info!(bind = %config.bind, "runtime API listening");

    let (api_app, ops_server) = match config.ops_bind {
        Some(bind) => {
            let listener = TcpListener::bind(bind).await?;
            tracing::info!(%bind, "runtime operations listening");
            (
                api::api_router(state.clone()),
                Some((listener, api::ops_router(state))),
            )
        }
        None => (api::router(state), None),
    };

    let drain_budget = config.shutdown_drain;
    let (stop_tx, stop_rx) = watch::channel(None);

    // Stop claiming work as soon as the listeners start draining. Both use
    // the deadline established at the signal.
    let signal_task = {
        let stop_tx = stop_tx.clone();
        let workers = shutdown_tx.clone();

        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = stop_tx.send(Some(Instant::now() + drain_budget));
            let _ = workers.send(true);
        })
    };

    serve_http((api_listener, api_app), ops_server, stop_rx, drain_budget).await;
    // Also covers a serve error before any signal arrived.
    let _ = shutdown_tx.send(true);
    signal_task.abort();

    let deadline = stop_tx
        .borrow()
        .unwrap_or_else(|| Instant::now() + drain_budget);
    let drain = tokio::time::timeout_at(deadline, async {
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

async fn serve_http(
    api: (TcpListener, Router),
    ops: Option<(TcpListener, Router)>,
    shutdown: watch::Receiver<Option<Instant>>,
    drain_budget: Duration,
) {
    let api = serve_listener("api", api, shutdown.clone());
    let ops = async {
        if let Some(ops) = ops {
            serve_listener("ops", ops, shutdown.clone()).await?;
        }
        Ok(())
    };
    let listeners = async { tokio::try_join!(api, ops) };
    let drain_deadline = async {
        if let Some(deadline) = wait_for_http_shutdown(shutdown.clone()).await {
            tokio::time::sleep_until(deadline).await;
        }
    };

    tokio::select! {
        _ = listeners => {}
        _ = drain_deadline => tracing::warn!(
            "runtime HTTP drain timed out after {} ms; closing open connections",
            drain_budget.as_millis()
        ),
    }
}

async fn serve_listener(
    name: &'static str,
    (listener, app): (TcpListener, Router),
    shutdown: watch::Receiver<Option<Instant>>,
) -> std::io::Result<()> {
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = wait_for_http_shutdown(shutdown).await;
        })
        .await;
    if let Err(error) = &result {
        tracing::error!(%error, listener = name, "runtime HTTP server stopped with an error");
    }
    result
}

async fn wait_for_http_shutdown(mut shutdown: watch::Receiver<Option<Instant>>) -> Option<Instant> {
    shutdown
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|deadline| *deadline)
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

#[cfg(test)]
mod tests {
    use axum::{extract::State, routing::get};
    use tokio::sync::Notify;

    use super::*;

    #[derive(Default)]
    struct RequestGate {
        started: Notify,
        finish: Notify,
    }

    async fn gated_listener() -> (
        (TcpListener, Router),
        std::net::SocketAddr,
        Arc<RequestGate>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let address = listener
            .local_addr()
            .expect("listener address");
        let gate = Arc::new(RequestGate::default());
        let app = Router::new()
            .route(
                "/",
                get(|State(gate): State<Arc<RequestGate>>| async move {
                    gate.started.notify_one();
                    gate.finish.notified().await;
                    "finished"
                }),
            )
            .with_state(Arc::clone(&gate));
        ((listener, app), address, gate)
    }

    #[tokio::test]
    async fn shutdown_waits_for_requests_on_both_http_listeners() {
        let (api, api_address, api_gate) = gated_listener().await;
        let (ops, ops_address, ops_gate) = gated_listener().await;
        let (stop, shutdown) = watch::channel(None);
        let budget = Duration::from_secs(5);
        let mut serving = tokio::spawn(serve_http(api, Some(ops), shutdown, budget));

        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let request = |address| {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .get(format!("http://{address}/"))
                    .send()
                    .await
                    .expect("response")
                    .text()
                    .await
                    .expect("response body")
            })
        };
        let api_response = request(api_address);
        let ops_response = request(ops_address);

        tokio::time::timeout(budget, async {
            tokio::join!(api_gate.started.notified(), ops_gate.started.notified());
            stop.send(Some(Instant::now() + budget))
                .expect("signal shutdown");
            api_gate.finish.notify_one();
            assert_eq!(api_response.await.expect("API request"), "finished");

            assert!(
                tokio::time::timeout(Duration::from_millis(200), &mut serving)
                    .await
                    .is_err(),
                "server returned while the operations listener still had an in-flight request",
            );

            ops_gate.finish.notify_one();
            assert_eq!(
                ops_response
                    .await
                    .expect("operations request"),
                "finished"
            );
            serving.await.expect("HTTP drain");
        })
        .await
        .expect("both requests drained within budget");
    }
}
