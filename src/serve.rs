use std::sync::Arc;

use crate::{
    admin,
    admin::cli::ServeArgs,
    app,
    auth::{
        KeyVerifier,
        cache::CachedApiKeyStore,
        store::{ApiKeyStore, postgres::PostgresApiKeyStore},
    },
    config::Config,
    db,
    limits::{BreakerRegistry, RateLimits},
    observability,
    retry::RetryPolicy,
    routing::{RouteRefresh, RouteSource, RouteTableHandle},
    state::AppState,
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) async fn run(args: ServeArgs) -> Result<(), BoxError> {
    let config = Config::from_env()?;

    if args.check_config {
        println!("{config:#?}");
        return Ok(());
    }

    let telemetry = observability::init(&config.telemetry, config.environment.as_str())?;
    let outcome = serve(&config).await;

    if let Err(error) = telemetry.shutdown() {
        tracing::error!(%error, "telemetry shutdown failed");
    }

    outcome
}

/// The part of the shutdown budget that is still available.
fn remaining(deadline: std::time::Instant) -> std::time::Duration {
    deadline.saturating_duration_since(std::time::Instant::now())
}

async fn serve(config: &Config) -> Result<(), BoxError> {
    let pool = db::connect(&config.database).await?;
    db::migrate(&pool).await?;

    // Install the recorder before any component can set a gauge or counter.
    let metrics = metrics_exporter_prometheus::PrometheusBuilder::new().install_recorder()?;

    let verifier = Arc::new(KeyVerifier::with_previous(
        config.auth.pepper.clone(),
        config.auth.previous_peppers.clone(),
    ));
    let oauth = config
        .oauth
        .as_ref()
        .map(crate::auth::oauth::OAuth::new)
        .transpose()
        .map_err(|problem| format!("OAUTH configuration: {problem}"))?
        .map(Arc::new);

    let mut jwks_retry_task = None;

    if let Some(oauth) = &oauth {
        match oauth.warm().await {
            Ok(()) => {}
            Err(error) => {
                // API-key traffic can still start; OAuth requests fail closed.
                tracing::warn!(
                    ?error,
                    "could not warm the JWKS cache; retrying in the background"
                );

                // Readiness holds this replica out of rotation while the cache
                // is empty, so waiting for an inbound OAuth request would never
                // recover. Retry without one.
                let oauth = Arc::clone(oauth);
                jwks_retry_task = Some(tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(10)).await;

                        match oauth.warm().await {
                            Ok(()) => {
                                tracing::info!("JWKS cache warmed after a retry");
                                break;
                            }
                            Err(error) => {
                                tracing::debug!(?error, "JWKS retry failed");
                            }
                        }
                    }
                }));
            }
        }
    }

    let exchange = config
        .oauth
        .as_ref()
        .and_then(|oauth| oauth.token_exchange.as_ref())
        .map(crate::auth::exchange::TokenExchange::new)
        .transpose()
        .map_err(|problem| format!("token exchange configuration: {problem}"))?
        .map(Arc::new);

    let (audit_sink, audit_receiver): (Arc<dyn crate::audit::AuditSink>, _) =
        if config.data_audit.enabled {
            let (sink, receiver) = crate::audit::ChannelAudit::new(
                config.data_audit.queue_capacity,
                config.environment.as_str(),
            );
            (sink, Some(receiver))
        } else {
            (Arc::new(crate::audit::DisabledAudit), None)
        };

    let data_audit_task = audit_receiver.map(|receiver| {
        tokio::spawn(crate::audit::run(
            pool.clone(),
            receiver,
            config.data_audit.batch_size,
        ))
    });
    let data_retention_task = (!config.data_audit.retention.is_zero()).then(|| {
        tokio::spawn(crate::audit::run_retention(
            pool.clone(),
            config.data_audit.retention,
        ))
    });
    // The ledger follows the data-audit retention window. It is a separate
    // table with a separate writer, but a second knob would only invite the
    // two windows to disagree in an incident review.
    let ledger_retention_task = (!config.data_audit.retention.is_zero()).then(|| {
        tokio::spawn(crate::ledger::run_retention(
            pool.clone(),
            config.data_audit.retention,
        ))
    });

    let mut revocation_task = None;

    let store: Arc<dyn ApiKeyStore> = if config.auth.cache_ttl.is_zero() {
        Arc::new(PostgresApiKeyStore::new(pool.clone()))
    } else {
        let cached = Arc::new(CachedApiKeyStore::new(
            Arc::new(PostgresApiKeyStore::new(pool.clone())),
            config.auth.cache_ttl,
        ));

        revocation_task = Some(tokio::spawn(crate::auth::cache::listen_for_revocations(
            pool.clone(),
            Arc::clone(&cached),
        )));

        cached
    };

    let admin = Arc::new(admin::AdminService::new(
        pool.clone(),
        Arc::clone(&verifier),
        config.routing.clone(),
        Arc::clone(&store),
        config.server.max_request_timeout,
        config
            .oauth
            .as_ref()
            .is_some_and(|oauth| oauth.token_exchange.is_some()),
    ));

    let outbox_task = tokio::spawn(admin::run_outbox(pool.clone()));

    seed_development_key(config, &admin).await?;

    let source = RouteSource::new(pool.clone(), config.routing.clone(), exchange.is_some());
    let table = source.load().await?;

    if table.is_empty() {
        tracing::warn!("no routes configured: every request will return 404");
    }

    let routes = RouteTableHandle::new(table).with_stale_after(stale_after(config));
    let refresh = RouteRefresh::new(source, routes.clone(), config.routing.refresh_interval);
    let refresh_task = tokio::spawn(refresh.run());

    // Parsed once and shared by both listeners: the data plane needs it to
    // resolve the caller behind the edge proxy, and the control plane needs it
    // for the audit source address.
    let trusted_proxies = Arc::new(
        crate::net::TrustedProxies::parse(&config.server.trusted_proxies)
            .map_err(|problem| format!("TRUSTED_PROXIES: {problem}"))?,
    );

    // A zero TTL means no cache, which means no input validation.
    let mcp_schemas = (!config.mcp.tool_schema_ttl.is_zero()).then(|| {
        Arc::new(crate::mcp::schema::SchemaCache::new(
            config.mcp.tool_schema_ttl,
        ))
    });

    let state = AppState {
        api_key_store: Arc::clone(&store),
        db: pool,
        verifier,
        oauth,
        exchange,
        routes: routes.clone(),
        limits: Arc::new(RateLimits::new(&config.limits)),
        breakers: Arc::new(BreakerRegistry::new(&config.limits)),
        bulkheads: crate::limits::BulkheadRegistry::new(&config.routing).map(Arc::new),
        retry: Arc::new(RetryPolicy::new(&config.retry)),
        audit: audit_sink,
        mcp_schemas,
        mcp_filter_max_bytes: config.mcp.filter_max_bytes,
        default_request_timeout: config.server.request_timeout,
        max_request_timeout: config.server.max_request_timeout,
        max_response_bytes: config.server.max_response_bytes,
        stream_idle_timeout: config.server.stream_idle_timeout,
        body_limit: config.server.request_body_limit_bytes,
        metrics_token: config.telemetry.metrics_token.clone(),
        metrics,
        // A database blip must not drain every replica: while credentials are
        // still servable from cache, the process can still answer requests.
        readiness: Arc::new(crate::state::Readiness::new(
            std::time::Duration::from_secs(1),
            config.auth.cache_ttl,
        )),
        trusted_proxies: Arc::clone(&trusted_proxies),
    };

    let admin_server = start_admin(config, Arc::clone(&admin), trusted_proxies).await?;
    let audit_task = spawn_audit_pruning(config, Arc::clone(&admin));

    let app = app::build_app(config, state);
    let address = format!("{}:{}", config.server.host, config.server.port);
    let listener = tokio::net::TcpListener::bind(&address).await?;

    log_startup(config, &routes);

    // Reserve part of the shutdown budget for the audit writers before the
    // HTTP drain can spend all of it on long-lived streams.
    let (http_drain, _) = shutdown_budgets(config.server.shutdown_drain);

    let outcome = run_server(
        listener,
        app,
        config.server.header_read_timeout,
        config.server.max_connections,
        http_drain,
        wait_for_shutdown_signal(),
    )
    .await;
    refresh_task.abort();

    // One budget for the whole shutdown: HTTP drain, admin, outbox, and the
    // audit writer each consume from the same deadline. Independent timeouts
    // add up, and an orchestrator that SIGKILLs mid-drain loses the queue and
    // the outbox this order exists to protect.
    let deadline = match &outcome {
        Ok(stopped_at) => *stopped_at + config.server.shutdown_drain,
        Err(_) => std::time::Instant::now() + config.server.shutdown_drain,
    };

    // Stop accepting control-plane writes before stopping their audit writer.
    stop_admin(admin_server, remaining(deadline)).await;

    let outbox_drain = remaining(deadline).min(std::time::Duration::from_secs(10));

    let audit_outbox = tokio::time::timeout(outbox_drain, async {
        loop {
            match admin.drain_audit_outbox().await {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "audit outbox did not fully drain before shutdown");
                    break;
                }
            }
        }
    })
    .await;

    if audit_outbox.is_err() {
        tracing::warn!("audit outbox drain timed out; committed intents remain queued");
    }

    outbox_task.abort();
    audit_task.abort();
    if let Some(task) = data_retention_task {
        task.abort();
    }
    if let Some(task) = ledger_retention_task {
        task.abort();
    }
    if let Some(task) = data_audit_task {
        // Let the audit writer drain the queue before exit. The app (and the
        // sink's last sender) is dropped when `run_server` returns. Use most of
        // the process drain budget; a stalled database is reported explicitly.
        let audit_drain = remaining(deadline).min(std::time::Duration::from_secs(20));

        if tokio::time::timeout(audit_drain, task)
            .await
            .is_err()
        {
            metrics::counter!(crate::metric_names::DATA_AUDIT_SHUTDOWN_TIMEOUTS_TOTAL).increment(1);
            tracing::warn!("data audit did not drain before shutdown; queued events may be lost");
        }
    }
    if let Some(task) = revocation_task {
        task.abort();
    }
    if let Some(task) = jwks_retry_task {
        task.abort();
    }

    outcome.map(|_| ())
}

/// One structured line that answers "what did this process just come up as?",
/// plus an advisory for every valid-but-risky setting.
fn log_startup(config: &Config, routes: &RouteTableHandle) {
    let table = routes.snapshot();

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        environment = config.environment.as_str(),
        listen = %format!("{}:{}", config.server.host, config.server.port),
        admin = if config.admin.tokens.is_empty() {
            "disabled"
        } else {
            config.admin.bind.as_str()
        },
        routes = table.len(),
        table_version = table.version(),
        credential_cache_secs = config.auth.cache_ttl.as_secs(),
        ip_limit_per_min = config.limits.ip_per_minute,
        tenant_limit_per_min = config.limits.tenant_per_minute,
        user_limit_per_min = config.limits.user_per_minute,
        retry_attempts = config.retry.max_attempts,
        trusted_proxies = config.server.trusted_proxies.len(),
        oauth = if config.oauth.is_some() {
            "resource-server"
        } else {
            "disabled"
        },
        token_exchange = config
            .oauth
            .as_ref()
            .is_some_and(|oauth| oauth.token_exchange.is_some()),
        data_audit = config.data_audit.enabled,
        cors_origins = config.server.cors_allowed_origins.len(),
        "gateway ready"
    );

    for note in config.advisories() {
        tracing::warn!("{note}");
    }
}
struct AdminServer {
    task: tokio::task::JoinHandle<Result<(), BoxError>>,
    shutdown: tokio::sync::oneshot::Sender<()>,
}
async fn start_admin(
    config: &Config,
    service: Arc<admin::AdminService>,
    trusted_proxies: Arc<crate::net::TrustedProxies>,
) -> Result<Option<AdminServer>, BoxError> {
    if config.admin.tokens.is_empty() {
        return Ok(None);
    }

    let app = admin::http::router(
        service,
        Arc::new(config.admin.tokens.clone()),
        config.admin.timeout,
        trusted_proxies,
        config.admin.rate_limit_per_minute,
    );
    let listener = tokio::net::TcpListener::bind(&config.admin.bind).await?;

    tracing::info!(bind = %config.admin.bind, "admin API listening");

    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let header_read_timeout = config.server.header_read_timeout;

    let task = tokio::spawn(async move {
        run_server(
            listener,
            app,
            header_read_timeout,
            // The control plane is an internal listener; keep its footprint small.
            64,
            std::time::Duration::from_secs(5),
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
        .map(|_| ())
    });

    Ok(Some(AdminServer { task, shutdown }))
}

async fn stop_admin(server: Option<AdminServer>, budget: std::time::Duration) {
    let Some(server) = server else {
        return;
    };

    let _ = server.shutdown.send(());

    match tokio::time::timeout(budget, server.task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => tracing::warn!(%error, "admin API stopped with an error"),
        Ok(Err(join_error)) => tracing::warn!(%join_error, "admin API task failed"),
        Err(_) => tracing::warn!("admin API did not drain within the shutdown budget"),
    }
}

/// Audit rows are append-only by design, so retention is a scheduled delete
/// rather than an overwrite.
fn spawn_audit_pruning(
    config: &Config,
    service: Arc<admin::AdminService>,
) -> tokio::task::JoinHandle<()> {
    let retention = config.admin.audit_retention;

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(6 * 60 * 60));

        loop {
            ticker.tick().await;

            match service.prune_audit(retention).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "pruned audit rows"),
                Err(error) => tracing::warn!(%error, "audit pruning failed"),
            }
        }
    })
}

async fn seed_development_key(
    config: &Config,
    service: &admin::AdminService,
) -> Result<(), BoxError> {
    let Some(secret) = &config.auth.dev_api_key_secret else {
        return Ok(());
    };

    service
        .seed_development_key(secret.expose(), &config.auth.dev_api_key_scopes)
        .await?;

    tracing::warn!("development API key seeded; never enable this in production");

    Ok(())
}

/// Split the single shutdown budget so the HTTP drain cannot spend the time the
/// audit writers need. Returns `(connections, audit reserve)`.
fn shutdown_budgets(budget: std::time::Duration) -> (std::time::Duration, std::time::Duration) {
    let reserve = (budget / 5)
        .max(std::time::Duration::from_secs(1))
        .min(budget);
    (budget.saturating_sub(reserve), reserve)
}

/// Serves one listener with a bounded connection count, a header-read timeout,
/// and graceful drain. Returns the instant `shutdown` resolved, after every
/// connection has finished or the drain budget expires.
async fn run_server(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    header_read_timeout: std::time::Duration,
    max_connections: usize,
    drain: std::time::Duration,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<std::time::Instant, BoxError> {
    use hyper_util::{
        rt::{TokioExecutor, TokioIo, TokioTimer},
        server::conn::auto,
        service::TowerToHyperService,
    };
    use std::sync::Arc;
    use tokio::sync::{Semaphore, watch};
    use tower::ServiceExt as _;

    let permits = Arc::new(Semaphore::new(max_connections));
    let (stop_tx, stop_rx) = watch::channel(());
    let mut connections = tokio::task::JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            // Finished connections must be reaped or the JoinSet grows for the
            // lifetime of the process.
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "accept failed; continuing");
                        continue;
                    }
                };

                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    metrics::counter!(crate::metric_names::CONNECTIONS_REJECTED_TOTAL).increment(1);
                    tracing::warn!(%peer, "connection limit reached; refusing");
                    drop(stream);
                    continue;
                };

                let app = app.clone();
                let mut stop = stop_rx.clone();

                connections.spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = TowerToHyperService::new(tower::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let app = app.clone();

                            async move {
                                let mut request = request.map(axum::body::Body::new);

                                // The per-IP limiter and the audit trail both
                                // depend on the real peer address.
                                request
                                    .extensions_mut()
                                    .insert(axum::extract::ConnectInfo(peer));

                                app.oneshot(request).await
                            }
                        },
                    ));

                    let mut builder = auto::Builder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_read_timeout);

                    let connection = builder.serve_connection_with_upgrades(io, service);
                    tokio::pin!(connection);

                    tokio::select! {
                        result = connection.as_mut() => {
                            if let Err(error) = result {
                                tracing::debug!(%error, "connection ended with an error");
                            }
                        }
                        _ = stop.changed() => {
                            connection.as_mut().graceful_shutdown();
                            let _ = connection.await;
                        }
                    }

                    drop(permit);
                });
            }
        }
    }

    let stopped_at = std::time::Instant::now();
    tracing::info!("shutdown requested; draining in-flight connections");
    let _ = stop_tx.send(());

    let deadline = tokio::time::sleep(drain);
    tokio::pin!(deadline);
    let mut drained = true;

    loop {
        tokio::select! {
            _ = &mut deadline => {
                drained = false;
                break;
            }
            joined = connections.join_next() => {
                if joined.is_none() {
                    break;
                }
            }
        }
    }

    if drained {
        tracing::info!("drained cleanly");
    } else {
        tracing::warn!("drain timed out; exiting with connections still open");
    }

    Ok(stopped_at)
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
                tracing::error!(%error, "could not install SIGTERM handler; waiting for Ctrl-C");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// How long a snapshot may go unrefreshed before readiness fails.
///
/// A failed refresh means the database is unreachable, not that the compiled
/// policy became wrong — the snapshot in memory is still the one the operator
/// published. Readiness therefore keeps the window at least as long as the
/// credential cache, or the fleet would drain on a database blip before the
/// cache that exists to survive one is exhausted.
fn stale_after(config: &Config) -> std::time::Duration {
    let refresh = config.routing.refresh_interval;

    (refresh * 3 + std::time::Duration::from_secs(5)).max(config.auth.cache_ttl + refresh)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shutdown_budget_reserves_time_for_audit() {
        let (http, audit) = shutdown_budgets(std::time::Duration::from_secs(25));
        assert_eq!(audit, std::time::Duration::from_secs(5));
        assert_eq!(http, std::time::Duration::from_secs(20));

        let (http, audit) = shutdown_budgets(std::time::Duration::from_millis(500));
        assert_eq!(audit, std::time::Duration::from_millis(500));
        assert!(http.is_zero());
    }

    #[test]
    fn the_staleness_window_covers_the_credential_cache() {
        let mut config = crate::testing::config();
        config.auth.cache_ttl = std::time::Duration::from_secs(30);
        config.routing.refresh_interval = std::time::Duration::from_secs(2);

        assert_eq!(stale_after(&config), std::time::Duration::from_secs(32));
    }

    #[test]
    fn the_shutdown_budget_is_shared_and_never_negative() {
        let now = std::time::Instant::now();

        assert_eq!(remaining(now), std::time::Duration::ZERO);
        assert!(
            remaining(now + std::time::Duration::from_secs(5)) <= std::time::Duration::from_secs(5)
        );
    }

    #[test]
    fn a_disabled_cache_keeps_the_short_window() {
        let mut config = crate::testing::config();
        config.auth.cache_ttl = std::time::Duration::ZERO;
        config.routing.refresh_interval = std::time::Duration::from_secs(2);

        assert_eq!(stale_after(&config), std::time::Duration::from_secs(11));
    }
}
