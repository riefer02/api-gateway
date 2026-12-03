use axum::{extract::State, http::StatusCode};

use crate::state::AppState;

pub(crate) async fn live() -> StatusCode {
    StatusCode::OK
}

/// Readiness is dependency-aware: a gateway that cannot authenticate anyone or
/// whose route table has stopped refreshing is removed from rotation.
pub(crate) async fn ready(State(state): State<AppState>) -> StatusCode {
    if state.routes.is_config_invalid() {
        metrics::gauge!(crate::metric_names::READY).set(0.0);
        tracing::warn!("readiness check failed: the route table was rejected by the compiler");
        return StatusCode::SERVICE_UNAVAILABLE;
    }

    if state.routes.is_stale() {
        metrics::gauge!(crate::metric_names::READY).set(0.0);
        tracing::warn!(
            "readiness check failed: route table has not refreshed within its staleness window"
        );
        return StatusCode::SERVICE_UNAVAILABLE;
    }

    // OAuth is configured but no JWKS is cached: every bearer JWT would fail
    // with `503` from the key-set path, so this replica cannot serve its
    // intended traffic even though Postgres is reachable.
    if let Some(oauth) = state.oauth.as_ref()
        && oauth.requires_jwks_for_readiness()
        && !oauth.jwks_ready()
    {
        metrics::gauge!(crate::metric_names::READY).set(0.0);
        tracing::warn!("readiness check failed: no OAuth signing keys are cached");
        return StatusCode::SERVICE_UNAVAILABLE;
    }

    let healthy = state.readiness.check(&state.db).await;
    metrics::gauge!(crate::metric_names::READY).set(if healthy { 1.0 } else { 0.0 });

    if healthy {
        StatusCode::OK
    } else {
        tracing::warn!("readiness check failed: database unreachable");
        StatusCode::SERVICE_UNAVAILABLE
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::routing::{RouteTable, RouteTableHandle};

    #[tokio::test]
    async fn readiness_reports_a_stale_route_table() {
        let mut state = crate::testing::empty_state();

        state.routes = RouteTableHandle::new(RouteTable::for_tests(1, Vec::new()))
            .with_stale_after(Duration::from_millis(0));

        tokio::time::sleep(Duration::from_millis(5)).await;

        assert!(state.routes.is_stale());
        assert_eq!(ready(State(state)).await, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn readiness_accepts_a_fresh_table() {
        let state = crate::testing::empty_state();

        assert!(!state.routes.is_stale());
    }

    fn oauth_config(require_jwks_for_readiness: bool) -> crate::config::OAuthConfig {
        crate::config::OAuthConfig {
            issuer: "https://auth.example.com".to_owned(),
            audience: "https://gateway.example.com/mcp".to_owned(),
            jwks_uri: "https://auth.example.com/jwks".to_owned(),
            algorithms: vec!["rs256".to_owned()],
            clock_skew: Duration::from_secs(5),
            jwks_ttl: Duration::from_secs(300),
            jwks_max_age: Duration::from_secs(3600),
            require_jwks_for_readiness,
            resource: "https://gateway.example.com/mcp".to_owned(),
            authorization_servers: vec!["https://auth.example.com".to_owned()],
            scopes_supported: vec!["mcp:tools".to_owned()],
            default_tenant: "oauth".to_owned(),
            audit_claims: Vec::new(),
            token_exchange: None,
        }
    }

    #[tokio::test]
    async fn readiness_fails_when_oauth_has_no_keys() {
        let mut state = crate::testing::empty_state();
        state.oauth = Some(std::sync::Arc::new(
            crate::auth::oauth::OAuth::new(&oauth_config(true)).expect("oauth"),
        ));

        assert_eq!(ready(State(state)).await, StatusCode::SERVICE_UNAVAILABLE);
    }
}
