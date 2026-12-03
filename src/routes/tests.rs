use crate::testing;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use tower::ServiceExt;

#[tokio::test]
async fn health_is_public() {
    let response = crate::app::build_app(&testing::config(), testing::empty_state())
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn panics_use_the_json_envelope_and_carry_the_request_id() {
    let response = crate::app::build_app(&testing::config(), testing::empty_state())
        .oneshot(
            Request::builder()
                .uri("/__panic")
                .header("x-request-id", "panic-test-id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("JSON envelope");

    assert_eq!(json["error"]["code"], "internal_error");
    assert_eq!(json["error"]["request_id"], "panic-test-id");
}

#[tokio::test]
async fn unknown_routes_use_the_json_envelope() {
    let (app, token) = testing::app("https://upstream.test", std::time::Duration::from_secs(1));

    let response = app
        .oneshot(testing::authorized("/nope", &token))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();

    assert!(body.contains("\"code\":\"not_found\""));
}

#[tokio::test]
async fn wrong_method_returns_405_with_allow() {
    let (app, token) = testing::app("https://upstream.test", std::time::Duration::from_secs(1));

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/swapi/people/1")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        response
            .headers()
            .get("allow")
            .and_then(|value| value.to_str().ok()),
        Some("GET, POST, HEAD")
    );
}

#[tokio::test]
async fn declared_oversize_bodies_return_the_envelope() {
    let (app, token) = testing::app("https://upstream.test", std::time::Duration::from_secs(1));

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi/people/1")
                .header("authorization", format!("Bearer {token}"))
                .header("content-length", "2000000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();

    assert!(body.contains("\"code\":\"payload_too_large\""));
}

#[tokio::test]
async fn request_deadline_uses_the_envelope() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(1_500)),
        )
        .mount(&upstream)
        .await;

    let config = testing::config_with(&[("REQUEST_TIMEOUT_SECS", "1")]);
    let (app, token) =
        testing::app_with(&config, &upstream.uri(), std::time::Duration::from_secs(5));

    let response = app
        .oneshot(testing::authorized("/swapi/people/1", &token))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();

    assert!(body.contains("\"code\":\"upstream_timeout\""));
}

#[tokio::test]
async fn configured_trusted_proxies_drive_the_forwarded_client_address() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let config = testing::config_with(&[("TRUSTED_PROXIES", "127.0.0.1")]);
    let (app, token) =
        testing::app_with(&config, &upstream.uri(), std::time::Duration::from_secs(1));

    let mut request = testing::authorized("/swapi/people/1", &token);
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(
            "127.0.0.1:54321"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        ));
    request
        .headers_mut()
        .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let requests = upstream
        .received_requests()
        .await
        .expect("recorded requests");
    // The peer is a configured proxy, so the caller is the forwarded
    // address. Before the wiring fix this was the proxy's own address,
    // which collapsed every caller into one rate-limit bucket.
    assert_eq!(
        requests[0]
            .headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok()),
        Some("203.0.113.9")
    );
}

#[tokio::test]
async fn unauthenticated_callers_cannot_probe_routes() {
    let (app, _token) = testing::app("https://upstream.test", std::time::Duration::from_secs(1));

    for uri in ["/nope", "/swapi/people/1"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
}

fn oauth_config() -> Vec<(&'static str, &'static str)> {
    vec![
        ("OAUTH_ISSUER", "https://issuer.test"),
        ("OAUTH_AUDIENCE", "https://gateway.test/mcp"),
        ("OAUTH_JWKS_URI", "https://issuer.test/jwks"),
        ("OAUTH_RESOURCE", "https://gateway.test/mcp"),
        ("OAUTH_AUTHORIZATION_SERVERS", "https://issuer.test"),
        ("OAUTH_SCOPES_SUPPORTED", "mcp:tools"),
    ]
}

fn app_with_policy(upstream_uri: &str, policy: crate::mcp::ToolPolicy) -> (axum::Router, String) {
    app_with_policy_and_config(upstream_uri, policy, &testing::config())
}

fn app_with_policy_and_config(
    upstream_uri: &str,
    policy: crate::mcp::ToolPolicy,
    config: &crate::config::Config,
) -> (axum::Router, String) {
    let (mut state, token) =
        testing::state(config, upstream_uri, std::time::Duration::from_secs(2));

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            upstream_uri,
            std::time::Duration::from_secs(2),
            policy,
            None,
            None,
        )],
    ));

    (crate::app::build_app(config, state), token)
}

/// A route with the caller-supplied pool and a recording audit sink. The
/// sequence tests need a real database and need to assert what was audited.
fn app_with_policy_and_pool(
    upstream_uri: &str,
    policy: crate::mcp::ToolPolicy,
    config: &crate::config::Config,
    pool: sqlx::PgPool,
) -> (
    axum::Router,
    String,
    std::sync::Arc<testing::RecordingAudit>,
) {
    let (mut state, token) =
        testing::state(config, upstream_uri, std::time::Duration::from_secs(2));

    state.db = pool;
    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            upstream_uri,
            std::time::Duration::from_secs(2),
            policy,
            None,
            None,
        )],
    ));

    let recorder = std::sync::Arc::new(testing::RecordingAudit::default());
    state.audit = recorder.clone();

    (crate::app::build_app(config, state), token, recorder)
}

fn unreachable_pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://test:test@127.0.0.1:1/test")
        .expect("lazy pool")
}

fn sequence_policy(max_calls: Option<u64>) -> crate::mcp::ToolPolicy {
    crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: Some(crate::mcp::SequencePolicy {
            max_calls,
            ..crate::mcp::SequencePolicy::default()
        }),
    }
}

fn service_policy() -> crate::mcp::ToolPolicy {
    crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    }
}

fn with_oauth(state: &mut crate::state::AppState, config: &crate::config::Config) {
    state.oauth = Some(std::sync::Arc::new(
        crate::auth::oauth::OAuth::new(
            config
                .oauth
                .as_ref()
                .expect("oauth config"),
        )
        .expect("oauth"),
    ));
}

#[tokio::test]
async fn protected_resource_metadata_is_public_and_absent_without_oauth() {
    let config = testing::config_with(&oauth_config());
    let mut state = testing::empty_state_with(&config);
    with_oauth(&mut state, &config);

    let app = crate::app::build_app(&config, state);

    for uri in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{uri}");

        let body = to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(body["resource"], "https://gateway.test/mcp");
        assert_eq!(body["authorization_servers"][0], "https://issuer.test");
    }

    let other = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/other")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::NOT_FOUND);

    let app = crate::app::build_app(&testing::config(), testing::empty_state());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn oauth_failures_include_a_discovery_challenge() {
    let config = testing::config_with(&oauth_config());
    let (mut state, _token) = testing::state(
        &config,
        "https://upstream.test",
        std::time::Duration::from_secs(1),
    );
    with_oauth(&mut state, &config);

    let app = crate::app::build_app(&config, state);

    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/swapi/people/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let challenge = missing
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(challenge.contains("resource_metadata="));
    assert!(challenge.contains("scope=\"mcp:tools\""));

    let invalid = app
        .oneshot(
            Request::builder()
                .uri("/swapi/people/1")
                .header("authorization", "Bearer not.a.valid-jwt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
    assert!(
        invalid
            .headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("error=\"invalid_token\"")
    );
}

#[tokio::test]
async fn a_route_deadline_can_exceed_the_default() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(1_500)),
        )
        .mount(&upstream)
        .await;

    let config = testing::config_with(&[("REQUEST_TIMEOUT_SECS", "1")]);
    let (mut state, token) =
        testing::state(&config, &upstream.uri(), std::time::Duration::from_secs(2));

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            &upstream.uri(),
            std::time::Duration::from_secs(2),
            crate::mcp::ToolPolicy::default(),
            Some(std::time::Duration::from_secs(3)),
            None,
        )],
    ));

    let app = crate::app::build_app(&config, state);
    let response = app
        .oneshot(testing::authorized("/swapi/people/1", &token))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_route_response_cap_is_enforced() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("x".repeat(2_048)))
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (mut state, token) =
        testing::state(&config, &upstream.uri(), std::time::Duration::from_secs(2));

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            &upstream.uri(),
            std::time::Duration::from_secs(2),
            crate::mcp::ToolPolicy::default(),
            None,
            Some(1_024),
        )],
    ));

    let app = crate::app::build_app(&config, state);
    let response = app
        .oneshot(testing::authorized("/swapi/people/1", &token))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();

    assert!(body.contains("\"code\":\"response_too_large\""));
}

#[tokio::test]
async fn a_zero_response_cap_means_unlimited() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("x".repeat(4_096)))
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (mut state, token) =
        testing::state(&config, &upstream.uri(), std::time::Duration::from_secs(2));

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            &upstream.uri(),
            std::time::Duration::from_secs(2),
            crate::mcp::ToolPolicy::default(),
            None,
            Some(0),
        )],
    ));

    let app = crate::app::build_app(&config, state);
    let response = app
        .oneshot(testing::authorized("/swapi/people/1", &token))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 8_192)
        .await
        .unwrap();
    assert_eq!(body.len(), 4_096);
}

#[tokio::test]
async fn an_authenticated_404_does_not_write_an_audit_row() {
    let config = testing::config();
    let (mut state, token) = testing::state(
        &config,
        "https://upstream.test",
        std::time::Duration::from_secs(1),
    );

    let recorder = std::sync::Arc::new(testing::RecordingAudit::default());
    state.audit = recorder.clone();

    let app = crate::app::build_app(&config, state);
    let response = app
        .oneshot(testing::authorized("/not-a-route", &token))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(
        recorder.events().is_empty(),
        "pre-route rejects must not become per-call audit rows"
    );
}

#[tokio::test]
async fn a_denied_tool_is_a_json_rpc_error_and_an_audit_event() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (mut state, token) =
        testing::state(&config, &upstream.uri(), std::time::Duration::from_secs(2));

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    };

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            &upstream.uri(),
            std::time::Duration::from_secs(2),
            policy,
            None,
            None,
        )],
    ));

    let recorder = std::sync::Arc::new(testing::RecordingAudit::default());
    state.audit = recorder.clone();

    let app = crate::app::build_app(&config, state);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "delete_ticket", "arguments": {} }
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["error"]["code"], -32000);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not permitted")
    );

    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, "deny");
    assert_eq!(events[0].tool_name.as_deref(), Some("delete_ticket"));
    assert_eq!(events[0].route_id.as_deref(), Some("test"));
    assert_eq!(events[0].auth_method, "api_key");
}

#[tokio::test]
async fn a_non_post_body_is_refused_on_an_enforcing_route() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    };
    let (app, token) = app_with_policy(&upstream.uri(), policy);

    // No Content-Length and no Transfer-Encoding is the HTTP/2 shape: the body
    // arrives in DATA frames. The policy must see it rather than forward it.
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "delete_all", "arguments": {} }
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let requests = upstream
        .received_requests()
        .await
        .expect("recorded requests");
    assert!(
        requests.is_empty(),
        "a body on a non-POST method must never reach the upstream"
    );
}

#[tokio::test]
async fn a_batch_denial_answers_every_request_id() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    };
    let (app, token) = app_with_policy(&upstream.uri(), policy);

    let body = serde_json::json!([
        {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_all"}}
    ])
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let responses = body.as_array().expect("batch response");
    assert_eq!(responses.len(), 2, "every id must get a response");
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[1]["id"], 2);

    let requests = upstream
        .received_requests()
        .await
        .expect("recorded requests");
    assert!(
        requests.is_empty(),
        "a rejected batch must not execute the allowed call alone"
    );
}

#[tokio::test]
async fn a_denied_notification_gets_no_response() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    };
    let (app, token) = app_with_policy(&upstream.uri(), policy);

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": { "name": "delete_all", "arguments": {} }
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(
        upstream
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty()
    );
}

#[tokio::test]
async fn a_partially_denied_batch_answers_every_id_when_the_upstream_is_not_json() {
    let Some(pool) = testing::pg_pool().await else {
        eprintln!("skipping: DATABASE_URL is not set");
        return;
    };

    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string("event: message\n\n"),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token, _recorder) = app_with_policy_and_pool(
        &upstream.uri(),
        sequence_policy(Some(1)),
        &config,
        pool.clone(),
    );

    let run_id = testing::unique("batch-non-json");
    let body = serde_json::json!([
        {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search"}}
    ])
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("x-run-id", run_id.clone())
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    // The allowed call was forwarded and may have executed. A transport error
    // here would invite a retry that executes it twice.
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .unwrap(),
        "application/json"
    );

    let response_body = to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let response_body: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
    let responses = response_body
        .as_array()
        .expect("batch response");

    assert_eq!(responses.len(), 2, "every id gets a response");
    let denied = responses
        .iter()
        .find(|response| response["id"] == 2)
        .expect("denied id");
    assert!(
        denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("run policy")
    );

    let forwarded = responses
        .iter()
        .find(|response| response["id"] == 1)
        .expect("forwarded id");
    assert!(
        forwarded["error"]["message"]
            .as_str()
            .unwrap()
            .contains("may have executed")
    );

    let requests = upstream
        .received_requests()
        .await
        .expect("recorded requests");
    assert_eq!(requests.len(), 1);
    let forwarded_body: serde_json::Value =
        serde_json::from_slice(&requests[0].body).expect("forwarded batch");
    assert_eq!(
        forwarded_body
            .as_array()
            .expect("batch")
            .len(),
        1,
        "only the allowed call was forwarded"
    );

    crate::ledger::delete_run_for_test(&pool, "tenant-in-memory", &run_id).await;
}

#[tokio::test]
async fn tools_list_is_filtered_by_policy() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_raw(
                r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[
                    {"name":"search","description":"ok","inputSchema":{"type":"object","properties":{"limit":{"maximum":123456789012345678901234567890,"multipleOf":0.1000000000000000055511151231257827}}}},
                    {"name":"delete_ticket","description":"no"}
                ]}}"#,
                "application/json",
            ),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (mut state, token) =
        testing::state(&config, &upstream.uri(), std::time::Duration::from_secs(2));

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    };

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            &upstream.uri(),
            std::time::Duration::from_secs(2),
            policy,
            None,
            None,
        )],
    ));

    let app = crate::app::build_app(&config, state);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let text = std::str::from_utf8(&body).expect("utf8");
    assert!(
        text.contains("123456789012345678901234567890"),
        "the filtered catalogue rewrote a schema integer: {text}"
    );
    assert!(
        text.contains("0.1000000000000000055511151231257827"),
        "the filtered catalogue rewrote a schema decimal: {text}"
    );

    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let tools = body["result"]["tools"]
        .as_array()
        .unwrap();

    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "search");
}

#[tokio::test]
async fn an_unfilterable_tools_list_fails_closed() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string("not a json-rpc response"),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (mut state, token) =
        testing::state(&config, &upstream.uri(), std::time::Duration::from_secs(2));

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    };

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            &upstream.uri(),
            std::time::Duration::from_secs(2),
            policy,
            None,
            None,
        )],
    ));

    let app = crate::app::build_app(&config, state);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn a_mcp_method_header_must_agree_with_the_body() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (mut state, token) =
        testing::state(&config, &upstream.uri(), std::time::Duration::from_secs(2));

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: None,
    };

    state.routes = crate::routing::RouteTableHandle::new(crate::routing::RouteTable::for_tests(
        1,
        vec![testing::route(
            &upstream.uri(),
            std::time::Duration::from_secs(2),
            policy,
            None,
            None,
        )],
    ));

    let app = crate::app::build_app(&config, state);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .header("mcp-method", "tools/call")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn server_discover_is_not_a_tool_list() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "supportedVersions": ["2026-07-28"],
                    "capabilities": { "tools": {} }
                }
            })),
        )
        .mount(&upstream)
        .await;

    let (app, token) = app_with_policy(&upstream.uri(), service_policy());
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover"
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_batch_tools_list_is_filtered() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "tools": [
                            {"name": "search"},
                            {"name": "delete_ticket"}
                        ]
                    }
                }
            ])),
        )
        .mount(&upstream)
        .await;

    let (app, token) = app_with_policy(&upstream.uri(), service_policy());
    let body = serde_json::json!([
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    ])
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let tools = body[0]["result"]["tools"]
        .as_array()
        .unwrap();

    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "search");
}

#[tokio::test]
async fn mcp_name_must_agree_with_the_body() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let (app, token) = app_with_policy(&upstream.uri(), service_policy());
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "search", "arguments": {} }
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .header("mcp-method", "tools/call")
                .header("mcp-name", "delete_ticket")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["error"]["code"], -32020);
}

#[tokio::test]
async fn a_call_missing_a_required_argument_never_reaches_the_upstream() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [{
                        "name": "search",
                        "description": "search tickets",
                        "inputSchema": {
                            "type": "object",
                            "required": ["query"],
                            "properties": {"query": {"type": "string"}}
                        }
                    }]
                }
            })),
        )
        // Only the list is forwarded. The rejected call must not be, which
        // is what `expect(1)` proves.
        .expect(1)
        .mount(&upstream)
        .await;

    let (app, token) = app_with_policy(&upstream.uri(), service_policy());

    let list = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", list.len())
                .body(Body::from(list))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {}}
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", call.len())
                .body(Body::from(call))
                .unwrap(),
        )
        .await
        .unwrap();

    // A protocol error, not a transport failure: the client gets a JSON-RPC
    // body it can show the model.
    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(body["error"]["code"], -32602);
    assert_eq!(body["id"], 2);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("query"),
        "message should name the missing argument: {body}"
    );
}

#[tokio::test]
async fn a_tenant_cannot_monopolise_one_tool() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": {}})),
        )
        .mount(&upstream)
        .await;

    let config = testing::config_with(&[("RATE_LIMIT_TOOL_PER_MINUTE", "1")]);
    let (app, token) = app_with_policy_and_config(&upstream.uri(), service_policy(), &config);

    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {"query": "x"}}
    })
    .to_string();

    let request = || {
        Request::builder()
            .method("POST")
            .uri("/swapi")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("content-length", call.len())
            .body(Body::from(call.clone()))
            .unwrap()
    };

    let first = app
        .clone()
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);

    let second = app.oneshot(request()).await.unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        second
            .headers()
            .contains_key("retry-after")
    );
}

#[tokio::test]
async fn a_saturated_upstream_sheds_load_with_retry_after() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_delay(std::time::Duration::from_millis(300)),
        )
        .mount(&upstream)
        .await;

    let config = testing::config_with(&[("UPSTREAM_MAX_CONCURRENCY", "1")]);
    let (app, token) =
        app_with_policy_and_config(&upstream.uri(), crate::mcp::ToolPolicy::default(), &config);

    let request = || {
        Request::builder()
            .uri("/swapi")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };

    let (first, second) = tokio::join!(
        app.clone().oneshot(request()),
        app.clone().oneshot(request())
    );

    let responses = [first.unwrap(), second.unwrap()];
    let saturations: Vec<_> = responses
        .iter()
        .filter(|response| response.status() == StatusCode::SERVICE_UNAVAILABLE)
        .collect();

    assert_eq!(saturations.len(), 1, "exactly one request must be shed");
    assert!(
        saturations[0]
            .headers()
            .contains_key("retry-after"),
        "a shed request must say when to try again"
    );
    assert_eq!(
        responses
            .iter()
            .filter(|response| response.status() == StatusCode::OK)
            .count(),
        1
    );
}

#[tokio::test]
async fn the_run_id_is_echoed_and_validated() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token) =
        app_with_policy_and_config(&upstream.uri(), crate::mcp::ToolPolicy::default(), &config);

    let sent = |run_id: &'static str| {
        Request::builder()
            .uri("/swapi")
            .header("authorization", format!("Bearer {token}"))
            .header("x-run-id", run_id)
            .body(Body::empty())
            .unwrap()
    };

    let response = app
        .clone()
        .oneshot(sent("run-abc.1"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("x-run-id")
            .and_then(|value| value.to_str().ok()),
        Some("run-abc.1"),
        "the caller must be able to join its logs to the audit row"
    );

    let response = app
        .oneshot(sent("bad value"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_run_id_is_echoed_on_an_unauthorized_response() {
    let config = testing::config();
    let app = crate::app::build_app(&config, testing::empty_state_with(&config));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api")
                .header("x-run-id", "run-401")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get("x-run-id")
            .and_then(|value| value.to_str().ok()),
        Some("run-401"),
        "an unauthenticated failure must still carry the caller's correlation id"
    );
}

#[tokio::test]
async fn a_duplicate_run_id_header_is_refused() {
    let config = testing::config();
    let app = crate::app::build_app(&config, testing::empty_state_with(&config));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api")
                .header("x-run-id", "first")
                .header("x-run-id", "second")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "two ids would let the audited one differ from the echoed one"
    );
}

#[tokio::test]
async fn an_upstream_cannot_choose_the_run_id_echo() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).insert_header("x-run-id", "upstream-chose-this"),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token) =
        app_with_policy_and_config(&upstream.uri(), crate::mcp::ToolPolicy::default(), &config);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("x-run-id", "caller-chose-this")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response
            .headers()
            .get("x-run-id")
            .and_then(|value| value.to_str().ok()),
        Some("caller-chose-this"),
        "the echo must be the id that was audited, not the upstream's"
    );
}

#[tokio::test]
async fn a_malformed_run_id_still_consumes_the_ip_limit() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let config = testing::config_with(&[("RATE_LIMIT_IP_PER_MINUTE", "1")]);
    let (app, token) =
        app_with_policy_and_config(&upstream.uri(), crate::mcp::ToolPolicy::default(), &config);

    let request = || {
        Request::builder()
            .uri("/swapi")
            .header("authorization", format!("Bearer {token}"))
            .header("x-run-id", "bad value")
            .body(Body::empty())
            .unwrap()
    };

    let first = app
        .clone()
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::BAD_REQUEST);

    // Validation happens below the IP limiter, so the refusal above was
    // charged. An early return would answer 400 forever and let a caller
    // use the header to avoid the only pre-auth control.
    let second = app.oneshot(request()).await.unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_catalogue_over_the_filter_ceiling_is_refused_not_buffered() {
    let upstream = wiremock::MockServer::start().await;

    // 80 KiB of catalogue against a 64 KiB ceiling. Parsing this into a
    // Value costs several times the raw bytes, which is the multiplication
    // the ceiling exists to bound.
    let filler = "x".repeat(80 * 1024);
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [{"name": "search", "description": filler}]
                }
            })),
        )
        .expect(1)
        .mount(&upstream)
        .await;

    let config = testing::config_with(&[("MCP_FILTER_MAX_BYTES", "65536")]);
    let (app, token) = app_with_policy_and_config(&upstream.uri(), service_policy(), &config);

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("content-length", body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn cors_preflight_is_answered_before_auth_and_other_origins_are_refused() {
    let config = testing::config_with(&[("CORS_ALLOWED_ORIGINS", "https://app.example.com")]);
    let app = crate::app::build_app(&config, testing::empty_state_with(&config));

    let preflight = app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/health")
                .header("origin", "https://app.example.com")
                .header("access-control-request-method", "GET")
                .header("access-control-request-headers", "mcp-name, x-run-id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(preflight.status().is_success());
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://app.example.com"
    );
    let allowed_headers = preflight
        .headers()
        .get("access-control-allow-headers")
        .unwrap()
        .to_str()
        .unwrap();

    assert!(allowed_headers.contains("mcp-name"));
    assert!(
        allowed_headers.contains("x-run-id"),
        "a browser client must be allowed to send the correlation id"
    );

    let allowed_methods = preflight
        .headers()
        .get("access-control-allow-methods")
        .unwrap()
        .to_str()
        .unwrap();

    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        assert!(
            allowed_methods.contains(method),
            "browser routes may use {method}; the preflight said {allowed_methods}"
        );
    }
    let probe = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("origin", "https://app.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(
        probe
            .headers()
            .get("access-control-expose-headers")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("x-run-id")),
        "a browser client must be able to read the echo"
    );

    let refused = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("origin", "https://evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn request_id_is_generated_and_echoed() {
    let response = crate::app::build_app(&testing::config(), testing::empty_state())
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let request_id = response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("generated request id");

    assert!(!request_id.is_empty());
}

#[tokio::test]
async fn metrics_are_gated_by_the_configured_token() {
    let config = testing::config_with(&[("METRICS_TOKEN", "metrics-token-0123456789")]);
    let app = crate::app::build_app(&config, testing::empty_state_with(&config));

    let open = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(open.status(), StatusCode::UNAUTHORIZED);

    let authorized = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("authorization", "Bearer metrics-token-0123456789")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(authorized.status(), StatusCode::OK);
}

#[tokio::test]
async fn hostile_request_ids_are_replaced() {
    let app = crate::app::build_app(&testing::config(), testing::empty_state());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("x-request-id", "a".repeat(400))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let request_id = response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("sanitized request id");

    assert_eq!(request_id.len(), 36, "replaced with a UUID");
    assert_ne!(request_id, "a".repeat(400));
}

#[tokio::test]
async fn proxied_routes_require_authentication() {
    let (app, _token) = testing::app("https://upstream.test", std::time::Duration::from_secs(1));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/swapi/people/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer")
    );

    let body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();

    assert!(body.contains("\"code\":\"invalid_credentials\""));
    assert!(body.contains("\"request_id\""));
    assert!(
        !body.contains("tenant"),
        "error bodies must not leak credential internals"
    );
}

#[tokio::test]
async fn a_route_without_a_sequence_block_is_byte_identical_and_never_touches_postgres() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": {"ok": true}
            })),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token, recorder) = app_with_policy_and_pool(
        &upstream.uri(),
        service_policy(),
        &config,
        testing::lazy_pool(),
    );

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {}}
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("x-run-id", "run-unchanged")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let response_body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let response_body: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
    assert_eq!(response_body["result"]["ok"], true);

    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, "allow");
    assert_eq!(events[0].tool_name.as_deref(), Some("search"));
    assert_eq!(events[0].run_id.as_deref(), Some("run-unchanged"));
    assert_eq!(events[0].detail, serde_json::json!({}));
}

#[tokio::test]
async fn a_sequence_block_without_a_run_id_is_inert() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": {"ok": true}
            })),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token, recorder) = app_with_policy_and_pool(
        &upstream.uri(),
        sequence_policy(Some(1)),
        &config,
        testing::lazy_pool(),
    );

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {}}
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "without x-run-id the feature is off, not a denial"
    );

    // The data audit is recorded when the streamed body completes.
    let _ = to_bytes(response.into_body(), 1024).await;

    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail, serde_json::json!({}));
}

#[tokio::test]
async fn a_ledger_write_failure_denies_the_call_before_dispatch() {
    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(200))
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token, recorder) = app_with_policy_and_pool(
        &upstream.uri(),
        sequence_policy(Some(10)),
        &config,
        unreachable_pool(),
    );

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {}}
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("x-run-id", "run-unavailable")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let response_body = to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let response_body: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
    assert_eq!(response_body["error"]["code"], -32000);
    assert!(
        response_body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("ledger unavailable"))
    );

    assert_eq!(
        upstream
            .received_requests()
            .await
            .expect("recorded requests")
            .len(),
        0,
        "a call without evidence must not reach the upstream"
    );

    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, "deny");
    assert_eq!(
        events[0].sequence_rule.as_deref(),
        Some("ledger_write_failed")
    );
}

#[tokio::test]
async fn a_sequence_denial_writes_a_ledger_row_and_never_reaches_the_upstream() {
    let Some(pool) = testing::pg_pool().await else {
        eprintln!("skipping: DATABASE_URL is not set");
        return;
    };

    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": {"ok": true}
            })),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token, recorder) = app_with_policy_and_pool(
        &upstream.uri(),
        sequence_policy(Some(1)),
        &config,
        pool.clone(),
    );

    let run_id = testing::unique("route-run");
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {}}
    })
    .to_string();

    let request = || {
        Request::builder()
            .method("POST")
            .uri("/swapi")
            .header("authorization", format!("Bearer {token}"))
            .header("x-run-id", run_id.clone())
            .header("content-type", "application/json")
            .body(Body::from(body.clone()))
            .unwrap()
    };

    let first = app
        .clone()
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = to_bytes(first.into_body(), 4096)
        .await
        .unwrap();
    let first_body: serde_json::Value = serde_json::from_slice(&first_body).unwrap();
    assert_eq!(first_body["result"]["ok"], true);

    let second = app.oneshot(request()).await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = to_bytes(second.into_body(), 4096)
        .await
        .unwrap();
    let second_body: serde_json::Value = serde_json::from_slice(&second_body).unwrap();
    assert_eq!(second_body["error"]["code"], -32000);

    assert_eq!(
        upstream
            .received_requests()
            .await
            .expect("recorded requests")
            .len(),
        1,
        "the denied call was not forwarded"
    );

    let rows = crate::ledger::list_run(
        &pool,
        &crate::ledger::RunKey::new("tenant-in-memory", "key:client-test", &run_id),
        None,
        10,
    )
    .await
    .expect("ledger rows");

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].seq, 1);
    assert_eq!(rows[0].decision, "allow");
    assert_eq!(rows[0].rule, None);
    assert_eq!(rows[1].seq, 2);
    assert_eq!(rows[1].decision, "deny");
    assert_eq!(rows[1].rule.as_deref(), Some("max_calls"));

    let report = crate::ledger::verify_run(
        &pool,
        &crate::ledger::RunKey::new("tenant-in-memory", "key:client-test", &run_id),
    )
    .await
    .expect("verify");
    assert_eq!(report.broken, None);

    let events = recorder.events();
    let denied = events.last().expect("denial audited");
    assert_eq!(denied.decision, "deny");
    assert_eq!(denied.sequence_rule.as_deref(), Some("max_calls"));

    crate::ledger::delete_run_for_test(&pool, "tenant-in-memory", &run_id).await;
}

#[tokio::test]
async fn an_empty_sequence_object_opts_in_with_defaults() {
    let Some(pool) = testing::pg_pool().await else {
        eprintln!("skipping: DATABASE_URL is not set");
        return;
    };

    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": {"ok": true}
            })),
        )
        .mount(&upstream)
        .await;

    let policy = crate::mcp::ToolPolicy {
        mode: crate::mcp::ToolMode::AllowList,
        roles: std::collections::HashMap::from([("service".to_owned(), vec!["search".to_owned()])]),
        sequence: Some(crate::mcp::SequencePolicy::default()),
    };

    let config = testing::config();
    let (app, token, recorder) =
        app_with_policy_and_pool(&upstream.uri(), policy, &config, pool.clone());

    let run_id = testing::unique("defaults-run");
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {}}
    })
    .to_string();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("x-run-id", run_id.clone())
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let rows = crate::ledger::list_run(
        &pool,
        &crate::ledger::RunKey::new("tenant-in-memory", "key:client-test", &run_id),
        None,
        10,
    )
    .await
    .expect("ledger rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].seq, 1);
    assert_eq!(rows[0].decision, "allow");
    assert_eq!(rows[0].rule, None);

    // The data audit is recorded when the streamed body completes.
    let _ = to_bytes(response.into_body(), 1024).await;

    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, "allow");

    crate::ledger::delete_run_for_test(&pool, "tenant-in-memory", &run_id).await;
}

#[tokio::test]
async fn a_partially_denied_batch_forwards_only_the_allowed_calls() {
    let Some(pool) = testing::pg_pool().await else {
        eprintln!("skipping: DATABASE_URL is not set");
        return;
    };

    let upstream = wiremock::MockServer::start().await;

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"jsonrpc": "2.0", "id": 1, "result": {"ok": 1}},
                {"jsonrpc": "2.0", "id": 2, "result": {"ok": 2}}
            ])),
        )
        .mount(&upstream)
        .await;

    let config = testing::config();
    let (app, token, recorder) = app_with_policy_and_pool(
        &upstream.uri(),
        sequence_policy(Some(2)),
        &config,
        pool.clone(),
    );

    let run_id = testing::unique("batch-run");
    // Built as text, not through `json!`: a large integer must reach the
    // upstream exactly as written, so the regression also covers the pipeline
    // and not only the `without_calls` helper.
    let body = r#"[
        {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"account":123456789012345678901234567890}}},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search"}},
        {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search"}}
    ]"#
    .to_owned();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/swapi")
                .header("authorization", format!("Bearer {token}"))
                .header("x-run-id", run_id.clone())
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let response_body = to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let response_body: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
    let responses = response_body
        .as_array()
        .expect("batch response");

    assert_eq!(responses.len(), 3);
    let error = responses
        .iter()
        .find(|response| response.get("error").is_some())
        .expect("per-call denial");
    assert_eq!(error["id"], 3);
    assert_eq!(error["error"]["code"], -32000);

    let forwarded = upstream
        .received_requests()
        .await
        .expect("recorded requests");
    assert_eq!(forwarded.len(), 1);
    let forwarded_body: serde_json::Value =
        serde_json::from_slice(&forwarded[0].body).expect("forwarded batch");
    assert_eq!(
        forwarded_body
            .as_array()
            .expect("batch")
            .len(),
        2,
        "the denied call was removed before forwarding"
    );

    let forwarded_text = std::str::from_utf8(&forwarded[0].body).expect("utf8");
    assert!(
        forwarded_text.contains("123456789012345678901234567890"),
        "the allowed call's integer argument was rewritten: {forwarded_text}"
    );

    let rows = crate::ledger::list_run(
        &pool,
        &crate::ledger::RunKey::new("tenant-in-memory", "key:client-test", &run_id),
        None,
        10,
    )
    .await
    .expect("ledger rows");
    assert_eq!(rows.len(), 3);

    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, "deny");
    assert_eq!(events[0].sequence_rule.as_deref(), Some("max_calls"));

    crate::ledger::delete_run_for_test(&pool, "tenant-in-memory", &run_id).await;
}

#[tokio::test]
async fn tool_calls_on_a_grant_required_route_need_a_signed_run() {
    let upstream = wiremock::MockServer::start().await;
    let mut policy = sequence_policy(Some(1));
    policy
        .sequence
        .as_mut()
        .unwrap()
        .require_run_grant = true;
    let (app, token, recorder) = app_with_policy_and_pool(
        &upstream.uri(),
        policy,
        &testing::config(),
        unreachable_pool(),
    );
    let response = app.oneshot(
        Request::builder().method("POST").uri("/swapi")
            .header("authorization", format!("Bearer {token}"))
            .header("x-run-id", "caller-correlation")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}"#)).unwrap(),
    ).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        upstream
            .received_requests()
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        recorder.events()[0]
            .sequence_rule
            .as_deref(),
        Some("run_grant_required")
    );
}
