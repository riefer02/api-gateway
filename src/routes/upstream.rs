use axum::{
    body::{Body, HttpBody as _},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use crate::{
    audit::AuditDraft,
    auth,
    error::AppError,
    ledger::{self, LedgerCall, LedgerContext, LedgerDecision, LedgerError, RunKey},
    limits::{Decision, RateLimiter},
    mcp::{self, BatchDenials, ToolFilter},
    net::{ClientIp, TrustedProxies},
    proxy::{self, ForwardOptions},
    routing,
    routing::RouteMatch,
    state::AppState,
};

pub(crate) async fn dispatch(State(state): State<AppState>, request: Request) -> Response {
    let started = Instant::now();
    let method = request.method().clone();
    let mut rate_headers = HeaderMap::new();
    let mut audit = AuditDraft::default();

    let mut response = match handle(&state, request, &mut rate_headers, &mut audit).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    };

    let status = response.status().as_u16();
    let bodyless = method == axum::http::Method::HEAD
        || status == 204
        || status == 304
        || (100..200).contains(&status);
    let expected_bytes = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());

    if bodyless
        || response
            .body()
            .size_hint()
            .exact()
            .is_some()
    {
        if let Some(event) = audit.finish(status, started.elapsed()) {
            state.audit.record(event);
        }
    } else if let Some(event) = audit.finish(status, started.elapsed()) {
        // The status line is not the call. Finish the audit when the body
        // reaches EOF, fails, or is dropped, so a stream that dies after its
        // headers is not recorded as an allowed success.
        let (parts, body) = response.into_parts();
        let stream = crate::audit::CompletionAudit::new(
            body.into_data_stream(),
            event,
            Arc::clone(&state.audit),
            started,
            expected_bytes,
        );
        response = Response::from_parts(parts, Body::from_stream(stream));
    }

    // Rate-limit headers belong on failures too, but never overwrite the ones a
    // 429 already set for the limiter that denied the request.
    for (name, value) in rate_headers {
        let Some(name) = name else { continue };
        response
            .headers_mut()
            .entry(name)
            .or_insert(value);
    }

    response
}

/// The request pipeline, in one readable place:
/// reject malformed paths -> IP limit -> authenticate -> tenant/user limits ->
/// resolve route -> authorize -> MCP policy -> run sequence/ledger ->
/// upstream auth -> proxy.
///
/// Authentication comes before resolution so an unauthenticated caller cannot
/// probe which prefixes exist by comparing 401 with 404.
async fn handle(
    state: &AppState,
    mut request: Request,
    rate_headers: &mut HeaderMap,
    audit: &mut AuditDraft,
) -> Result<Response, AppError> {
    let path = request.uri().path().to_owned();

    if routing::is_unsafe_path(&path) {
        return Err(AppError::bad_request(
            "path must not contain `.` or `..` segments",
        ));
    }

    let client = client_ip(&state.trusted_proxies, &request);
    request
        .extensions_mut()
        .insert(ClientIp(client));

    if let Some(limiter) = state.limits.ip.as_ref() {
        check_limit(limiter, &format!("ip:{client}"), rate_headers)?;
    }

    // After the IP limiter, never before it: an early refusal would let a
    // malformed correlation id skip the one control that applies to
    // unauthenticated callers. The echo rides back on `rate_headers`, which is
    // merged into the response whether the request succeeded or failed.
    let run_id = run_id_header(request.headers())?;
    if let Some(run_id) = &run_id
        && let Ok(value) = HeaderValue::from_str(run_id)
    {
        rate_headers.insert("x-run-id", value);
    }

    let identity = auth::authenticate(
        auth::AuthContext {
            store: state.api_key_store.as_ref(),
            verifier: &state.verifier,
            oauth: state.oauth.as_deref(),
        },
        request.headers(),
    )
    .await?;

    audit.identity(
        identity.tenant_id.as_str(),
        identity.subject.as_deref(),
        Some(identity.client_id.as_str()),
        identity.auth_method.as_str(),
        identity.token_id.as_deref(),
    );
    audit.asserted(&identity.asserted);
    audit.run_id(run_id.as_deref());

    // Resolve before the tenant/user limiters so a limit rejection is still
    // attributed to a route and can be audited meaningfully.
    let method = request.method().clone();
    let table = state.routes.snapshot();

    let route = match table.resolve(&method, &path, Some(identity.tenant_id.as_str())) {
        RouteMatch::Found(route) => route,
        RouteMatch::MethodNotAllowed(allowed) => {
            return Err(AppError::MethodNotAllowed { allowed });
        }
        RouteMatch::NotFound => return Err(AppError::not_found()),
    };

    let span = tracing::Span::current();
    span.record("route", route.id.as_str());
    span.record("upstream", route.upstream.id.as_str());
    audit.route(&route.id);

    if let Some(limiter) = state.limits.tenant.as_ref() {
        check_limit(
            limiter,
            &format!("tenant:{}", identity.tenant_id),
            rate_headers,
        )?;
    }

    if let Some(limiter) = state.limits.user.as_ref()
        && let Some(key) = identity.user_key()
    {
        check_limit(limiter, &format!("user:{key}"), rate_headers)?;
    }

    if auth::authorize(&identity, &route.scopes).is_err() {
        audit.deny();
        return Err(match &state.oauth {
            Some(oauth) if identity.auth_method == auth::AuthMethod::OAuth => {
                oauth.challenge_forbidden(&route.scopes)
            }
            _ => AppError::Forbidden,
        });
    }

    let (mut request, filter_tools, batch_denials) = match apply_tool_policy(
        state,
        request,
        route,
        &identity,
        audit,
        rate_headers,
        run_id.as_deref(),
    )
    .await?
    {
        PolicyOutcome::Forward(request, filter, denials) => (request, filter, denials),
        PolicyOutcome::Deny(response) => return Ok(response),
    };

    let upstream_authorization = upstream_authorization(state, route, &identity).await?;
    let timeout = route.effective_timeout(state.default_request_timeout, state.max_request_timeout);
    let requested_cap = route
        .max_response_bytes
        .unwrap_or(state.max_response_bytes);
    let response_cap = buffered_cap(
        requested_cap,
        filter_tools.is_some() || batch_denials.is_some(),
        state.mcp_filter_max_bytes,
    );

    request
        .extensions_mut()
        .insert(identity);

    // One permit per upstream, held until the response body is finished. A
    // slow upstream then sheds load instead of consuming the replica's whole
    // connection budget while it struggles.
    let permit = match state.bulkheads.as_ref() {
        Some(bulkheads) => match bulkheads
            .acquire(&route.upstream.id)
            .await
        {
            Ok(permit) => Some(permit),
            Err(rejection) => {
                audit.deny();
                metrics::counter!(
                    crate::metric_names::UPSTREAM_SATURATED_TOTAL,
                    "upstream" => route.upstream.id.clone(),
                )
                .increment(1);

                return Err(AppError::UpstreamSaturated {
                    retry_after_secs: rejection.retry_after.as_secs().max(1),
                });
            }
        },
        None => None,
    };

    let forwarded = tokio::time::timeout(
        timeout,
        proxy::forward(
            request,
            route,
            &state.breakers,
            &state.retry,
            ForwardOptions {
                upstream_authorization,
                filter_tools,
                batch_denials: batch_denials.map(|denials| *denials),
                response_cap,
                stream_idle_timeout: state.stream_idle_timeout,
            },
        ),
    )
    .await;

    match forwarded {
        Ok(Ok(response)) => match permit {
            Some(permit) => Ok(hold_permit(permit, response)),
            None => Ok(response),
        },
        Ok(Err(error)) => Err(error),
        Err(_) => {
            // A deadline is a failure of the upstream too. Without this the
            // breaker never protects against the slowest failure mode — the
            // request never returns, so `forward` never records anything.
            state
                .breakers
                .record_failure(&route.upstream.id);
            metrics::counter!(
                crate::metric_names::UPSTREAM_REQUESTS_TOTAL,
                "upstream" => route.upstream.id.clone(),
                "status" => "504",
            )
            .increment(1);

            Err(AppError::UpstreamTimeout)
        }
    }
}

/// Ties a bulkhead permit to the response body's lifetime. Releasing it when
/// the headers arrived would count a two-minute stream as one instant of
/// concurrency, which is the opposite of what a bulkhead is for.
fn hold_permit(permit: tokio::sync::OwnedSemaphorePermit, response: Response) -> Response {
    let (parts, body) = response.into_parts();

    // A body that is already complete needs the permit only until here.
    // Wrapping it would replace a known size with an unknown one, so hyper
    // would frame a response that could have carried Content-Length as chunked.
    if body.size_hint().exact().is_some() {
        drop(permit);
        return Response::from_parts(parts, body);
    }

    let stream = body.into_data_stream();

    Response::from_parts(
        parts,
        Body::from_stream(PermitStream {
            inner: Box::pin(stream),
            _permit: permit,
        }),
    )
}

struct PermitStream {
    inner: std::pin::Pin<Box<axum::body::BodyDataStream>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl futures_core::Stream for PermitStream {
    type Item = Result<axum::body::Bytes, axum::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Buffers and inspects an MCP request only when the route enforces a tool
/// policy. Returns the rebuilt request and, for `tools/list`, the set used to
/// filter the response.
enum PolicyOutcome {
    Forward(Request, Option<ToolFilter>, Option<Box<BatchDenials>>),
    Deny(Response),
}

#[allow(clippy::too_many_arguments)] // The pipeline keeps its steps explicit.
async fn apply_tool_policy(
    state: &AppState,
    request: Request,
    route: &routing::CompiledRoute,
    identity: &auth::Principal,
    audit: &mut AuditDraft,
    rate_headers: &mut HeaderMap,
    run_id: Option<&str>,
) -> Result<PolicyOutcome, AppError> {
    if !route.tool_policy.is_enforcing() {
        let request = limit_undeclared_body(request, state.body_limit).await?;
        return Ok(PolicyOutcome::Forward(request, None, None));
    }

    // Only POST carries JSON-RPC messages. A legacy GET is the server-to-client
    // event stream and a DELETE terminates a session; neither should carry a
    // body. Buffer unconditionally instead of trusting `Content-Length`:
    // HTTP/2 carries a body in DATA frames with neither that header nor
    // `Transfer-Encoding`, so a header-only check would forward an unparsed
    // body and bypass the policy.
    if request.method() != axum::http::Method::POST {
        let (mut parts, body) = request.into_parts();
        let bytes = axum::body::to_bytes(body, state.body_limit)
            .await
            .map_err(|_| AppError::PayloadTooLarge)?;

        if !bytes.is_empty() {
            audit.deny();
            return Ok(header_mismatch("MCP request bodies must use POST"));
        }

        if let Ok(length) = HeaderValue::from_str(&bytes.len().to_string()) {
            parts
                .headers
                .insert(header::CONTENT_LENGTH, length);
        }

        return Ok(PolicyOutcome::Forward(
            Request::from_parts(parts, Body::from(bytes)),
            None,
            None,
        ));
    }

    // Built once per request and shared into the response path; the set is
    // immutable for the life of the snapshot.
    let allowed = Arc::new(
        route
            .tool_policy
            .allowed_tools(&identity.roles),
    );
    let claimed_method = single_header(request.headers(), "mcp-method")?;
    let claimed_name = single_header(request.headers(), "mcp-name")?;
    let claimed_version = single_header(request.headers(), "mcp-protocol-version")?;
    let (mut parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, state.body_limit)
        .await
        .map_err(|_| AppError::PayloadTooLarge)?;

    // Built here, not in `mcp`: the policy layer owns where schemas come from,
    // and passing a validator lets the arguments be checked in place instead of
    // being cloned out of the parsed message.
    let validator = state
        .mcp_schemas
        .as_ref()
        .map(|cache| mcp::schema::SchemaValidator::new(cache, &route.upstream.id));

    match mcp::evaluate(
        &bytes,
        &allowed,
        validator
            .as_ref()
            .map(|validator| validator as &dyn mcp::CallValidator),
    ) {
        Ok(evaluated) => {
            // A batch has no single unambiguous method/name/version. A header
            // that claims one is a routing/authorization split-brain.
            if evaluated.batch
                && (claimed_method.is_some() || claimed_name.is_some() || claimed_version.is_some())
            {
                audit.deny();
                return Ok(header_mismatch(
                    "MCP header is not valid on a JSON-RPC batch",
                ));
            }

            if claimed_method
                .as_deref()
                .is_some_and(|claimed| claimed != evaluated.method)
            {
                audit.deny();
                return Ok(header_mismatch(
                    "Mcp-Method does not match the JSON-RPC body",
                ));
            }

            if claimed_name
                .as_deref()
                .is_some_and(|claimed| evaluated.tool.as_deref() != Some(claimed))
            {
                audit.deny();
                return Ok(header_mismatch("Mcp-Name does not match params.name"));
            }

            if let (Some(claimed), Some(body_version)) = (
                claimed_version.as_deref(),
                evaluated.protocol_version.as_deref(),
            ) && claimed != body_version
            {
                audit.deny();
                return Ok(header_mismatch(
                    "MCP-Protocol-Version does not match the request metadata",
                ));
            }

            audit.mcp(Some(&evaluated.method), evaluated.tool.as_deref());

            let filter = (evaluated.wants_tools_list && !allowed.is_all()).then(|| ToolFilter {
                allowed: Arc::clone(&allowed),
                require_tools: true,
                schemas: state
                    .mcp_schemas
                    .as_ref()
                    .map(|cache| mcp::SchemaSink {
                        cache: Arc::clone(cache),
                        upstream: route.upstream.id.clone(),
                    }),
            });

            let run_id = match bound_run_id(
                route.tool_policy.sequence.as_ref(),
                identity.run_grant.as_deref(),
                run_id,
                !evaluated.calls.is_empty(),
            ) {
                Ok(run_id) => run_id,
                Err(error) => {
                    audit.deny();
                    audit.rule("run_grant_required");
                    return Err(error);
                }
            };
            if let Some(run_id) = run_id
                && let Ok(value) = HeaderValue::from_str(run_id)
            {
                audit.run_id(Some(run_id));
                parts
                    .headers
                    .insert("x-run-id", value.clone());
                rate_headers.insert("x-run-id", value);
            }

            let named_tools = !allowed.is_all();
            let ledger_active = route.tool_policy.sequence.is_some() && run_id.is_some();

            // Per-tool quota runs before the ledger, as it did before sequence
            // policy existed: a request shed here never reaches a dispatch and
            // must not appear as a call the run touched.
            if let Some(limiter) = state.limits.tool.as_ref() {
                for call in &evaluated.calls {
                    // A wildcard grant has no bounded set of tool names, so
                    // every call shares one bucket instead of minting a bucket
                    // per invented name.
                    let tool = if allowed.is_all() { "*" } else { &call.name };

                    check_limit(
                        limiter,
                        &format!("tool:{}:{tool}", identity.tenant_id.as_str()),
                        rate_headers,
                    )?;
                }
            }

            // The ledger decision is per call, in request order. A route with
            // no sequence block, or a request with no run id, skips the write
            // entirely and behaves exactly as before.
            let decisions = match (route.tool_policy.sequence.as_ref(), run_id) {
                (Some(policy), Some(run_id)) if !evaluated.calls.is_empty() => {
                    let calls: Vec<LedgerCall> = evaluated
                        .calls
                        .iter()
                        .map(|call| LedgerCall {
                            tool_name: call.name.clone(),
                            cost_micros: policy.cost_for(&call.name),
                        })
                        .collect();
                    let context = LedgerContext {
                        run: RunKey::new(
                            identity.tenant_id.as_str(),
                            identity.run_principal(),
                            run_id,
                        ),
                        subject: identity.subject.clone(),
                        assistant: Some(identity.client_id.as_str().to_owned()),
                        auth_method: identity.auth_method.as_str().to_owned(),
                        route_id: route.id.clone(),
                        request_id: crate::request_context::current(),
                        token_id: identity.token_id.clone(),
                        detail: audit.detail(),
                        request_bytes: Some(i64::try_from(bytes.len()).unwrap_or(i64::MAX)),
                    };

                    match ledger::record_calls(&state.db, policy, &context, &calls).await {
                        Ok(decisions) => decisions,
                        Err(error) => {
                            tracing::warn!(%error, "call ledger write failed; denying request");
                            metrics::counter!(
                                crate::metric_names::LEDGER_WRITE_FAILURES_TOTAL,
                                "reason" => match error {
                                    LedgerError::Store(_) => "store",
                                    LedgerError::Contention => "contention",
                                    LedgerError::NotFound(_) => "not_found",
                                },
                            )
                            .increment(1);
                            return Ok(ledger_unavailable_outcome(
                                identity,
                                audit,
                                &evaluated,
                                "run ledger unavailable; call not executed",
                            ));
                        }
                    }
                }
                // The inactive path still gets one decision per call, so the
                // loop below never has to guess. A missing decision is a bug,
                // not an implicit allow.
                _ => vec![LedgerDecision::Allow; evaluated.calls.len()],
            };

            if ledger_active && decisions.len() != evaluated.calls.len() {
                tracing::error!(
                    expected = evaluated.calls.len(),
                    got = decisions.len(),
                    "ledger returned the wrong number of decisions; denying"
                );
                metrics::counter!(
                    crate::metric_names::LEDGER_WRITE_FAILURES_TOTAL,
                    "reason" => "invariant",
                )
                .increment(1);
                return Ok(ledger_unavailable_outcome(
                    identity,
                    audit,
                    &evaluated,
                    "run ledger invariant violated; call not executed",
                ));
            }

            let mut allowed_calls: Vec<&mcp::ToolCall> = Vec::with_capacity(evaluated.calls.len());
            let mut denied_calls: Vec<(&mcp::ToolCall, crate::mcp::SequenceRule)> = Vec::new();
            let mut remove = std::collections::HashSet::new();
            let mut denials = Vec::new();

            for (index, call) in evaluated.calls.iter().enumerate() {
                match decisions[index] {
                    LedgerDecision::Allow => allowed_calls.push(call),
                    LedgerDecision::Deny(rule) => {
                        remove.insert(evaluated.call_indices[index]);
                        denied_calls.push((call, rule));
                        denials.push(mcp::rpc_error_value(
                            -32000,
                            call.id.clone(),
                            &format!(
                                "tool `{}` denied by run policy `{}`",
                                call.name,
                                rule.as_str()
                            ),
                        ));
                    }
                }
            }

            if let Some((call, rule)) = denied_calls.first() {
                audit.mcp(Some("tools/call"), Some(&call.name));
                audit.deny();
                audit.rule(rule.as_str());
            }

            for (call, rule) in &denied_calls {
                count_tool_call(identity, &call.name, "deny", false);
                count_sequence_denial(identity, rule.as_str());
            }

            for call in &allowed_calls {
                count_tool_call(identity, &call.name, "allow", named_tools);

                if ledger_active {
                    count_run_call(identity, &call.name, named_tools);
                }
            }

            let body = if denied_calls.is_empty() {
                bytes.to_vec()
            } else {
                // Remove denied calls before forwarding. Sending the full
                // batch would execute them, which is the opposite of a deny.
                match mcp::without_calls(&bytes, &remove) {
                    Some(body) => body,
                    None => {
                        return Ok(PolicyOutcome::Deny(denial_response(
                            evaluated.batch,
                            denials,
                        )));
                    }
                }
            };

            if let Ok(length) = HeaderValue::from_str(&body.len().to_string()) {
                parts
                    .headers
                    .insert(header::CONTENT_LENGTH, length);
            }

            let batch_denials = if denials.is_empty() {
                None
            } else {
                Some(Box::new(BatchDenials {
                    responses: denials,
                    forwarded_ids: allowed_calls
                        .iter()
                        .filter_map(|call| call.id.clone())
                        .collect(),
                }))
            };

            Ok(PolicyOutcome::Forward(
                Request::from_parts(parts, Body::from(body)),
                filter,
                batch_denials,
            ))
        }
        Err(mcp::McpError::InvalidArguments { tool, id, reason }) => {
            audit.mcp(Some("tools/call"), Some(&tool));
            audit.deny();
            metrics::counter!(crate::metric_names::MCP_INVALID_PARAMS_TOTAL, "route" => route.id.clone())
                .increment(1);
            count_tool_call(identity, &tool, "invalid", !allowed.is_all());

            if id.is_none() && is_notification_only(&bytes) {
                // JSON-RPC forbids a response to a notification.
                return Ok(PolicyOutcome::Deny(StatusCode::NO_CONTENT.into_response()));
            }

            // A protocol error, not a transport failure: the client gets a
            // JSON-RPC body it can show the model.
            let message = mcp::McpError::InvalidArguments {
                tool: tool.clone(),
                id: None,
                reason,
            }
            .message();
            // The whole batch is rejected, so every request id in it needs a
            // response. Otherwise a client waits forever for the calls that
            // were never executed.
            let body = batch_rejection_body(
                &bytes,
                id.as_ref(),
                &message,
                &format!("batch rejected: tool `{tool}` has invalid arguments"),
                -32602,
            )
            .unwrap_or_else(|| mcp::rpc_error_body(-32602, id, &message));

            let response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                Body::from(body),
            )
                .into_response();

            Ok(PolicyOutcome::Deny(response))
        }
        Err(mcp::McpError::Denied { tool, id }) => {
            audit.mcp(Some("tools/call"), Some(&tool));
            audit.deny();
            metrics::counter!(crate::metric_names::MCP_DENIED_TOTAL, "route" => route.id.clone())
                .increment(1);
            count_tool_call(identity, &tool, "deny", false);

            if id.is_none() && is_notification_only(&bytes) {
                // JSON-RPC forbids a response to a notification.
                return Ok(PolicyOutcome::Deny(StatusCode::NO_CONTENT.into_response()));
            }

            let message = mcp::McpError::Denied {
                tool: tool.clone(),
                id: None,
            }
            .message();
            let body = batch_rejection_body(
                &bytes,
                id.as_ref(),
                &message,
                &format!("batch rejected because tool `{tool}` is not permitted"),
                -32000,
            )
            .unwrap_or_else(|| mcp::denial_body(id, &message));

            let response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                Body::from(body),
            )
                .into_response();

            Ok(PolicyOutcome::Deny(response))
        }
        Err(error) => {
            audit.deny();
            Err(AppError::bad_request(error.message()))
        }
    }
}

/// Reads the caller's correlation id. Distinct from `X-Request-Id`, which the
/// gateway mints: this one is the caller's key for joining its own logs to the
/// audit row, so it is validated but never trusted for anything else.
fn run_id_header(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let mut values = headers.get_all("x-run-id").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };

    // Two ids would leave the audited one and the forwarded one different.
    if values.next().is_some() {
        return Err(AppError::bad_request(
            "duplicate `x-run-id` header is not allowed",
        ));
    }

    let value = value
        .to_str()
        .map_err(|_| AppError::bad_request("`x-run-id` must be valid ASCII"))?;

    if !valid_run_id(value) {
        return Err(AppError::bad_request(
            "`x-run-id` must be 1-128 characters of A-Z, a-z, 0-9, '.', '_', ':' or '-'",
        ));
    }

    Ok(Some(value.to_owned()))
}

fn valid_run_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

fn bound_run_id<'a>(
    policy: Option<&crate::mcp::SequencePolicy>,
    grant: Option<&'a str>,
    requested: Option<&'a str>,
    has_calls: bool,
) -> Result<Option<&'a str>, AppError> {
    if !has_calls || !policy.is_some_and(|policy| policy.require_run_grant) {
        return Ok(requested);
    }

    let granted = grant
        .filter(|value| valid_run_id(value))
        .ok_or(AppError::Forbidden)?;
    if requested.is_some_and(|value| value != granted) {
        return Err(AppError::Forbidden);
    }
    Ok(Some(granted))
}

/// Reads a header that must occur at most once. Duplicate values are
/// ambiguous and therefore rejected on an enforcing route.
fn single_header(headers: &HeaderMap, name: &str) -> Result<Option<String>, AppError> {
    let mut values = headers.get_all(name).iter();

    let Some(value) = values.next() else {
        return Ok(None);
    };

    if values.next().is_some() {
        return Err(AppError::bad_request(format!(
            "duplicate `{name}` header is not allowed"
        )));
    }

    value
        .to_str()
        .map(|value| Some(value.to_owned()))
        .map_err(|_| AppError::bad_request(format!("invalid `{name}` header")))
}

/// A `400` with a JSON-RPC `HeaderMismatch` body.
fn header_mismatch(message: &str) -> PolicyOutcome {
    let response = (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        Body::from(mcp::header_mismatch_body(message)),
    )
        .into_response();

    PolicyOutcome::Deny(response)
}

/// True for a message or batch whose only messages are notifications. The
/// gateway must not answer one, even when it denies the call.
fn is_notification_only(body: &[u8]) -> bool {
    mcp::request_ids(body).is_some_and(|ids| ids.is_empty())
}

/// A batch-wide rejection must answer every request id, not only the call that
/// triggered it. Returns `None` for a single request or an unparseable body,
/// where the caller already has the right single-error body.
fn batch_rejection_body(
    body: &[u8],
    rejected_id: Option<&serde_json::Value>,
    rejected_message: &str,
    other_message: &str,
    code: i64,
) -> Option<Vec<u8>> {
    let is_batch = body
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'[');
    let ids = mcp::request_ids(body)?;

    if !is_batch || ids.is_empty() {
        return None;
    }

    let responses: Vec<serde_json::Value> = ids
        .into_iter()
        .map(|id| {
            let message = if Some(&id) == rejected_id {
                rejected_message
            } else {
                other_message
            };

            mcp::rpc_error_value(code, Some(id), message)
        })
        .collect();

    serde_json::to_vec(&serde_json::Value::Array(responses)).ok()
}

/// A denial response for one call or a whole batch. HTTP 200 is deliberate:
/// MCP clients treat a non-2xx response as a transport failure, not a tool
/// error they can render.
fn denial_response(batch: bool, denials: Vec<serde_json::Value>) -> Response {
    let body = if batch || denials.len() > 1 {
        serde_json::Value::Array(denials)
    } else {
        denials
            .into_iter()
            .next()
            .unwrap_or(serde_json::Value::Null)
    };

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        Body::from(serde_json::to_vec(&body).unwrap_or_default()),
    )
        .into_response()
}

/// Fail closed when the ledger cannot produce one decision per call. Both the
/// database error and the internal invariant violation use the same outcome:
/// no upstream call, one audited rule, one JSON-RPC error per call.
fn ledger_unavailable_outcome(
    identity: &auth::Principal,
    audit: &mut AuditDraft,
    evaluated: &mcp::EvaluatedRequest,
    message: &str,
) -> PolicyOutcome {
    audit.mcp(
        Some("tools/call"),
        evaluated
            .calls
            .first()
            .map(|call| call.name.as_str()),
    );
    audit.deny();
    audit.rule("ledger_write_failed");

    for call in &evaluated.calls {
        count_sequence_denial(identity, "ledger_write_failed");
        count_tool_call(identity, &call.name, "deny", false);
    }

    let denials: Vec<serde_json::Value> = evaluated
        .calls
        .iter()
        .map(|call| mcp::rpc_error_value(-32000, call.id.clone(), message))
        .collect();

    PolicyOutcome::Deny(denial_response(evaluated.batch, denials))
}

/// Exchanges the caller's token for one addressed to this upstream. A route
/// with no audience receives no gateway credential; the inbound token never
/// travels sideways.
async fn upstream_authorization(
    state: &AppState,
    route: &routing::CompiledRoute,
    identity: &auth::Principal,
) -> Result<Option<HeaderValue>, AppError> {
    let Some(audience) = route.upstream.audience.as_deref() else {
        return Ok(None);
    };

    let Some(exchange) = &state.exchange else {
        // Compile rejects an audience without exchange support; this is a
        // defence-in-depth failure, not a configuration the gateway accepts.
        return Err(AppError::ServiceUnavailable);
    };

    let subject = identity
        .subject
        .as_deref()
        .ok_or(AppError::Forbidden)?;
    let subject_token = identity
        .subject_token
        .as_ref()
        .ok_or(AppError::Forbidden)?;

    let exchanged = exchange
        .exchange(
            identity.tenant_id.as_str(),
            subject,
            subject_token.expose(),
            audience,
            route.upstream.exchange_scope.as_deref(),
        )
        .await
        .map_err(|error| match error {
            crate::auth::exchange::ExchangeError::Denied => {
                metrics::counter!(
                    crate::metric_names::UPSTREAM_AUTH_FAILURES_TOTAL,
                    "reason" => "denied",
                )
                .increment(1);
                AppError::UpstreamAuthFailed
            }
            crate::auth::exchange::ExchangeError::Unavailable => {
                metrics::counter!(
                    crate::metric_names::UPSTREAM_AUTH_FAILURES_TOTAL,
                    "reason" => "unavailable",
                )
                .increment(1);
                AppError::ServiceUnavailable
            }
        })?;

    let mut value = Vec::with_capacity(7 + exchanged.expose().len());
    value.extend_from_slice(b"Bearer ");
    value.extend_from_slice(exchanged.expose().as_bytes());

    let header = HeaderValue::from_bytes(&value).map_err(|_| AppError::UpstreamAuthFailed);
    {
        use zeroize::Zeroize as _;
        value.zeroize();
    }

    header.map(Some)
}

/// Bodies with a `Content-Length` are framed by hyper and streamed. Bodies
/// without one (chunked uploads) are buffered up to the limit so an oversized
/// request gets the JSON envelope instead of an opaque upstream failure.
async fn limit_undeclared_body(request: Request, limit: usize) -> Result<Request, AppError> {
    if request
        .headers()
        .contains_key(axum::http::header::CONTENT_LENGTH)
    {
        return Ok(request);
    }

    let (mut parts, body) = request.into_parts();
    let collected = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| AppError::PayloadTooLarge)?;

    // Publish the measured size. The proxy uses Content-Length to decide
    // whether a request can be replayed, and the upstream gets a framed body
    // instead of chunked.
    if let Ok(length) = axum::http::HeaderValue::from_str(&collected.len().to_string()) {
        parts
            .headers
            .insert(axum::http::header::CONTENT_LENGTH, length);
    }

    Ok(Request::from_parts(
        parts,
        axum::body::Body::from(collected),
    ))
}

/// Applies one limiter and records its headers for the eventual response.
fn check_limit(limiter: &RateLimiter, key: &str, headers: &mut HeaderMap) -> Result<(), AppError> {
    match limiter.check(key) {
        Decision::Allowed {
            remaining,
            reset_after,
        } => {
            // Two limits may apply; report whichever leaves less headroom, so
            // the headers never promise more than the caller actually has.
            let tighter = headers
                .get("ratelimit-remaining")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u32>().ok())
                .is_none_or(|current| remaining < current);

            if tighter {
                headers.insert("ratelimit-limit", header_value(&limiter.limit()));
                headers.insert("ratelimit-remaining", header_value(&remaining));
                headers.insert(
                    "ratelimit-reset",
                    header_value(&reset_after.as_secs().max(1)),
                );
            }

            Ok(())
        }
        Decision::Denied { retry_after } => Err(AppError::RateLimited {
            retry_after_secs: retry_after.as_secs().max(1),
            limit: limiter.limit(),
            reset_after_secs: retry_after.as_secs().max(1),
        }),
    }
}

/// Per-tool call counter.
///
/// The tool label carries the caller's own name only when the policy named
/// that tool: a denied name is caller-controlled, and so is every name when the
/// caller's role grants `"*"`. Both collapse to `unlisted`, or a caller could
/// create unbounded metric series by inventing names. The exact name is in the
/// audit row, which is where investigation belongs.
fn count_tool_call(identity: &auth::Principal, tool: &str, decision: &'static str, bounded: bool) {
    let tool = tool_metric_label(tool, decision, bounded);

    metrics::counter!(
        crate::metric_names::MCP_TOOL_CALLS_TOTAL,
        "tenant" => identity.tenant_id.as_str().to_owned(),
        "tool" => tool.to_owned(),
        "decision" => decision,
    )
    .increment(1);
}

fn tool_metric_label<'a>(tool: &'a str, decision: &str, bounded: bool) -> &'a str {
    if decision == "deny" || !bounded {
        "unlisted"
    } else {
        tool
    }
}

fn count_sequence_denial(identity: &auth::Principal, rule: &str) {
    metrics::counter!(
        crate::metric_names::SEQUENCE_DENIALS_TOTAL,
        "tenant" => identity.tenant_id.as_str().to_owned(),
        "rule" => rule.to_owned(),
    )
    .increment(1);
}

fn count_run_call(identity: &auth::Principal, tool: &str, bounded: bool) {
    let tool = tool_metric_label(tool, "allow", bounded);

    // Tenant-level allowed-call count, independent of the tool/unit labels.
    // It is deliberately not derived from the unit histogram: operators alert
    // on this simple series, and the extra label sets are for investigation.
    metrics::counter!(
        crate::metric_names::RUN_CALLS_TOTAL,
        "tenant" => identity.tenant_id.as_str().to_owned(),
    )
    .increment(1);

    metrics::counter!(
        crate::metric_names::RUN_UNITS_TOTAL,
        "tenant" => identity.tenant_id.as_str().to_owned(),
        "tool" => tool.to_owned(),
        "unit_kind" => "call",
    )
    .increment(1);
}

/// The response cap actually applied. A filtered `tools/list` has to be held
/// in memory and parsed, so it is additionally bounded by the filter ceiling;
/// everything else keeps the route's own cap (zero meaning unlimited).
fn buffered_cap(requested: u64, filtering: bool, filter_ceiling: u64) -> u64 {
    let cap = if requested == 0 { u64::MAX } else { requested };

    if filtering {
        cap.min(filter_ceiling)
    } else {
        cap
    }
}

fn header_value<T: ToString>(value: &T) -> HeaderValue {
    HeaderValue::from_str(&value.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0"))
}

/// The caller as best we can know it: the peer, or a forwarded address when
/// the peer is a trusted proxy. Never a header from an untrusted peer.
fn client_ip(trusted: &TrustedProxies, request: &Request) -> IpAddr {
    let peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|connect| connect.0.ip());

    match peer {
        Some(peer) => trusted.client_ip(peer, request.headers()),
        // No connect info (tests, unix sockets): a reserved address keeps the
        // bucket isolated instead of merging everyone into one.
        None => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{body::Body, http::StatusCode, response::IntoResponse};

    use super::*;

    #[test]
    fn only_a_filtered_list_is_held_to_the_filter_ceiling() {
        assert_eq!(buffered_cap(0, false, 1_048_576), u64::MAX);
        assert_eq!(buffered_cap(0, true, 1_048_576), 1_048_576);
        assert_eq!(buffered_cap(4096, true, 1_048_576), 4096);
        assert_eq!(buffered_cap(8_388_608, true, 1_048_576), 1_048_576);
        assert_eq!(buffered_cap(8_388_608, false, 1_048_576), 8_388_608);
    }

    #[test]
    fn a_caller_chosen_tool_name_never_becomes_a_metric_label() {
        assert_eq!(tool_metric_label("search", "allow", true), "search");
        assert_eq!(tool_metric_label("invented", "allow", false), "unlisted");
        assert_eq!(tool_metric_label("invented", "deny", false), "unlisted");
        assert_eq!(tool_metric_label("search", "deny", true), "unlisted");
    }

    #[test]
    fn an_issuer_grant_controls_the_effective_run_id() {
        let policy = crate::mcp::SequencePolicy {
            require_run_grant: true,
            ..Default::default()
        };
        assert_eq!(
            bound_run_id(Some(&policy), Some("approved"), None, true).unwrap(),
            Some("approved")
        );
        assert!(bound_run_id(Some(&policy), Some("approved"), Some("other"), true).is_err());
        assert!(bound_run_id(Some(&policy), Some("bad id"), None, true).is_err());
        assert!(
            bound_run_id(Some(&policy), None, None, false)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_complete_body_keeps_its_size_and_releases_the_permit() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .expect("permit");

        let response = (StatusCode::OK, Body::from("hello")).into_response();
        let held = hold_permit(permit, response);

        assert_eq!(held.body().size_hint().exact(), Some(5));
        assert_eq!(
            semaphore.available_permits(),
            1,
            "a complete body must not keep the permit"
        );
    }

    #[tokio::test]
    async fn a_streamed_body_holds_the_permit_until_it_is_dropped() {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .expect("permit");

        let body = Body::from_stream(futures_util::stream::once(async {
            Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"chunk"))
        }));
        let held = hold_permit(permit, body.into_response());

        assert_eq!(held.body().size_hint().exact(), None);
        assert_eq!(
            semaphore.available_permits(),
            0,
            "a stream must keep the permit while it can still produce bytes"
        );

        drop(held);

        assert_eq!(semaphore.available_permits(), 1);
    }
}
