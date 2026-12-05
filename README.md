# Railgate

[![ci](https://github.com/riefer02/railgate/actions/workflows/ci.yml/badge.svg)](https://github.com/riefer02/railgate/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![rust](https://img.shields.io/badge/rust-1.99-orange.svg)](rust-toolchain.toml)

A governed HTTP and MCP gateway with a durable agent runtime. The gateway authenticates
callers, resolves Postgres-backed routes, enforces scopes, policy, limits, and audit, and
proxies allowlisted traffic. The runtime owns long-running jobs, lease-based workers,
checkpointed connectors, action-bound approvals, revocations, expiry, outcomes, and
evidence. They are separate deployables with separate databases and locks.

**See it in action:** the [fault recovery replay](https://andrewriefenstahl.com/work/railgate/)
steps through a worker killed mid-job, a retried upstream 503, and an approval-gated
connector call, with the captured journal and upstream evidence for each event.

**At a glance:** two independently deployable Rust binaries — the gateway and the agent
runtime, each with its own workspace and lockfile — distroless images with no shell, a
measured +0.33 ms p50 over a direct call at 77k req/s for the gateway, and a local
multi-service chaos stack with a fault-injecting connector upstream.

Built on axum 0.8, sqlx 0.9, reqwest 0.13, and OpenTelemetry 0.33. Designed to be cloned
and adapted — see [Using this as a template](#using-this-as-a-template).

## Status

A reference implementation, not a hosted service. The gateway data plane and control
plane are complete: API-key and OAuth 2.1 resource-server authentication with a
bounded-staleness credential cache, a Postgres-backed route table with live reload, a
streaming proxy with strict header hygiene, MCP tool policy with argument validation,
per-call audit, per-IP, per-tenant, per-user and per-tool limits, per-upstream circuit
breakers, Prometheus metrics, OpenTelemetry traces that continue into upstreams, and
graceful shutdown. The runtime is a separate deployable with a durable job state machine,
lease-based workers with transient retry and checkpoint resume, a read-only HTTP
connector, the full approval lifecycle (single and manifest, per-item decisions,
revocation, expiry, outcomes, export, retention), and a dependency-free approval
dashboard. The gateway route table can put the runtime behind `/agent` with token
exchange.

The guarantees are structural where they can be:

- **Configuration fails closed.** A production deployment cannot start with a development
  secret, an empty upstream allowlist, a missing pepper, an unauthenticated metrics
  endpoint, a public admin bind without an explicit opt-in, or a short admin token.
- **Postgres is not on the steady-state request path, with one opt-in exception.** Policy
  is compiled to memory and swapped atomically. A credential-cache miss is one bounded
  read, and readiness keeps the last good snapshot while that cache can still serve — the
  readiness window is never shorter than the cache lifetime, so a database blip does not
  drain the fleet first. Routes with a `sequence` policy write their per-run ledger
  synchronously and fail closed; routes without one never touch Postgres on the path.
- **Every failure carries the request id.** Every request that reaches a route is audited
  with its tenant and subject, whether allowed or denied, and with any claims the operator
  configured. A JSON-RPC batch is one audited request naming its first tool; the opt-in
  call ledger is one row per `tools/call`.
- **Header hygiene in both directions.** Hop-by-hop, `Connection`-named, forwarded,
  credential, trace and gateway-owned headers are stripped; redirects are never followed.
- **Egress is resolved, not just parsed.** An allowlisted hostname is filtered by address
  when it resolves, and the client connects to exactly what survived; IP literals are
  checked at compile time. Loopback, link-local and the common cloud metadata endpoints
  are unreachable under the default policy. `allow-all` exists for development on
  loopback, and `UPSTREAM_EGRESS` cannot block every provider's metadata address.
- **The control-plane audit is chained.** Every chained row carries its predecessor's hash
  and its own; an edit, a reordering, or a row placed outside the chain after it started
  breaks verification at a named row, and `admin audit verify` proves it rather than
  asserting it. The walk begins at the oldest retained row, so retention is not mistaken
  for tampering; rows before that are counted rather than trusted.
- **An overloaded upstream sheds load.** With `UPSTREAM_MAX_CONCURRENCY` set, a permit is
  held for the life of the response body — so a long stream counts as the concurrency it
  is — and saturation answers `503` with `Retry-After` rather than queueing without bound.

Known limits, stated rather than discovered:

- Rate limits, retry budgets and circuit breakers are per replica. `RATE_LIMIT_REPLICAS`
  divides the local rate budgets so a static fleet keeps its cluster-wide promise
  approximately true; uneven load still overshoots, and a shared limiter is still the
  real fix at scale.
- Not independently audited. The threat model, the controls it claims, and the tests that
  enforce them live in [`docs/threat-model.md`](docs/threat-model.md) and
  [`SECURITY.md`](SECURITY.md).

Ships with a distroless non-root image, a compose stack, Kubernetes manifests with
readiness/liveness probes, a PodDisruptionBudget and an HPA, Prometheus alert rules, and a
Caddy edge-TLS example.

## Quick start

The fastest path is the container stack:

```bash
cp .env.example .env          # set a local Postgres password
docker compose up -d --build  # gateway, runtime, mock IdP, Postgres, and the runtime DB
```

Or run the binary against a local database:

```bash
cp .env.example .env
just db-up                    # Postgres 18 on 127.0.0.1:5432
just run                      # applies migrations, seeds the dev key
just demo-route               # in a second shell: registers /swapi -> swapi.dev
```

If port 5432 is already taken, set `DB_HOST_PORT` and the matching port in
`DATABASE_URL` for the host-binary path — the container always listens on 5432
internally, so the compose stack needs no other change.

The shell does not read `.env`; load it first (or copy the token printed by
`admin key create`):

```bash
set -a; . ./.env; set +a

curl -s localhost:8080/health          # liveness
curl -s localhost:8080/ready           # readiness (Postgres and JWKS when OAuth is on)
curl -s -H "Authorization: Bearer dev-local.$DEV_API_KEY_SECRET" \
     localhost:8080/swapi/people/1
```

```json
// 401 example
{"error":{"code":"invalid_credentials","message":"invalid or missing bearer credentials","request_id":"..."}}
```

## Architecture

```
client
  │
  ▼
request id → CORS/Origin → metrics → trace → panic guard → deadline → body limit
  │
  ▼
route pipeline: reject malformed paths → IP limit → authenticate → resolve route
                → tenant/user/tool limits → authorize scopes → MCP policy
                → run sequence/ledger → upstream auth → bulkhead → breakers
                → proxy → audit
  │
  ▼
allowlisted upstream
```

| Module | Responsibility |
|---|---|
| `src/app.rs` | Layer composition; the order is a contract. |
| `src/routes/upstream.rs` | The request pipeline, in one readable function. |
| `src/routing.rs` | Route table: compile, validate, match, atomically reload. |
| `src/proxy.rs` | Forwarding, header policy, body streaming, error mapping. |
| `src/auth/` | Tokens, peppered verifiers, credential cache, OAuth/JWKS, store. |
| `src/mcp/` | Tool policy and the small JSON-RPC surface the gateway enforces. |
| `src/audit.rs` | Bounded, batched per-call audit off the request path. |
| `src/ledger.rs` | Synchronous, per-run call ledger for opted-in routes; gap-free sequence, SHA-256 chain, whole-run retention. |
| `src/admin/` | Control plane split by aggregate (`accounts`, `keys`, `routes`, `audit_read`) with CLI and HTTP adapters. |
| `src/limits.rs` | Rate limiters and circuit breaker registry. |
| `src/config.rs` | Typed configuration with validation and redaction. |
| `src/error.rs` | `AppError` and the JSON error envelope. |
| `src/metric_names.rs` | Every metric name; a test checks `deploy/alerts.yml` against it. |
| `examples/` | Stub upstream and load generator for `just bench`. |
| `docs/` | Threat model, runbook, and control-plane OpenAPI. |
| `deploy/` | Prometheus alerts, Kubernetes manifests, Caddy edge config. |

Requests never touch Postgres to resolve a route or render a policy: the table is compiled
to memory at boot and swapped atomically when the version counter changes. The one
exception is a route that opts into a `sequence` policy and receives `X-Run-Id`; it writes
its per-run ledger synchronously, before dispatch, and fails closed if that write cannot
commit.

### Agent runtime

`runtime/` is a separate service (`api-runtime`), not a module of the gateway. It is
its own Cargo workspace with its own `Cargo.lock` and gate (`just check-runtime`); the
gateway gate (`just check`) never builds it. It has its own database and migrations.

The runtime owns the job state machine, workers, lease-based retries, cancellation, and
execution evidence. Action-bound approvals are wired through admission, the approver
API, decisions, per-item decisions, revocation, expiry, outcomes, a dashboard, worker
consumption, and the connector checkpoint (ADR 0012). Connector credentials are resolved
per job through a provider seam; the reference connector uses a static development token,
and production write connectors use the job-scoped contract in ADR 0013. The runtime's
HTTP API (`POST /jobs`, `GET/DELETE /jobs/{id}`) is exposed on its own listener. The
gateway can proxy it as a configured `/agent` upstream route with OAuth exchange; it
does not interpret job state. First-class gateway admission and a runtime-audience token
grant remain the planned boundary in ADR 0008.

`docker compose up -d --build` starts Postgres, the gateway, the runtime, and a
development IdP; the runtime creates its own `api_runtime` database. The job API listens
on `8081` (`RUNTIME_PORT`); probes, metrics, and the approval console listen on `8082`
(`RUNTIME_OPS_PORT`), separately. Kubernetes manifests for both services live in
`deploy/k8s/`. With OAuth token exchange configured, `just runtime-route` puts the job
API behind `/agent` on the gateway. The operations listener stays private.
`just release-smoke` exercises approval and evidence through both images.
See [chaos testing](docs/chaos.md) for restart and queue scenarios or the
[staging proof](deploy/staging/README.md) for Keycloak and PostgREST.

The first connector is the read-only HTTP JSON reference client in
[`runtime/src/connector.rs`](runtime/src/connector.rs): one configured origin, an
explicit `list`/`search`/`get` surface, bounded pages, a checkpointed cursor, and a
dedicated read-only credential. A proprietary connector replaces it behind the same
`Connector` contract. External calls still need the separate egress proxy, and the
gateway is never in the worker data path. The runtime claims
jobs under a fencing lease, requeues abandoned leases, runs a bounded supervised worker
pool with a heartbeat, enforces a per-job timeout, emits execution evidence and a job
span with W3C trace context (OTLP when configured), and honours `Idempotency-Key`.

The wire contract is [`schemas/job-api.v1.yaml`](schemas/job-api.v1.yaml), which is the
runtime's API contract even when called directly. The boundary, the substrate, and the
workspace split are
[ADR 0008](docs/adr/0008-agent-runtime-boundary.md),
[ADR 0010](docs/adr/0010-runtime-substrate.md),
[ADR 0011](docs/adr/0011-independent-cargo-workspaces.md), and
[ADR 0012](docs/adr/0012-action-bound-approvals.md) (action-bound human approvals).
The runtime validates access tokens against a cached JWKS; issuer, JWKS URL, audience,
clock skew, and the tenant/customer/parent claim names are configuration.

## Routing model

- **Matching**: longest path prefix on a segment boundary (`/api` matches `/api/people`,
  never `/apix`), then priority. `GET` implies `HEAD`.
- **Path translation**: the matched prefix is **stripped** by default; `--rewrite` puts a
  path back. `/swapi/people/1` with prefix `/swapi` becomes `/people/1` upstream.
- **Methods**: a path that exists but does not accept the method returns `405` with `Allow`,
  not `404`.
- **Authorization**: routes declare scopes; callers must hold **all** of them.
- **Reload**: any write bumps `route_table_state.version`; replicas poll and swap. Invalid
  tables never replace a good one.
- **SSRF**: upstream hosts must be in `UPSTREAM_ALLOW_HOSTS` (required in production).
  Checked when the table compiles and again when an upstream is written.

## Control plane

Two adapters over one `AdminService`. The CLI is best for a shell or a deploy script:

```bash
api-gateway admin tenant create acme
api-gateway admin tenant list
api-gateway admin tenant suspend acme
api-gateway admin tenant activate acme
api-gateway admin client create acme-app --tenant acme
api-gateway admin client list --tenant acme
api-gateway admin client suspend acme-app
api-gateway admin client activate acme-app
api-gateway admin key create --client acme-app --scope read --expires-in-days 90
api-gateway admin key rotate <key-id>
api-gateway admin key revoke <key-id>
api-gateway admin key list --client acme-app

api-gateway admin upstream put billing --base-url https://billing.internal --timeout-ms 5000
api-gateway admin route put billing-v1 --prefix /v1/billing --upstream billing --scope billing:read
api-gateway admin route put billing-v1 --prefix /v1/billing --upstream billing --disabled
api-gateway admin route list
api-gateway admin upstream list

api-gateway admin route rm billing-v1
api-gateway admin upstream rm billing
api-gateway admin client rm acme-app
api-gateway admin tenant rm acme
```

Every listing — `tenant list`, `client list`, `key list`, `route list`, `upstream list`,
`audit list`, `audit data` — returns one page: default 100 rows, maximum 1000 (`--limit`),
and prints the `--cursor` for the next page when more exist. The HTTP listings page the same way, with `limit` and
`cursor`, and return `{"items": [...], "next_cursor": "..."}`. Cursors are keyset-based and
sorted on immutable columns, so a key issued, a route added or re-prefixed, or an audit
row written between pages cannot shift the boundary; see `docs/openapi.yaml`.

A route `PUT`/`route put` is **partial for security fields**: omitting `tenant_id`,
`scopes`, `tool_policy`, or the enable flags preserves what is stored. An explicit
empty value clears it (for example `--scope` with `--replace-scopes` and no values, or
`--tenant ""`). Omitted non-security fields (`rewrite`, timeout, cap) also preserve; an empty
`rewrite` clears it, timeout `0` restores the default, and cap `0` means unlimited. This is deliberate: a routine timeout edit must not
widen tenancy or disable tool policy.

The HTTP API serves the same operations on a separate listener. Configure named tokens
to enable it; each name becomes the audit identity for everything that token does.

```bash
# no scope list = full admin
ADMIN_TOKENS="alice:replace-with-a-long-random-token,bob:another-long-random-token"
# scoped: readable config, but no writes and no key access
ADMIN_TOKENS="auditor:replace-with-a-long-random-token:accounts:read+config:read+audit:read"
```

Scopes: `accounts:read`, `tenants:write`, `keys:read`, `keys:write`, `config:read`,
`config:write`, `audit:read`. A token with no scope list gets `*`. A request outside its
scopes returns `403` before touching the database. Suspending a tenant or client is
audited and invalidates that account's cached credentials on every replica immediately,
so an emergency revocation does not wait for `AUTH_CACHE_TTL_SECS`.

`ADMIN_TOKEN=...` still works for a single shared credential and maps to the actor
`admin`. Tokens must be at least 16 characters, and at least 32 in production; the
listener stays off when neither is set.

```bash
# Set these to the tokens you configured in ADMIN_TOKENS.
ADMIN=http://127.0.0.1:9090
TOKEN=...   # the token you gave `alice` in ADMIN_TOKENS
# BOB_TOKEN and AUDITOR_TOKEN are used in the audit examples below.

curl -s -X PUT "$ADMIN/v1/upstreams/billing" \
  -H "Authorization: Bearer $TOKEN" \
  -H "content-type: application/json" \
  -d '{"base_url":"https://billing.internal","timeout_ms":5000}'

curl -s -X PUT "$ADMIN/v1/routes/billing-v1" \
  -H "Authorization: Bearer $TOKEN" \
  -H "content-type: application/json" \
  -d '{"path_prefix":"/v1/billing","methods":["GET","POST"],"upstream_id":"billing","scopes":["billing:read"]}'

curl -s -X POST "$ADMIN/v1/keys" \
  -H "Authorization: Bearer $TOKEN" \
  -H "content-type: application/json" \
  -d '{"client_id":"acme-app","scopes":["read"],"expires_in_days":90}'

# Suspend a client or tenant; that account's cache is invalidated on every replica.
curl -s -X PATCH "$ADMIN/v1/tenants/acme" \
  -H "Authorization: Bearer $TOKEN" \
  -H "content-type: application/json" \
  -d '{"status":"suspended"}'
```

Full surface in [`docs/openapi.yaml`](docs/openapi.yaml). Tokens are shown exactly once and
stored only as HMAC verifiers. Rotation copies the remaining lifetime, refuses revoked keys,
and rolls back the replacement if the old revoke fails.

### Audit trail

Every mutation is recorded with the actor bound to the token, the action, the subject, the
source IP, and the request id:

```bash
curl -s "$ADMIN/v1/audit?limit=20" -H "Authorization: Bearer $BOB_TOKEN"
api-gateway admin audit list --limit 20
```

```
2026-11-12 18:31:07.21 +00:00  alice  upstream.put  billing   127.0.0.1
2026-11-12 18:31:09.04 +00:00  bob    route.put     billing-v1  127.0.0.1
```

SQL-only mutations commit their audit row in the same transaction. Key issuance,
rotation, and revocation go through the credential store, which writes the audit intent
to `audit_outbox` in the same transaction; a background writer drains it into the chained
log. A crash between the credential write and the chain write leaves a durable outbox row,
not an unaudited credential.

Because the admin listener shares the process, a revoke invalidates the credential cache
immediately. Revocations and account status changes are also broadcast on a Postgres
channel, so every replica drops the affected cached entries; `AUTH_CACHE_TTL_SECS` is
the fallback for a replica whose listener is disconnected, and a request already in
flight can still complete on the pre-change row.

### Per-call data audit

The data plane records every authenticated call separately from the control plane:

```bash
curl -s "$ADMIN/v1/data-audit?limit=20" -H "Authorization: Bearer $AUDITOR_TOKEN"
api-gateway admin audit data --limit 20
```

Each row carries the tenant, OIDC subject, assistant client, MCP method, tool, decision,
status, latency, request id, and token id. Payloads, tokens, and verifier material never
appear. Writes go through a bounded queue and a batched insert; a full queue increments
`gateway_data_audit_dropped_total`. The writer isolates rejected rows within a bounded
number of inserts so valid rows from the batch can survive a constraint error.
Unresolved writes count toward `gateway_data_audit_write_failures_total`. The audit row
is per request (a batch names its first tool) and is recorded when the response body completes.
For a long-lived SSE stream that is the disconnect time, and `latency_ms` is the stream
lifetime; `detail.incomplete` means the body was not fully delivered. The opt-in call
ledger below is per `tools/call`.

### Per-run call ledger

A route can opt into a sequence policy by adding a `sequence` object to its tool policy.
With a caller-supplied `X-Run-Id`, the gateway evaluates `max_calls`,
`max_distinct_tools`, and `deny_after`, then writes a synchronous
`call_ledger` row before dispatch. Each row carries a gap-free `seq`, a per-run SHA-256
`chain_hash`, the decision and rule, and integer units/cost. A ledger write failure denies
the call rather than leaving no evidence.

```bash
curl -s "$ADMIN/v1/runs/$RUN_ID/ledger?tenant=acme&principal=oauth:user-1&limit=100" \
  -H "Authorization: Bearer $AUDITOR_TOKEN"
api-gateway admin ledger verify --tenant acme --principal oauth:user-1 --run "$RUN_ID"
```

With `sequence.require_run_grant` enabled, every tool call must carry a validated OAuth
token with an issuer-controlled `railgate_run_id` claim. A supplied `X-Run-Id` must
match that claim. The IdP must grant IDs from a trusted workflow and must not
reissue a run grant after its ledger retention window. `max_cost_micros`
caps the sum of configured admission costs and requires an explicit default tool
cost. Configure the cap consistently across the run's governed routes.
Actual provider billing still belongs to the provider. Sequence rules govern
admission order. Workflows that depend on external execution order must enforce
it where they dispatch the actions.

Without a `sequence` block, or without either a header or a required run grant,
no ledger row is written and no sequence policy is evaluated. Retention
deletes whole runs so every retained chain is complete. The chain is unkeyed and lives in
the same database; see [`docs/adr/0007-call-ledger.md`](docs/adr/0007-call-ledger.md) for
what it does and does not detect.

## Protection

- **Rate limits**: token buckets per client IP (before authentication), per tenant,
  per user, and per tool per tenant. `429` carries `Retry-After` and `RateLimit-*`.
  In-process and per replica; `RATE_LIMIT_REPLICAS` divides the local budget for a static
  fleet, but the number is approximate when traffic is uneven or the replica count moves.
- **MCP policy**: routes may enforce a role-based tool allow-list; denied calls are
  JSON-RPC errors, `tools/list` is filtered, and every authenticated call is audited
  with the user, assistant, tool, and decision. Tool arguments are checked against
  the schema the upstream advertised in `tools/list`. A route may also opt into a
  per-run `sequence` policy and synchronous call ledger.
- **Circuit breaker**: per upstream, consecutive-failure trigger, cooldown, single
  half-open probe. Open circuits answer `503` with `Retry-After`.
- **Retries**: idempotent, body-less requests are retried on `502`/`503`/`504`,
  connection failure, or header timeout — at most `RETRY_MAX_ATTEMPTS` times, with
  exponential backoff and full jitter. A **retry budget** (`RETRY_BUDGET_RATIO`) caps
  retries at a fraction of normal traffic, so an outage cannot be amplified. Requests
  with bodies are never retried because the body streams and cannot be replayed;
  `Idempotency-Key` opts a bodiless `POST` in.
- **Deadlines**: connect and header waits are bounded per upstream; the whole request has
  its own deadline; request heads must arrive within `HEADER_READ_TIMEOUT_SECS`, and
  `MAX_CONNECTIONS` caps open sockets so a slowloris cannot exhaust file descriptors.
- **Bounded growth**: audit rows are pruned on a timer (`AUDIT_RETENTION_DAYS`); the call
  ledger is pruned as whole runs on the `DATA_AUDIT_RETENTION_DAYS` window; the rate
  limiter and credential cache sweep their shards on a timer, not on every insert.
- **Header hygiene**: hop-by-hop headers — including those named by `Connection` — plus
  `Forwarded`/`X-Forwarded-*`, `Host`, the caller's `Authorization`, and `Cookie` are
  stripped before forwarding. A route with an upstream audience gets a freshly
  exchanged token; the caller's token is never reused. `Server` and `Set-Cookie` are stripped on the way back. Redirects are never
  followed.
- **Client identity**: the direct peer is the caller unless it appears in
  `TRUSTED_PROXIES`. Only then is `X-Forwarded-For`/`X-Real-IP` believed, walking the chain
  right to left and skipping trusted hops. The resolved address drives the per-IP limiter,
  the audit trail, and the `X-Forwarded-For` sent upstream — a spoofed header from an
  untrusted peer changes nothing. Inbound `traceparent` is accepted as the span parent
  only from a trusted proxy; a direct caller cannot choose the trace it appears in.

## Edge cases handled

This table is the specification.

| Case | Behaviour |
|---|---|
| `/a/../b`, `/a/%2e%2e/b`, `/a%2f..%2fb` | `400` before matching, so policy and forwarded path cannot diverge |
| Unknown path | `404` envelope; authentication runs first, so prefixes cannot be probed |
| Path exists, method does not | `405` plus `Allow` |
| `HEAD` on a `GET` route | Forwarded as `HEAD`, no body |
| Oversized declared `Content-Length` | `413` envelope |
| Oversized chunked body | `413` envelope; unknown-length bodies are buffered up to the limit |
| Slow upstream headers | `504 upstream_timeout` |
| Slow whole request | `408 request_timeout` |
| Client-supplied request id | Accepted only if ≤128 printable ASCII, else replaced with a UUID |
| Upstream redirect | Passed through, never followed (SSRF) |
| Multi-valued headers | Preserved with `append`, not collapsed |
| Percent-encoded paths | Preserved; no double encoding |
| Duplicate query parameters | Forwarded verbatim |
| Revoked or expired key | `401`; suspended tenant/client `403` |
| Postgres unavailable | `503 service_unavailable`, not `500` |
| Duplicate route prefix+method | Rejected at write and at compile |
| Rotating a revoked key | Refused (`409`) |
| Unknown verifier version | Rejected without comparison |
| Circuit half-open | Exactly one probe request, the rest shed with `503` |
| Upstream `503` on a `GET` | Retried once, then served |
| Upstream `503` on a `POST` with a body | Never retried; the body cannot be replayed |
| Retry budget exhausted | The failing response is served instead of amplifying |
| Bodiless `POST` with `Idempotency-Key` | Retried |
| OAuth token for another audience/issuer | `401` with `invalid_token` and the metadata pointer |
| JWKS unreachable and no cached key | `503`, never `401` |
| Valid token, missing route scope | `403 insufficient_scope` with the required scopes |
| Tool outside the route's allow-list | `200` with a JSON-RPC error; audited as `deny` |
| `tools/list` outside policy | Denied tools removed; unparseable/non-JSON fails closed; batches filter every list |
| `server/discover` on an allow-list route | Passed through; it carries no tool catalogue |
| `Mcp-Method` / `Mcp-Name` disagrees with body | `400` with JSON-RPC `HeaderMismatch` (`-32020`) |
| Route bound to another tenant | `404`, no fallback to a shorter prefix |
| Upstream with an audience | RFC 8693 exchanged token; inbound token never forwarded |
| Response over the route cap | `502 response_too_large` (declared) or truncated stream (chunked); `0` means unlimited |
| Browser request from an unlisted origin | `403` when `CORS_ALLOWED_ORIGINS` is configured |

## Observability

`GET /metrics` renders Prometheus text. `METRICS_TOKEN` requires a bearer token and is
mandatory in production.

| Metric | Labels |
|---|---|
| `gateway_requests_total` | `method`, `status` |
| `gateway_request_duration_seconds` | — |
| `gateway_upstream_requests_total` | `upstream`, `status` |
| `gateway_auth_failures_total` | `reason` |
| `gateway_circuit_open_total` | `upstream` |
| `gateway_upstream_retries_total` | `upstream`, `reason` |
| `gateway_retry_budget_exhausted_total` | `upstream` |
| `gateway_auth_cache_total` | `result` |
| `gateway_admin_auth_failures_total` | — |
| `gateway_admin_rate_limited_total` | — |
| `gateway_audit_outbox_pending` | — (0+; drains in the background) |
| `gateway_audit_outbox_dead_lettered_total` | — |
| `gateway_connections_rejected_total` | — |
| `gateway_ready` | — (0/1, set by `/ready`) |
| `gateway_oauth_jwks_ready` | — (0/1; key set loaded) |
| `gateway_mcp_denied_total` | `route` |
| `gateway_mcp_tool_calls_total` | `tenant`, `tool`, `decision` (denied names collapse to `unlisted`) |
| `gateway_sequence_denials_total` | `rule` |
| `gateway_ledger_write_failures_total` | — |
| `gateway_ledger_chain_breaks_total` | — |
| `gateway_upstream_saturated_total` | `upstream` |
| `gateway_upstream_auth_failures_total` | `reason` |
| `gateway_data_audit_dropped_total` | — |
| `gateway_data_audit_write_failures_total` | — |

This is a selection; the full set and its alert rules live in
[`src/metric_names.rs`](src/metric_names.rs) and [`deploy/alerts.yml`](deploy/alerts.yml).

Spans carry `route`, `upstream`, `tenant_id`, `client_id`, `key_id`, `subject`, and
`auth_method` (identifiers only, never secrets). Set `OTEL_EXPORTER_OTLP_ENDPOINT` to export; otherwise logs only.

The metrics endpoint shares the public listener — keep it off the edge with network policy.

## Performance

Measured 2026-11-19 with `just bench` on the development machine over loopback: release
build, 50 concurrent connections, 10 s, warm credential cache, rate limits disabled,
`LOG_LEVEL=warn`.

| Path | Throughput | p50 | p99 |
|---|---:|---:|---:|
| Direct to the stub upstream | 160k req/s | 0.31 ms | 0.51 ms |
| Through the gateway (authenticated) | 77k req/s | 0.64 ms | 0.96 ms |
| **Added by the gateway** | — | **+0.33 ms** | **+0.45 ms** |

Two things the same harness taught us:

- **Logging is the first cost.** The identical run at `LOG_LEVEL=debug` fell to 28k req/s
  and 1.58 ms p50, because every request formatted a span and a debug event. Run
  production at `info`.
- **Limits shed instead of collapsing.** With the default 600/min IP bucket the same load
  produced `429`s at the configured rate rather than timeouts.

These are loopback numbers: they measure gateway overhead, not your network or upstreams.
Reproduce with `just bench`. Replicated behaviour — per-replica limits, failover,
revocation, breaker and bulkhead — is measured separately with the local cluster; see
[`deploy/local/README.md`](deploy/local/README.md).

## Configuration

Environment variables, loaded from `.env` in development. Production refuses development
defaults; `cargo run -- serve --check-config` prints resolved values with secrets redacted.

| Variable | Default | Notes |
|---|---|---|
| `APP_ENV` | — (required) | `development` or `production` |
| `HOST` / `PORT` | `127.0.0.1` / `8080` | Bind address |
| `LOG_LEVEL` | `info` | `tracing` filter |
| `LOG_FORMAT` | `text` | `text` or `json`; `json` is recommended in production |
| `DATABASE_URL` | — (required) | Postgres connection string; production should include `sslmode=require` or `verify-full` |
| `AUTH_PEPPER` | dev value | Required in production; new keys are derived with it |
| `AUTH_PREVIOUS_PEPPERS` | — | Old peppers that still verify existing keys; keep them until every key issued under them is reissued or revoked. At most 4 |
| `AUTH_CACHE_TTL_SECS` | `30` | Credential cache lifetime (max 3600); `0` disables |
| `METRICS_TOKEN` | unset | Requires a bearer token on `/metrics`; required in production (at least 32 characters, no `CHANGE_ME`) |
| `ADMIN_TOKEN` | unset | Single shared token, actor `admin` |
| `ADMIN_TOKENS` | unset | `name:token[:scope+scope]`; enables the control plane and names the actor; production tokens are at least 32 characters |
| `ADMIN_BIND` | `127.0.0.1:9090` | Control-plane listener; a wildcard/public bind is refused in production unless `ADMIN_ALLOW_PUBLIC_BIND=true` |
| `ADMIN_ALLOW_PUBLIC_BIND` | `false` | Explicit opt-out for a control plane behind a network policy or service mesh |
| `ADMIN_RATE_LIMIT_PER_MINUTE` | `120` | Per-source-IP control-plane ceiling; `0` disables |
| `DEV_API_KEY_SECRET` | — | Seeded key; rejected in production |
| `DEV_API_KEY_SCOPES` | `read` | Scopes for the seeded key |
| `UPSTREAM_ALLOW_HOSTS` | — | Comma-separated allowlist; required in production |
| `UPSTREAM_REQUIRE_HTTPS` | `true` in production, `false` in development | Refuse an `http://` upstream base URL; set `false` only for an internal service whose network is the boundary |
| `UPSTREAM_EGRESS` | `deny-link-local` | What an allowed host may resolve to: `deny-link-local`, `deny-private`, `allow-all` |
| `UPSTREAM_MAX_CONCURRENCY` | `0` | In-flight requests per upstream, per replica; `0` disables the bulkhead |
| `UPSTREAM_QUEUE_TIMEOUT_MS` | `0` | How long to wait for a bulkhead permit; `0` sheds immediately |
| `ROUTE_REFRESH_INTERVAL_MS` | `2000` | Route table poll interval |
| `UPSTREAM_POOL_MAX_IDLE_PER_HOST` | `64` | Idle sockets kept per upstream client, per replica; bounds idle accumulation, not peak concurrency |
| `MCP_TOOL_SCHEMA_TTL_SECS` | `300` | How long a learned tool schema is trusted; `0` disables argument validation |
| `MCP_FILTER_MAX_BYTES` | `1048576` | Largest `tools/list` body buffered for filtering; larger catalogues are refused |
| `RATE_LIMIT_BACKEND` | `local` | `redis` is rejected until implemented |
| `RATE_LIMIT_REPLICAS` | `1` | Divides the local budgets by the replica count; an approximation for a static fleet, not a shared limiter |
| `RATE_LIMIT_IP_PER_MINUTE` | `600` | Pre-auth abuse control; `0` disables |
| `RATE_LIMIT_TENANT_PER_MINUTE` | `6000` | Per-tenant fairness; `0` disables |
| `RATE_LIMIT_USER_PER_MINUTE` | `600` | Per-user fairness for OAuth callers; `0` disables |
| `RATE_LIMIT_TOOL_PER_MINUTE` | `0` | Per-tool calls per tenant, on tool-policy routes; `0` disables |
| `CIRCUIT_FAILURE_THRESHOLD` | `5` | Consecutive failures to open |
| `CIRCUIT_COOLDOWN_SECS` | `30` | Open duration |
| `RETRY_MAX_ATTEMPTS` | `2` | Total attempts; `1` disables retries |
| `RETRY_BASE_DELAY_MS` | `50` | Backoff base, jittered, capped at 1 s |
| `RETRY_BUDGET_RATIO` | `0.2` | Retries per request as a fraction of traffic; `0` disables |
| `REQUEST_TIMEOUT_SECS` | `15` | Default route deadline |
| `MAX_REQUEST_TIMEOUT_SECS` | `300` | Absolute cap a route may request |
| `MAX_RESPONSE_BYTES` | `10485760` | Default response cap; a route may set `0` for unlimited |
| `STREAM_IDLE_TIMEOUT_SECS` | `60` | Cut a response stream that produces no bytes for this long |
| `CORS_ALLOWED_ORIGINS` | — | Exact browser origins; empty disables CORS and `Origin` validation |
| `HEADER_READ_TIMEOUT_SECS` | `10` | Bound on receiving a complete request head |
| `MAX_CONNECTIONS` | `1024` | Concurrent socket cap |
| `TRUSTED_PROXIES` | — | CIDRs allowed to set the client address; empty trusts nobody |
| `ADMIN_TIMEOUT_SECS` | `10` | Control-plane request deadline |
| `AUDIT_RETENTION_DAYS` | `90` | Control-plane audit window; `0` keeps forever |
| `DATA_AUDIT_ENABLED` | `true` | Per-call data-plane audit |
| `DATA_AUDIT_QUEUE_CAPACITY` / `DATA_AUDIT_BATCH_SIZE` | `1024` / `100` | Bounded queue and batch size |
| `DATA_AUDIT_RETENTION_DAYS` | `90` | Data audit and call-ledger window; `0` keeps forever |
| `AUDIT_CLAIMS` | — | Token claims recorded in the data-plane audit, e.g. `project_id,agent_id`; max 8 |
| `MAX_REQUEST_BODY_BYTES` | `1048576` | Inbound body limit |
| `SHUTDOWN_DRAIN_SECS` | `25` | Graceful drain budget |
| `OAUTH_ISSUER` | unset | Enables OAuth when set; the IdP issuer |
| `OAUTH_AUDIENCE` / `OAUTH_JWKS_URI` / `OAUTH_RESOURCE` / `OAUTH_AUTHORIZATION_SERVERS` | — | Required with `OAUTH_ISSUER`; a partial block is a boot error |
| `OAUTH_SCOPES_SUPPORTED` | — | advertised scopes |
| `OAUTH_ALGORITHMS` | `RS256` | RS256/384/512 or ES256/384 |
| `OAUTH_TOKEN_FORMAT` | `jwt` | Only JWT is implemented; introspection is a deliberate seam |
| `OAUTH_CLOCK_SKEW_SECS` / `OAUTH_JWKS_TTL_SECS` | `30` / `300` | Validation and cache windows |
| `OAUTH_JWKS_REQUIRED_FOR_READINESS` | `true` | Fail `/ready` while OAuth is configured but no signing key is cached; set false only when API-key traffic must survive an IdP outage |
| `OAUTH_DEFAULT_TENANT` | `oauth` | Tenant for tokens without a tenant claim |
| `OAUTH_TOKEN_ENDPOINT` / `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET` | unset | RFC 8693 exchange; required for an upstream audience |
| `OAUTH_CLIENT_AUTH` | `basic` | `basic` or `post` for the token endpoint |
| `DB_MAX_CONNECTIONS` / `DB_MIN_CONNECTIONS` / `DB_ACQUIRE_TIMEOUT_SECS` | `10` / `1` / `5` | Pool sizing |
| `DB_MIGRATE_ON_STARTUP` | `true` in development, `false` in production | Apply migrations at boot or verify an explicitly migrated schema |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | OTLP/gRPC; logs only when unset |
| `OTEL_TRACES_SAMPLER` / `OTEL_TRACES_SAMPLER_ARG` | `parent_based_always_on` / — | `always_on`, `always_off`, `parent_based_always_on`, `traceidratio`, or `parent_based_traceidratio`; the ratio variants require an argument in `0..=1` |

## Deployment

The image is a multi-stage distroless build running as non-root:

```bash
just docker          # build
just up              # compose stack (gateway, runtime, Postgres)
```

`stop_grace_period` is 30 s against a 25 s drain budget. The image ships a `HEALTHCHECK`
that runs `api-gateway healthcheck`, so no shell or curl is needed.

Kubernetes manifests live in [`deploy/k8s`](deploy/k8s): a non-root, read-only deployment
with probes, HPA, PDB, and a default-deny NetworkPolicy. [`deploy/Caddyfile`](deploy/Caddyfile)
is the reference edge that terminates TLS and keeps `/metrics` and `/ready` private. Set
`TRUSTED_PROXIES` to the address the gateway actually sees for that proxy: `127.0.0.1`
only when Caddy shares the gateway's network namespace, otherwise the Docker bridge
gateway or the ingress pod CIDR. If it is wrong, every caller shares one bucket — verify
with the runbook's client-address check.

## Scaling and replicas

The gateway keeps no request-affecting state that needs to be shared, with one narrow
exception: the opt-in per-run call ledger is shared because a run is sequential. Run as
many replicas as you like behind one load balancer, all pointing at the same Postgres.

| State | Scope | How it converges |
|---|---|---|
| Route table | per replica | each replica polls `route_table_state.version` and swaps its snapshot |
| Credential cache | per replica | revocations publish `pg_notify`; every replica invalidates on `LISTEN` |
| Rate limits | **per replica** | deliberately not shared; `RATE_LIMIT_REPLICAS` divides the local budget, measured at 15/24 round-robin against 5/24 sticky in `deploy/local` |
| Retry budget | **per replica** | same arithmetic |
| Circuit breakers | per replica | each replica learns an upstream's health independently |
| JWKS cache | per replica | each replica fetches and refreshes the issuer's keys independently |
| Token-exchange cache | per replica | short-lived tokens; a miss exchanges again |
| Data audit | per replica queue, shared table | batched inserts; a full queue drops with a metric |
| Call ledger | shared table, per `(tenant, principal, run)` | synchronous write for opted-in routes; one row per tool call; whole-run retention; fail closed |
| Upstream connections | per replica | one pooled client per upstream config; idle sockets bounded by `UPSTREAM_POOL_MAX_IDLE_PER_HOST` |
| Migrations | global | sqlx takes an advisory lock, so concurrent starters serialise |

Every in-process structure is bounded: limiter buckets are swept and capped per shard,
the credential and schema caches have per-shard caps and TTLs, a full audit queue drops
with a metric, and the breaker and bulkhead registries reset at 4096 tracked upstreams
rather than growing with the history of the control plane.

Prove the interesting half locally, with no cluster:

```bash
just replicas        # two gateway containers, one database
```

This is intentionally not part of CI — see
[ADR 0001](docs/adr/0001-replicas-and-ci.md) for the reasoning and the trigger to revisit.

It asserts three things that only exist with more than one replica: a key issued once works
on both, a revocation reaches both immediately, and a route added through one replica's
control plane is served by the other within one refresh interval.

For a static deployment, set `RATE_LIMIT_REPLICAS` to the replica count and size the
per-minute values as the cluster-wide promise. That is still an approximation: uneven load
can overshoot, and an autoscaler changes the divisor without changing the config. A shared
limiter is the only exact answer, and it is the main reason this is not yet a
multi-replica product.

Note that publishing a port rewrites the peer address, so `TRUSTED_PROXIES` must name the
proxy's actual address on the network the gateway sees — the Docker bridge, an ingress pod
CIDR, or `127.0.0.1` when the proxy runs in the same network namespace.

## Using this as a template

1. **Rename**: `Cargo.toml` package name, the `name` in `src/admin/cli.rs`, and the
   `ENTRYPOINT` path if you change the binary.
2. **License**: MIT is set in `LICENSE` and `Cargo.toml`; change it if that is wrong for you.
3. **Set the pepper story**: `AUTH_PEPPER` must come from your secret manager in
   production. Rotate it with the runbook procedure; removing a previous pepper before
   every key issued under it is reissued or revoked makes those keys fail immediately,
   regardless of the credential cache.
4. **Replace the demo upstream**: `just demo-route` points at swapi.dev. Delete it and
   register your own through the admin API or CLI.
5. **Tune the limits** against a load test; the defaults are guesses for a small deployment.
6. **Set `ADMIN_TOKENS`** if you want the HTTP control plane, and keep its listener private (`ADMIN_TOKEN` is the legacy single-token form).
7. **Decide on revocation staleness**: cross-replica revocation is immediate over Postgres
   `LISTEN/NOTIFY`; `AUTH_CACHE_TTL_SECS` is the fallback window if a listener drops.
8. **Wire an identity provider for MCP**: set the `OAUTH_*` block, publish
   `/.well-known/oauth-protected-resource`, and verify the issuer advertises PKCE
   `S256`. If upstreams need per-user tokens, configure `OAUTH_TOKEN_ENDPOINT` and
   give each upstream an `audience`. Do not build an authorization server into the
   gateway.
9. **Decide tool policy per route**: `off` is a deliberate transparent proxy; an
   allow-list is the governed mode. Record-level authorization stays in the MCP
   server.

Deliberately generic: no cloud provider, no vendor SDK, no auth provider. The `AuthError`
and rate-limiter seams are where those integrations belong.

Known gaps, stated plainly: rate limits, retry budgets, and breakers are per replica
(`RATE_LIMIT_REPLICAS` approximates a static fleet, but uneven load or an autoscaler
moves the divisor); unknown-length request bodies are buffered up to the limit instead
of streamed; TLS terminates at the edge; data-plane audit drops under sustained
overload by design.

## Enterprise AI connectors (MCP)

The same data plane can front organization-installed AI connectors: ChatGPT apps
and Claude connectors, both of which speak the Model Context Protocol over
Streamable HTTP.

**Protocol era:** design for both. The `2026-07-28` revision is stateless and is
the target, but current Claude connectors still use the `2025-11-25` initialization
era and OpenAI has not published `2026-07-28` support. The gateway forwards
`initialize`, `Mcp-Session-Id`, and legacy `Last-Event-ID` rather than holding
session state; `2026-07-28` clients simply ignore them. Do not assume the pilot is
stateless-only.

**Implemented in this template**

- **OAuth 2.1 resource server.** Validates JWTs from the configured issuer against
  a cached JWKS, checks `iss`/`aud`/`exp`/`nbf`, and rejects ID tokens by audience
  (and `typ: id+jwt` early). Publishes RFC 9728 protected-resource metadata.
  OAuth `401`s carry `error` + `resource_metadata` + `scope`; OAuth `403`s carry
  `insufficient_scope`; API-key failures carry `Bearer` only. The gateway never
  issues tokens.
- **Per-user principal.** One identity type for API keys and OAuth, with subject,
  assistant client, scopes, roles/groups, and token id. Per-user rate limits and
  per-call audit use it.
- **Tool-level policy.** A route can carry an allow-list keyed by role. Every
  `tools/call` is checked before forwarding, including each call in a batch, and
  denied calls return a JSON-RPC error the model can render. `tools/list` responses
  are filtered so the model never sees a tool the caller cannot use; a
  wrong-content-type or unparseable list fails closed. `server/discover` and
  JSON-RPC error envelopes pass through. `Mcp-Method`, `Mcp-Name`, and
  `MCP-Protocol-Version` must agree with the body when present. Filtered lists are
  rewritten `cacheScope: private` and lose their shared-cache `ttlMs`; retained tool
  objects and allowed batch messages keep their raw JSON, so numeric schema bounds are
  not rounded. A catalogue larger than `MCP_FILTER_MAX_BYTES` is refused with `502`
  rather than parsed: an unbounded parse costs several times the raw bytes, and one
  that big is an out-of-memory kill rather than an error. Setting
  `RATE_LIMIT_TOOL_PER_MINUTE` adds a per-tenant bucket per tool, so one tenant
  cannot monopolise an expensive one; `gateway_mcp_tool_calls_total` counts calls
  by tenant, tool and decision, with denied names collapsed to `unlisted` so a
  caller cannot create metric series by inventing tool names.
- **Argument validation.** `tools/list` responses teach the gateway each tool's
  `inputSchema`, cached for `MCP_TOOL_SCHEMA_TTL_SECS`. A `tools/call` whose
  arguments are not an object, or that omits a field the schema marks `required`,
  is refused locally with JSON-RPC `-32602` and never reaches the upstream. This is
  deliberately not a JSON Schema engine: unsupported keywords mean "no opinion", a tool
  the gateway has not seen listed fails open, and a schema too large to hold (more than
  64 required fields) is skipped rather than partially enforced. The tool still
  validates; the schema is one the upstream chose to publish.
- **Upstream identity.** Routes can declare an audience. The gateway exchanges the
  caller's token with RFC 8693 and sends a short-lived token minted for that
  upstream. The inbound token is never forwarded to another audience.
- **Per-call audit.** Tenant, subject, assistant, tool, decision, status, latency,
  request id, and token id go to a bounded queue and a batched insert. A full queue
  drops and increments a metric rather than adding latency.
- **Attribution beyond the subject.** `AUDIT_CLAIMS` names token claims — `project_id`,
  `agent_id`, anything signed by the IdP — and their values are recorded in the
  per-call audit's `detail`, which the audit reader returns. A caller may also send
  `X-Run-Id`; it is validated, recorded, and echoed on the response including on errors,
  so a client can join its own logs to the audit row. It is not echoed when the request
  is refused before validation (the IP limiter's `429`, an oversized body, a panic).
  Neither is ever read for authorization.
- **Tamper-evident control-plane audit.** Every mutation row carries the hash of its
  predecessor and a hash of its own contents, appended one writer at a time under an
  advisory lock. `admin audit verify` walks the chain and exits non-zero at the first
  row that does not verify. The high-volume data-plane audit stays batched and
  unchained on purpose: it is not the log an auditor reads.
- **MCP timing.** Per-route deadline and response cap; `max_response_bytes: 0`
  disables the cap for long-lived streams, and every streamed body has an idle
  timeout (`STREAM_IDLE_TIMEOUT_SECS`). Tool calls carry bodies and are never
  retried. The global deadline is a hard backstop, not the route budget.
- **Edge behaviour.** Exact-origin CORS and `Origin` validation when
  `CORS_ALLOWED_ORIGINS` is set; `Mcp-*` headers pass through; upstream
  `Access-Control-*` headers are stripped so the gateway owns CORS; hop-by-hop and
  credential headers are still stripped. Browser clients using `x-mcp-header` tools
  need their `Mcp-Param-*` request headers added by the edge/proxy; the gateway's CORS
  header list is fixed to the standard MCP headers today. Server-side connectors do not.

Example control-plane calls:

For a local end-to-end demo, run `just mcp-stub` and `just mcp-route` (with the
host binary, not the compose gateway), then after sourcing `.env`:

```bash
curl -s -X POST localhost:8080/mcp \
  -H "Authorization: Bearer dev-local.$DEV_API_KEY_SECRET" \
  -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_tickets","arguments":{"query":"open"}}}'
```

The same request for `delete_ticket` returns a JSON-RPC denial and an audit row.

Production-shaped example (requires the `OAUTH_TOKEN_ENDPOINT`/client block for the
`--audience`):

```bash
api-gateway admin upstream put corp-mcp \
  --base-url https://mcp.internal \
  --timeout-ms 30000 \
  --audience https://mcp.internal

api-gateway admin route put mcp \
  --prefix /mcp \
  --upstream corp-mcp \
  --method POST \
  --rewrite /mcp \
  --request-timeout-ms 120000 \
  --tool-policy '{"mode":"allow_list","roles":{"support":["search_tickets"]}}'
```

**Still out of scope, deliberately**

- Record-level authorization. The MCP server or data API decides which records a
  user may read; the gateway decides which tools they may call.
- Prompt-injection and tool-poisoning defence beyond tool allow-lists, output caps
  and argument shapes. Do not claim the gateway makes an unsafe tool safe.
- Full JSON Schema validation. The gateway checks that arguments are an object and
  that advertised `required` fields are present; types, formats, `oneOf` and the
  rest are the tool's business.
- Schema *pinning* — refusing a tool whose definition changed after approval — so a
  poisoned `tools/list` is filtered for authorization but not for intent.
- Opaque-token introspection. JWT access tokens are supported; introspection is a
  deliberate seam, not a silent fallback.
- A static upstream credential store. Token exchange is the supported path; a
  service credential is a documented residual risk, not a default.
- Drift alerts for a pinned schema.
- A real write connector. The approval lifecycle (admission, decisions, per-item
  decisions, revocation, expiry, outcomes, dashboard, retention, and the checkpoint) is
  wired; the write connector itself is not (ADR 0012).
- DLP/PII inspection of tool output.
- Virtual MCP aggregation across multiple upstream servers.
- Multi-tenant admin and shared deployments. v1 is one organization per deployment.

See [`docs/mcp-gateway.md`](docs/mcp-gateway.md) for the protocol details and the
phased backlog, and [ADR 0002](docs/adr/0002-mcp-resource-server.md) for the
direction.

## Further reading

- [`docs/architecture.md`](docs/architecture.md) — module ownership, dependency rules,
  state ownership, and how the checks in `just check` keep them true
- [`docs/threat-model.md`](docs/threat-model.md) — trust boundaries, threats, residual risk
- [`docs/observability-evidence.md`](docs/observability-evidence.md) — cross-service
  correlation, evidence envelope, sampling, and audit retention contract
- [`schemas/evidence-event.v1.json`](schemas/evidence-event.v1.json) — the
  language-neutral envelope, with a
  [joined gateway/runtime example](schemas/evidence-event.v1.example.jsonl); [`deploy/otel-collector.example.yaml`](deploy/otel-collector.example.yaml)
  shows the trace and metric pipelines (evidence still needs a filelog receiver)
- [`docs/runbook.md`](docs/runbook.md) — rotation, revocation, outages, deploy checklist
- [`docs/idp-token-exchange.md`](docs/idp-token-exchange.md) — what IdPs actually do
  for delegated-token exchange and refresh, and why v1 does not depend on refresh
- [`docs/openapi.yaml`](docs/openapi.yaml) — control-plane API
- [`deploy/alerts.yml`](deploy/alerts.yml) — Prometheus rules
- [`docs/adr/`](docs/adr) — decisions, including why the replica model is shaped this way
  and what runs in CI versus on demand

## Development

| Command | What it does |
|---|---|
| `just check` | Gateway gate: fmt + architecture checks + clippy + tests + dependency policy (requires `DATABASE_URL`, loads `.env`) |
| `just check-runtime` | Runtime gate: fmt + clippy + tests + dependency policy in its own workspace. Postgres tests run when `RUNTIME_DATABASE_URL` is exported |
| `just check-all` | Both Rust gates plus `schema-check` |
| `just release-smoke` | Boot both images and verify a gateway-proxied job and approval feed |
| `just queue-smoke` | Measure time to start with two tenants and verify the active-job limit |
| `just staging-proof` | Verify token exchange and customer-isolated reads using Keycloak and PostgREST |
| `just schema-check` | Evidence JSON Schema and both OpenAPI documents (`docs/openapi.yaml`, `schemas/job-api.v1.yaml`); cached venv in `.local/` |
| `just architecture` | Module direction, table ownership, metric-name rules |
| `just test` | Gateway tests; Postgres tests run only when `DATABASE_URL` is set |
| `just test-db` | Gateway tests with Postgres enforced; loads `.env` and fails when `DATABASE_URL` is missing |
| `just test-db-runtime` | Runtime tests in disposable schemas in the `RUNTIME_DATABASE_URL` test database. The test role needs `CREATE` on that database |
| `just test-migrations` | Applies, reverses, and re-applies every gateway migration in a throwaway schema |
| `just test-migrations-runtime` | Applies, reverses, and re-applies every runtime migration in a throwaway schema |
| `just mock-idp` | Development-only IdP: discovery, JWKS, user tokens, and RFC 8693 exchange (no scope ceiling or audience grant; never deploy) |
| `just evidence-demo` | Joins the gateway/runtime example from `schemas/evidence-event.v1.example.jsonl` |
| `just deny` | Licenses, advisories, duplicates, wildcards |
| `just bench` | Measures gateway overhead against a local stub upstream |
| `just replicas` | Starts two replicas and proves revocation + route convergence |
| `just mutants` | Mutation testing (needs `cargo install cargo-mutants`; slow, on demand) |
| `just demo-route` | Registers the demo upstream and route |
| `just mcp-stub` | Runs a local MCP upstream on `127.0.0.1:18100` |
| `just mcp-route` | Registers `/mcp` with a `search_tickets` allow-list |
| `just db-up` / `just db-up-runtime` / `just db-down` / `just db-logs` | Local Postgres; `db-up-runtime` creates the runtime's separate database |

Rules: CI must be green before a change lands; no `unwrap` on request paths; secrets never
reach logs or error bodies; new dependencies go through `cargo add` and must pass `just deny`.

`just test` skips Postgres tests when
`DATABASE_URL` is unset; `just check` runs `just test-db`, which loads `.env` and fails
when `DATABASE_URL` is missing or unreachable, so the local gate covers the database
paths. Property tests cover the path, header, and client-identity invariants.
`just mutants` runs mutation testing on demand; the retry, error, client-identity, and
routing modules currently report no surviving mutants.
