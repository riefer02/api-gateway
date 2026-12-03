# Changelog

Notable changes, newest first. Format loosely follows [Keep a Changelog](https://keepachangelog.com);
versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

- Runtime execution provenance and a fixture gate for reference output quality.
- Artifact cost rollups, dated unit pricing, an opt-in principal spend ceiling,
  cross-service reconciliation, chained ledger corrections, and daily review sampling.
- Optional issuer-bound run IDs and a configured cost cap for gateway tool calls.
- An atomic active-job limit per runtime tenant, queue-age monitoring, and a
  resumable approval event feed at `GET /approvals/events`.
- Assembled-image CI smoke, scheduled recovery and queue checks, and a local
  read-only integration proof with Keycloak and PostgREST.
- Tenant-scoped reconciliation for external action attempts without a confirmed result.
- A populated runtime migration check, a logical restore drill, and a reusable
  configured-target read-only release canary.

### Changed

- Gateway and runtime signing keys expire at their configured maximum cache age.
- Runtime job access and idempotent replay bind the effective customer grant.
  The production reference connector requires a fixed tenant/customer partition.
- Approval-gated actions dispatch individually and persist receipts before the
  job advances. Recovery honors durable results at the attempt limit. An
  unconfirmed action that requires reconciliation stops the job.
- The runtime saves the original scope grant at admission and enforces it
  alongside current scope and approval rules at dispatch.

### Fixed

- A rejected audit row no longer discards the other valid rows in its batch
  when the writer can isolate the bad row within its insert limit.
- A legacy transient approval receipt keeps an unsafe-to-repeat action in
  reconciliation instead of dispatching it again.
- The reference connector completes empty and single-page list and search results.
- Replayed job submissions emit admission evidence and counters only on the
  original creation. Retention preserves unresolved approval consumptions.

## [0.2.1] - 2026-12-02

### Added

- **Lease renewal.** Workers renew their claim while a connector executes; the
  default lease is 60 seconds, the sweep interval is configurable, and crash
  recovery is no longer tied to the job timeout. The chaos suite includes a job
  that runs longer than its lease and asserts one effect.
- **Connector credential provider seam.** Connectors resolve credentials per job
  through `CredentialProvider`; the reference connector uses a redacted static
  development token. Expired, revoked, unavailable, and invalid credentials are
  tested, and ADR 0013 records the audience/egress-proxy contract.
- **Runtime deployment policy.** The runtime has its own NetworkPolicy and HPA/PDB.
  The gateway egress policy permits the runtime listener when `/agent` is enabled.
- **Approval export cursor.** `after`/`after_id` walks the history forward without
  dropping rows that share a timestamp.
- **Versioned ledger hash.** New ledger rows use hash material version 2, which
  includes the run principal; earlier rows verify under version 1.
- **Single-flight token exchange.** Concurrent requests for one cache key make one
  authorization-server call, and a throttled AS maps to a retryable outage.
- **Split runtime operations listener.** `RUNTIME_OPS_BIND` serves probes, metrics, and
  the dashboard separately from the job API, so an `/agent` prefix route cannot reach
  them.
- **Legacy verifier upgrade.** A successful API-key login rewrites a pre-v0.2
  unpeppered verifier to the current HMAC-SHA256 derivation.

### Changed

- The reference connector asks the provider on every run instead of holding a
  token at construction.

## [0.2.0] - 2026-12-02

### Changed

- The project is presented as **Railgate**: the governed gateway and durable
  agent runtime are one product, while `api-gateway` and `api-runtime` remain
  the binary and package names.

### Added

- **A development-only mock IdP.** `just mock-idp` serves discovery, a JWKS, a
  local user token, and RFC 8693 exchange; the exchanged token keeps the user as
  `sub`, sets `act.sub=api-runtime`, and carries tenant/customer/parent claims.
  It is a feature-gated binary with a fixed public fixture key, loopback-only by
  default, and refuses to start with `APP_ENV=production`. The runtime tests now
  run with `--all-features` so the mock's token tests are part of the gate.
  Empty identifiers, control characters, invalid issuers, and missing fixture
  keys are rejected before a token is minted; an HTTP-level test covers the
  form endpoint.
- **The approval lifecycle is complete.** An immutable action intent with a
  versioned canonical payload hash and risk classes; request/item decisions and
  per-attempt consumptions; admission, decision, revocation, expiry, and outcome
  routes; per-action scopes; an append-only lifecycle event table; independent
  approval retention; a bounded export cursor; and a dependency-free dashboard.
  The action id includes the payload hash, so a changed payload is a new action;
  identical action creates are idempotent; the store enforces one decision per
  request, self-approval rejection, tenant/expiry checks, and changed-payload
  denial.
- **The read-only HTTP reference connector.** One configured origin, explicit
  `list`/`search`/`get` tools, GET only, no redirects, streamed response caps, a
  dedicated read-only token, idempotency headers, and a checkpointed cursor.
  Transient 5xx/network failures requeue with jittered backoff; permanent input
  and 4xx failures are terminal.
- **Durable connector checkpoints.** A connector can persist bounded progress and
  be re-invoked under the same claim; a killed worker resumes from the checkpoint
  after lease recovery. The approval/connector checkpoint path is covered by the
  local chaos stack.
- **A local multi-service chaos stack.** Containerised gateway, runtime replicas,
  mock IdP, fault upstream, and Prometheus under an isolated Compose project and
  volume. `scripts/chaos_smoke.py` covers pagination, transient retry,
  permanent failure, oversized responses, self-approval, revocation, write-side
  idempotency across a fleet kill, multi-replica duplicate work, approval expiry,
  job retention, Prometheus scrape/rules, gateway proxy, and checkpoint resume.
- **Action-bound approvals are specified in ADR 0012.** The primitive is an
  immutable action intent with a payload hash and risk class; an approval
  request covers one item (single action) or many (manifest), using the same
  decision, consumption, and evidence rows. Records are append-only, the
  database is the system of record, and the dashboard is a read model:
  [`docs/adr/0012-action-bound-approvals.md`](docs/adr/0012-action-bound-approvals.md).
- **The IdP refresh question is documented.** A provider survey (Keycloak,
  Auth0, Okta, Entra ID, Google, RFC 8693) shows refresh-on-exchange is opt-in,
  provider-specific, or absent, and Entra does not use the RFC 8693 grant at all.
  v1 therefore uses a short-lived runtime-audience token obtained by the caller
  with no refresh (the gateway does not mint job tokens);
  [`docs/idp-token-exchange.md`](docs/idp-token-exchange.md) records the matrix
  and the open decisions for the first connector.
- **CI validates the contracts and runtime down migrations.** A `schemas` job
  checks the evidence JSON Schema, the checked-in example, and both OpenAPI
  documents with real validators; a `runtime-migrations` job applies every
  runtime migration, reverses it in a throwaway schema, and re-applies it. The
  workflow also runs `actionlint` and has read-only repository permissions.
  Locally: `just schema-check`, `just test-migrations-runtime`, `just check-all`.

- **The agent runtime boundary is specified as a contract.** ADR 0008 fixes the
  split: the gateway admits and grants, the runtime executes and proves, and the
  data layer enforces record authorization. `schemas/job-api.v1.yaml` is the
  language-neutral job API; it reuses the existing evidence envelope and
  `outcome` vocabulary. No service code changes.
- **The runtime validates JWKS access tokens.** Signature, issuer, audience,
  `exp`/`nbf`, clock-skew leeway, configurable tenant/customer/parent claim
  mapping, and a cached JWKS with one refresh on an unknown `kid`. A missing
  issuer or JWKS URL is a startup error.

- **Runtime trace spans and worker supervision.** The worker creates a
  `runtime.job` span parented to the admission trace (exported over OTLP when
  configured), supervisors restart a worker that exits unexpectedly, and
  `/ready` fails when the worker heartbeat is stale.

- **The runtime is scaffolded as an independent `api-runtime` workspace.** A
  Postgres state machine with one transition table, a `JobStore` seam (Postgres
  and in-memory), a `TokenValidator` seam, a `Connector` seam, a worker loop,
  the job API, and an evidence builder. It has its own database and migrations
  under `runtime/`; the gateway never shares them. See ADRs 0010 and 0011.
  Token validation landed with JWKS in this release; before it, the placeholder
  rejected every token with `503` rather than trusting a header.

### Changed

- **Runtime claims are leases.** A worker claims a job under a lease; an
  abandoned lease returns the job to the queue instead of leaving it `running`
  forever. Lease renewal (0.2.1) later let the execution timeout exceed the
  lease.

- **The gateway and runtime are independent Cargo workspaces.** The root
  workspace is the gateway; `runtime/` has its own `Cargo.lock` and gate. The
  services no longer share dependency resolution or CI, and `just check` never
  builds the runtime. See ADR 0011.

- **Run principals are namespaced.** OAuth callers use `oauth:<sub>` and API
  keys use `key:<client_id>`, so the two auth methods cannot share a run and no
  real principal can collide with the pre-migration `legacy` sentinel.

- **Call-ledger runs are scoped by principal.** The key is now
  `(tenant_id, principal, run_id)`, not `(tenant_id, run_id)`, so two users in
  one tenant can no longer share a run id, its budget, or its chain. The
  principal is the OAuth subject, or the client id for an API key. `RunKey` is
  the only run handle. Pre-migration rows are grouped under `legacy`. The
  admin ledger endpoint and CLI now require a principal. See ADR 0009.

- **The data-audit write and read models share one field definition.** A
  `DataAuditEvent` is the event; `DataAuditEntry` adds the durable row id. Status and
  latency are explicit `Option`s because old rows can lack them. No migration or
  envelope change.

### Fixed

- **Adversarial review hardening.** Gateway: one shutdown deadline covers every
  drain phase; the circuit breaker observes response bodies and evicts LRU; run
  principals key off the auth method; admission evidence carries route/method/
  tool/status; audit and ledger failures have counters and alerts; the audit
  batch cap matches its bind count; control characters in claims are rejected.
  Runtime: JWKS warms at boot and survives an outage; `SIGTERM` and one drain
  budget are honoured; forced refreshes are throttled; evidence is raw stdout
  JSON and cannot be silenced by `RUST_LOG`; cancellation evidence is
  idempotent; empty customer/actor claims are rejected; DB timeouts, idempotency
  and retention indexes, and a container bind address are in place.
- **Temporal practice is unified.** Retention compares database-owned
  `updated_at` to the database clock (the gateway ledger's whole-run prune and
  the runtime's job retention); the runtime lease deadline keeps millisecond
  precision; runtime evidence timestamps are truncated to Postgres's
  microsecond precision; the hung-connector test uses paused time.

- **The call ledger accepts principals up to 512 bytes.** OAuth subjects are
  bounded at 256 bytes and API-key client ids at 128, so the old 128-byte cap
  truncated the namespaced principal. The column now uses `octet_length`
  (bytes), with room for the `oauth:`/`key:` prefix, and a regression test.

- **The runtime Postgres store test claims a job before succeeding.** It had
  transitioned `queued -> succeeded`, which the state machine correctly rejects;
  the fast local gate skips the DB test, so only the separate runtime database
  run exposed it.

### Security

- **An admin token belongs to exactly one identity.** Two `ADMIN_TOKENS` entries that
  share a token, or a legacy `ADMIN_TOKEN` that duplicates a named one, now fail
  configuration validation instead of resolving to whichever account happened to be
  parsed last and its scopes. A named token that still grants `*` produces a startup
  advisory so a full-admin operator token is visible.
- **Account suspension applies to OAuth, not only API keys.** `tenant suspend` and
  `client suspend` now reject OAuth callers whose tenant/client row is suspended. The
  status is read through the cached credential store and invalidated over the existing
  revocation channel, so the request path stays in memory after the first lookup.
- **A body on a non-POST method cannot bypass an MCP tool policy.** On an enforcing route
  the gateway now buffers any non-POST body and refuses it, instead of trusting
  `Content-Length`/`Transfer-Encoding` and forwarding an HTTP/2 DATA-frame body unparsed.
- **Admin write bodies reject unknown fields, and an upstream PUT preserves omitted
  security fields.** A typo is a 400 rather than a silently ignored policy or scope.
  `PUT /v1/upstreams/{id}` keeps the stored `timeout_ms`, `audience`, and
  `exchange_scope` when they are omitted; `null` clears the audience/scope. Previously a
  base-URL-only update disabled token exchange and reset a long timeout to 10 s.
- **Filtered and merged responses are no longer shared-cacheable.** A per-caller
  `tools/list` or partially denied batch is sent with `Cache-Control: private, no-store`,
  `Vary: Authorization`, and without the upstream's `ETag`/`Last-Modified`/`Content-MD5`.
- **A caller-supplied `traceparent` is honoured only from a trusted proxy**, matching the
  rule the outbound proxy already applied to trace headers.
- **A suspended client binds for OAuth tokens from every tenant.** `clients.id` is global;
  the status lookup no longer pairs it to the token's tenant, which silently missed every
  tenant except the one that registered the client.
- **Account create and delete invalidate the status cache and notify other replicas.** A
  recreated id no longer inherits a cached suspension, and a deleted id no longer keeps
  one. Deleting an OAuth-only tenant is still not a suspension; use `tenant suspend`.

### Fixed

- **The hot data-audit fields are first-class columns.** `run_id`, `sequence_rule`,
  `trace_id`, and `span_id` moved out of the `detail` JSONB into nullable columns with
  checks and partial indexes. Existing rows are backfilled from `detail` in the same
  migration; the evidence envelope is unchanged and still exposes them at the top level.
- **Control-plane strings and arrays are bounded before compilation.** Route prefixes,
  rewrites, methods, scopes, upstream base URLs, exchange scopes, audiences, and entity
  ids have shared limits in the admin write path and the compiler, with matching
  `NOT VALID` database constraints — including a 1 MiB tool-policy ceiling — so a
  SQL-written row cannot become an unbounded allocation on the next reload.
- **An upstream base URL cannot carry a query or a fragment.** `upstream_url` builds the
  target by concatenating the base and the request path; a query or fragment in the base
  swallowed the request path (all traffic reached the base path). Both the admin write
  path and the compiler now reject it.
- **A partially denied batch forwards the allowed calls byte-for-byte.** Removing denied
  calls by round-tripping through `serde_json::Value` could turn a large integer or a
  high-precision decimal into an `f64`, so the upstream executed different arguments than
  the caller sent. Kept messages, upstream responses merged with local denials, and a
  filtered `tools/list` catalogue now keep their raw JSON, so numeric schema bounds are
  not rewritten either.
- **A batch denial answers every request id.** An allowlist or argument rejection used to
  execute none of the batch's calls but return an error for only the one that tripped the
  policy; clients waited forever for the rest. Every id in the rejected batch now gets a
  response.
- **The data-plane audit is recorded when the response body completes.** A stream that
  fails after its headers is now a `deny` with `stream_error` in the detail and a full
  latency, instead of an allowed `200`.
- **A rolling deploy no longer produces a false audit-chain break.** A pre-marker replica's
  valid, hashed row is verified as a legacy row; the writer links to the last row with a
  hash, not the last row with the marker. A row with no hash after the chain starts is
  still a break.
- **Writers for one run are serialized in-process.** A burst of parallel calls with the
  same `x-run-id` queues on a bounded per-run lock instead of exhausting the eight
  optimistic attempts and being denied as `ledger_write_failed`. The database CAS remains
  the cross-replica boundary.
- **A stale JWKS is served while a single background refresh runs.** A JWKS latency event
  no longer blocks every OAuth request behind the refresh mutex for the fetch timeout.
- **Retry budgets are per upstream.** One failing upstream can no longer spend the tokens
  that would have retried a transient failure on a healthy one.
- **Route resolution is indexed by path segment and upstream clients survive a table
  swap.** Both remove cliffs that scaled with route count and reload frequency.
- **`/ready` does not queue behind a hung database ping, and rate-limit eviction drops the
  least recently used bucket** instead of an arbitrary key.
- **`expires_in_days` is bounded to 1–3650** so a hostile expiry cannot panic the admin
  handler, and entity ids are bounded to 128 characters without control characters.
- **`admin ledger verify --tenant` pages run ids** instead of loading every run into
  memory, and `run_state.updated_at` is indexed for retention.
- **A partially denied batch that the upstream answers with non-JSON or a non-2xx status
  gets a local JSON-RPC response for every id** instead of a 502 after the forwarded calls
  may have executed. The forwarded ids carry an explicit "may have executed" error.
- **A denied JSON-RPC notification gets no response** (204), as the protocol requires.
- **The per-run ledger lock registry evicts idle entries before resetting** at its cap,
  so a hot run is not split across two mutex groups.

### Added

- **Cross-service observability and evidence contract.** The gateway, an agent runtime,
  and detached workers share request/job/trace identifiers, a versioned evidence
  envelope, and a rule that sampled traces are not audit. `api-gateway admin audit data
  --format evidence` exports gateway rows in the envelope; the JSON Schema and a joined
  gateway/runtime example are checked by tests. See `docs/observability-evidence.md`.
- **`just check` requires the database tests.** The gate now runs `just test-db`, which
  loads `.env` and fails when `DATABASE_URL` is missing or unreachable, instead of
  silently passing with every Postgres test skipped. `just test` remains the unit-only
  path.
- **Tenant and client lifecycle endpoints.** `GET /v1/tenants`, `GET /v1/tenants/{id}`,
  `GET /v1/clients`, `GET /v1/clients/{id}`, and `PATCH` with
  `{"status":"active"|"suspended"}`. The CLI gained `tenant list|suspend|activate` and
  `client list|suspend|activate`. Account reads require the new `accounts:read` scope;
  status changes require `tenants:write` and are audited.
- **Durable control-plane audit for credential mutations.** Key issue, rotate, revoke,
  and development seed write an `audit_outbox` row in the credential transaction. A
  background writer drains it into the hash chain, and the CLI drains it before exit, so
  a crash cannot leave an active credential with no audit event.
- **Pepper rotation without a key reissue.** `AUTH_PREVIOUS_PEPPERS` keeps keys derived
  with the previous pepper verifiable until those keys are reissued; new keys use the
  current pepper.
- **Explicit replica budget division.** `RATE_LIMIT_REPLICAS` divides the in-process rate
  limits so a static single-org fleet can keep its cluster-wide promise approximately
  true. It is documented as a bridge, not a shared limiter.
- **Production logging and tracing controls.** `LOG_FORMAT=json`,
  `OTEL_TRACES_SAMPLER`, and `OTEL_TRACES_SAMPLER_ARG`. The OTLP provider now applies the
  configured sampler instead of always-on.
- **Readiness covers the OAuth key set.** An OAuth-configured replica with no cached JWKS
  is no longer ready, because every bearer JWT would fail closed. Set
  `OAUTH_JWKS_REQUIRED_FOR_READINESS=false` when API-key traffic must survive an IdP
  outage.
- **Per-account cache invalidation.** A tenant/client status change names the affected
  account on the revocation channel and drops only that account's cached credentials, not
  every tenant's. The wildcard remains only as the oversized-id fallback.
- **Audit outbox retry and dead-lettering.** A row that fails five times stops blocking
  later rows, records `attempts` and `last_error`, and raises
  `gateway_audit_outbox_dead_lettered_total`. `gateway_audit_outbox_pending` exposes the
  backlog.

- **Keyset pagination on every control-plane listing.** `GET /v1/keys`, `/v1/upstreams`,
  `/v1/routes`, `/v1/audit`, and `/v1/data-audit` take `limit` (default 100, max 1000) and
  an opaque `cursor`, and return `{"items": [...], "next_cursor": "..."}`. Cursors name
  the last row returned, so inserts and deletes between pages cannot shift the boundary or
  duplicate a row; listings sort on immutable columns (`id`, `created_at`,
  `occurred_at`), so editing a route's path prefix cannot move it between pages. A
  malformed cursor or out-of-range limit is a 400, never a silent
  clamp, and an unknown query parameter is a 400 rather than silently ignored. The CLI
  gained `admin upstream list` and `--limit`/`--cursor` on the listing commands. Breaking: the five listing responses are now envelopes, and the data audit
  endpoint's `before_id` parameter is replaced by `cursor`.

- **Local cluster harness and experiments.** `deploy/local` runs three replicas behind
  Traefik with Toxiproxy for fault injection, and four scripts measure the behaviours the
  documentation asserts: per-replica limits (15/24 round-robin against 5/24 sticky), a
  replica leaving under load, revocation propagation (12 ms against a 300 s cache), and a
  slow upstream tripping the circuit breaker.
- **`api-gateway prestop`.** A `preStop` hook for Kubernetes: the endpoint has to leave
  rotation before the drain starts, which the experiment showed is not optional.

### Changed

- **The call-ledger sequence policy is smaller before its first release.** The no-op
  `window` field and the separate `max_units` cap are gone: the run is the only scope,
  and units are calls, so `max_calls` is the single limit. Existing route policies are
  folded to the effective `min(max_calls, max_units)` by migration `20261130130000`;
  ledger rows written with `rule=max_units` remain readable.
  The never-emitted `sequence_approval_required` rule was removed. Breaking for a client
  that still sends `window` or `max_units` in a route PUT.
- **Production fails closed at more edges.** `METRICS_TOKEN` is required in production and
  must be at least 32 characters, admin tokens must be at least 32 characters there, a
  wildcard/public `ADMIN_BIND` is
  refused unless `ADMIN_ALLOW_PUBLIC_BIND=true`, and `UPSTREAM_REQUIRE_HTTPS` defaults to
  true in production. The control plane has a per-source-IP request ceiling. Breaking for
  a production deployment that relied on an unauthenticated `/metrics`, a short admin
  token, or a wildcard bind without the explicit opt-in. Also breaking for an existing
  `http://` upstream row: re-register it as HTTPS, or set `UPSTREAM_REQUIRE_HTTPS=false`
  before the upgrade, or the route table will fail to compile.

- **Immediate account suspension requires a fully upgraded fleet.** Tenant/client status
  changes publish a `tenant:`/`client:` cache invalidation that only this version
  understands. During a rolling upgrade, older replicas treat it as an unknown key id and
  keep their cached status until `AUTH_CACHE_TTL_SECS`; finish the rollout before relying
  on immediate suspension across every replica.
- **Panics and browser methods follow the same contract as other responses.** The panic
  guard now returns the JSON error envelope with the request id, and CORS preflight
  advertises `HEAD`, `PUT`, and `PATCH` in addition to the methods it already allowed.
- **Route prefixes use the same unsafe-path rules as requests.** A prefix containing a
  matrix parameter, backslash, or dot segment is rejected at write time instead of
  becoming unreachable configuration.
- **Rate-limit headers report the configured cluster budget.** With
  `RATE_LIMIT_REPLICAS > 1`, `RateLimit-Limit` and the 429 body keep the configured value
  while the local bucket is that replica's share.

### Fixed

- **The data-audit batch ceiling respects PostgreSQL's bind limit.** The maximum is now
  4,000 events (14 parameters each), below the 65,535-parameter ceiling; the previous
  5,000 maximum would fail every batch above roughly 4,681.
- **Data-audit retention is actually serialized and batched.** It now takes an advisory
  lock and deletes in bounded batches, matching the comment that previously described a
  lock the code did not take.

- **A paginated listing no longer stops on an empty id, and a cursor names its listing.**
  An entity id may be empty, and the empty id sorts before every other id, so its cursor
  encoded to the empty string — which the next request read as "first page", either
  repeating the row or ending the listing early. Cursors now lead with the listing name
  (`routes.`, `keys.`, ...): that keeps the empty id's cursor nonempty, and it makes a
  cursor from another listing a 400 instead of a boundary this listing never produced —
  keys, audit, and data-audit page over the same shape, so arity alone could not tell them
  apart. A blank `cursor=` is a 400 rather than a silent restart. Breaking: cursors issued
  by a previous build are rejected, so a client mid-pagination restarts at page 1.
- **Blank entity ids are refused at the write boundary.** A route, upstream, tenant, or
  client id is a key and a URL segment; the admin service now rejects a blank one (400)
  instead of storing a row no adapter can address, and the OpenAPI schema says so. The
  check runs before any database work. Rows written before it stay listable, which is why
  the cursor above still has to carry the empty id. A `NOT VALID` check on `routes`,
  `upstreams`, `tenants`, and `clients` holds the same line against writers that bypass the
  service, without rewriting or deleting rows stored earlier.
- **A request deadline now charges the circuit breaker.** The timeout wrapped the proxied
  call, so the call never returned and the breaker never saw a failure — it protected
  against fast failures but not slow ones.
- **Clearing a row's chain marker is detected.** An unchained row after the chain has
  started is a break, not a gap: otherwise clearing `chained` on a suffix would present an
  edited log as intact. The cost is stated: a mixed-version rollout produces a break until
  every replica runs this version, so verify after the upgrade rather than during it.
- **A rejected route table is not hidden by the staleness window.** Compile failures now
  set a separate readiness signal, so a bad configuration is reported immediately instead
  of waiting out `AUTH_CACHE_TTL_SECS`; only an unreachable database is tolerated.
- **An oversized schema is skipped, not truncated.** A tool with more than 64 required
  fields, or a field name over 128 bytes, gets no gateway-side validation at all rather
  than partial validation that would accept calls missing a required field.
- **Pruning is a prefix under the chain lock.** Retention now deletes a contiguous id
  prefix while holding the same advisory lock as inserts, so a clock jump cannot remove a
  middle row and turn retention into an apparent break.
- **Readiness pings are bounded.** A hung database reports an unready probe instead of
  holding the check open past the probe timeout.
- **CORS allows and exposes `X-Run-Id`**, so a browser client can send it and read the echo.
- **The local MCP recipes relax egress explicitly.** `just mcp-stub`, `just mcp-route` and
  `scripts/bench.sh` set `UPSTREAM_EGRESS=allow-all` for their loopback upstreams, which
  the new default would otherwise refuse.
- **The audit chain no longer trusts a missing hash.** A row is chained because
  `audit_events.chained` says so, not because its hash happens to be present. Blanking
  `row_hash` on a chained row is a break; a row written before the chain, or by a replica
  that had not been upgraded, is a counted gap and does not invalidate the rows around it.
  New rows link to the last chained row, so an un-upgraded writer cannot restart the chain
  at genesis.
- **Verification starts where the chain starts.** Retention deletes the oldest rows, so the
  walk begins at the oldest surviving chained row instead of requiring genesis; `admin
  audit verify` names that row, and exits non-zero when there are unhashed rows but nothing
  chained to prove.
- **Readiness no longer drains the fleet before the cache does.** The route-table staleness
  window is now at least the credential-cache lifetime; previously it was 11 s against a
  30 s cache, so a database outage took every replica out of rotation long before the
  mechanism built to survive one was exhausted.
- **The admin write path applies the egress policy.** An upstream literal the compiler
  would reject is refused when it is stored, instead of being accepted and then failing
  every route reload. Upgrade note: a literal loopback upstream now fails to compile under
  the default `deny-link-local`; set `UPSTREAM_EGRESS=allow-all` for sidecar or local-stub
  deployments.
- **A wildcard tool grant no longer mints metric series.** When a role grants `"*"` every
  tool name is caller-chosen, so `gateway_mcp_tool_calls_total` labels it `unlisted` and the
  per-tool quota shares one bucket instead of one per invented name.
- **An upstream cannot choose the `X-Run-Id` echo.** It is a gateway-owned response header,
  and a duplicate request header is refused rather than first-wins.
- **Egress covers more than the two obvious metadata addresses.** Alibaba Cloud
  (`100.100.100.200`) and Oracle Cloud (`192.0.0.192`) metadata endpoints are blocked under
  the default policy, and IPv4-compatible IPv6 (`::a.b.c.d`) is judged as the address it
  embeds without mistaking `::1` for `0.0.0.1`.
- **A learned schema cannot retain unbounded memory.** `required` is capped at 64 fields of
  128 bytes, because the shape lives for the cache TTL and an upstream chooses its size.
- **`AUDIT_CLAIMS` accepts namespaced names.** Up to 64 characters of letters, digits and
  `_ - . : /`, so a URL-shaped Keycloak claim can be recorded; whitespace and control
  characters remain refused.
- **The example environment ships the safe egress default.** `.env.example` now sets
  `deny-link-local`; running the MCP stub on host loopback needs an explicit local
  override, and `allow-all` produces a startup advisory in any environment.
- **`tools/list` buffering is bounded and configurable.** Filtering parses the whole
  catalogue into a `serde_json::Value`, which costs several times the raw bytes; the
  hard-coded 4 MiB ceiling could turn one legitimate large catalogue into an
  out-of-memory kill. `MCP_FILTER_MAX_BYTES` (default 1 MiB, 64 KiB–8 MiB) now bounds
  it, and a catalogue over the ceiling is refused with `502` instead of buffered.

### Added

- **Claim attribution and caller correlation.** `AUDIT_CLAIMS` copies named token claims
  (`project_id`, `agent_id`, …) into the data-plane audit's `detail`; only scalars pass,
  control characters and values over 128 bytes are refused rather than truncated, and a
  refused claim increments `gateway_claim_rejected_total`. `GET /v1/data-audit` and
  `admin audit data` return the `detail`, so the attribution is readable. `X-Run-Id` is validated
  (`[A-Za-z0-9._:-]{1,128}`), audited and echoed on the response including errors, so a
  client can join its logs to ours. Neither is used for authorization.
- **Tamper-evident control-plane audit chain.** `audit_events` gains `prev_hash` and
  `row_hash`; appends are serialised by an advisory lock inside the writing transaction,
  so two rows cannot claim the same predecessor. `admin audit verify` walks the chain in
  pages and exits non-zero at the first row that fails, naming it. Rows written before
  the migration are reported as unchained rather than silently rehashed. The data-plane
  audit stays batched and unchained: it is high volume, and it is not the log auditors
  read.
- **Per-upstream bulkhead.** `UPSTREAM_MAX_CONCURRENCY` bounds in-flight requests to one
  upstream per replica, with `UPSTREAM_QUEUE_TIMEOUT_MS` deciding whether to queue or shed.
  The permit is held until the response body finishes, so a long stream counts as the
  concurrency it is, and saturation returns `503` with `Retry-After` plus
  `gateway_upstream_saturated_total`. Off by default: bounds that reject traffic are
  opt-in, unlike the pool bound which only decides what is kept.
- **Egress policy.** `UPSTREAM_EGRESS` decides what an allowlisted upstream hostname may
  resolve to, applied by a filtering DNS resolver so the client connects to exactly the
  addresses that passed: `deny-link-local` (default; blocks loopback, link-local, the IPv4
  and IPv6 metadata endpoints, multicast and unspecified, while allowing VPC addresses),
  `deny-private` (public unicast only), or `allow-all`. Previously the allowlist validated
  a string at compile time and any address the name resolved to was reachable.
- **MCP argument validation.** On a tool-policy route the gateway learns each
  tool's `inputSchema` from `tools/list` and refuses a `tools/call` whose arguments
  are not an object, or that omits an advertised `required` field, with JSON-RPC
  `-32602`. Deliberately not a JSON-Schema engine: unsupported keywords mean "no
  opinion" and an unlearned tool fails open. `MCP_TOOL_SCHEMA_TTL_SECS` (default
  `300`, `0` disables).
- **Per-tool quota and counters.** `RATE_LIMIT_TOOL_PER_MINUTE` adds a bucket keyed
  by tenant and tool; `gateway_mcp_tool_calls_total` counts by tenant, tool and
  decision. Denied tool names collapse to `unlisted` so a caller cannot create
  metric series by inventing names.
- **Bound on idle upstream connections.** `UPSTREAM_POOL_MAX_IDLE_PER_HOST`
  (default `64`, valid `1..=1024`). Previously unbounded, so each replica could
  retain as many idle sockets per upstream as its peak concurrency produced.
- **Trace context reaches upstreams.** The gateway injects `traceparent` on
  proxied requests, and drops caller-supplied `traceparent`, `tracestate` and
  `baggage` so a client cannot claim parentage for spans it did not create.
- **OAuth 2.1 resource server.** JWKS cache with cooldown and outage handling, JWT
  validation (issuer, audience, expiry, `nbf`, algorithm allow-list, ID-token
  rejection), RFC 9728 protected-resource metadata, and MCP-shaped `401`/`403`
  challenges. Delegates token issuance to the customer's IdP.
- **Per-user principal.** One identity type for API keys and OAuth, with subject,
  assistant client, scopes, roles/groups, token id, and the inbound token for
  exchange. Per-user rate limits are keyed `tenant:subject`.
- **MCP tool policy.** Role-based `tools/call` allow-lists, JSON-RPC denials,
  filtered `tools/list`/`server/discover` responses, and a typed `tool_policy` on
  each route.
- **RFC 8693 token exchange.** Routes can declare an upstream audience; the gateway
  mints a short-lived upstream token and never forwards the inbound token to another
  audience. Exchanged tokens are cached per `(subject, audience, scope)`. Supports
  HTTP Basic and `client_secret_post`; opaque-token introspection is rejected at
  boot rather than silently accepted.
- **Per-call data audit.** Bounded queue, batched inserts, explicit drop and write
  failure metrics, separate retention, and a control-plane reader
  (`GET /v1/data-audit`, `admin audit data`).
- **Tenant-bound routes.** Optional `routes.tenant_id`; a tenant route is invisible
  to other tenants and does not fall through to a shorter prefix.
- **Per-route timing.** `request_timeout_ms` and `max_response_bytes` with
  `MAX_REQUEST_TIMEOUT_SECS` as the hard cap.
- **CORS and `Origin` validation.** Exact origins only, preflight before auth,
  unlisted origins refused.
- **Control-plane fields.** Upstream `audience`/`exchange_scope`; route
  `tenant_id`/`tool_policy`/`request_timeout_ms`/`max_response_bytes`; CLI and
  OpenAPI updated.

### Fixed

- **Readiness no longer drains every replica on a database blip.** The probe now answers
  "can this process still serve?" — a failed ping is tolerated for the credential cache TTL,
  because cached credentials and the in-memory route table keep working while Postgres is
  unreachable. Before, one failed ping removed every replica from rotation at once.
- **`jsonwebtoken` 9 → 12 (CVE-2026-25537).** A malformed `exp` or `nbf` was
  treated as absent, so the check could be skipped. Expiry was a required claim
  here, which closed the dangerous half, but the fix is the upgrade. Enables the
  `rust_crypto` provider; the pure-Rust crypto stack is 30 additional crates and
  replaces the ring-backed path. All OAuth tests, including expired-token,
  wrong-audience and algorithm-confusion cases, pass unchanged.
- **MCP policy bypasses found in review.** A batch `tools/list` is now filtered even
  when the first message is a notification; `server/discover` and JSON-RPC error
  envelopes pass through instead of returning 502; `Mcp-Name` and
  `MCP-Protocol-Version` must agree with the body; duplicate JSON keys and a JSON-RPC
  body on a non-POST method are refused. Filtered lists are `cacheScope: private`
  and lose `ttlMs`.
- **JWKS resilience.** One unsupported key in the issuer's set no longer takes OAuth
  offline; an empty-cache outage respects the refresh cooldown; unknown `kid`s are
  still bounded.
- **Token exchange binding.** The cache key includes tenant and a hash of the inbound
  token, the lifetime is capped, and `issued_token_type` must be an access token.
- **Route writes are partial for security fields.** Omitting `tenant_id`, `scopes`,
  `tool_policy`, or enable flags preserves the stored value; `route list` returns
  scopes.
- **Tenant deletion is `RESTRICT`**, matching clients: a tenant with routes returns
  409 rather than silently deleting them. The runbook documents the forward-only
  rollback check for tenant/tool-policy routes.
- **Audit truthfulness.** Per-call rows are written only after a route resolves;
  status >= 400 defaults to `deny`; `occurred_at` is the call time, not the batch
  insert time; pruning is advisory-locked and batched; shutdown drain uses the
  process budget and reports a timeout.
- **Streaming.** Response bodies have an idle timeout; `max_response_bytes: 0` means
  unlimited; filtered policy responses are capped by `MCP_FILTER_MAX_BYTES`.
- **Demo stub binding.** `examples/mcp_stub.rs` now honors `MCP_STUB_HOST` (default
  loopback). It previously bound `127.0.0.1` unconditionally, so the gateway container
  could not reach it in the compose demo.
- **CORS.** `Mcp-Name` is allowed on preflight; upstream `Access-Control-*` headers
  are stripped so the gateway owns the policy.
- **Token and cache hardening.** Bearer/key-id length caps, local-only revocation
  tombstones with a generation check, OAuth/JWKS/cache TTL bounds, and a boot error
  when OAuth companions are set without `OAUTH_ISSUER`.
- `TRUSTED_PROXIES` was parsed and then discarded for the data plane: `serve.rs`
  installed an empty trust list into `AppState`, so behind an edge proxy every caller
  was resolved as the proxy's address. That collapsed per-IP rate limiting into one
  shared bucket and made the audit source address useless. The parsed list is now
  shared by both listeners, and a regression test asserts the forwarded client
  address reaches the upstream.

### Changed

- The 15 s request timeout is now the default route deadline, not an absolute
  whole-process deadline; a route may request up to `MAX_REQUEST_TIMEOUT_SECS`
  (300 s). The previous 408 behaviour remains the default for routes that do not
  override it.
- `AdminService` takes the maximum request deadline and whether token exchange is
  configured, so an upstream audience cannot be stored without a way to exchange.

### Documentation

- [`docs/mcp-gateway.md`](docs/mcp-gateway.md): protocol details, implemented
  capabilities, remaining work, deployment, and threat-model additions for
  organization-installed AI connectors.
- [`docs/adr/0002-mcp-resource-server.md`](docs/adr/0002-mcp-resource-server.md):
  the gateway is an MCP-aware OAuth resource server, not an authorization server;
  one organization per deployment for v1.
- Runbook: OAuth revocation, JWKS outage, token-exchange failure, data audit, and
  tool-policy rollback.

## [0.1.0] — 2026-11-12

First tagged build: a working data plane and an audited control plane.

### Data plane

- API-key authentication with HMAC-SHA256 verifiers, a server pepper, constant-time
  comparison, expiry, revocation, and tenant/client suspension.
- Postgres-backed route table compiled into an immutable in-memory snapshot; longest-prefix
  matching on segment boundaries, explicit rewrite, per-route scopes, `405` with `Allow`,
  `HEAD` implied by `GET`.
- Streaming reverse proxy: request and response bodies stream, hop-by-hop and
  `Connection`-named headers are stripped, upstream redirects are never followed, and the
  path that is authorized is the path that is forwarded.
- Per-IP and per-tenant token-bucket rate limits with `RateLimit-*` and `Retry-After`.
- Per-upstream circuit breakers and budgeted, idempotent-only retries with jittered backoff.
- Whole-request deadline, header-read timeout, connection cap, and body limits.

### Control plane

- One `AdminService` with a CLI and an HTTP adapter on a separate, bearer-token listener.
- Named admin tokens with scopes (`tenants`, `keys`, `config`, `audit`).
- Tenant, client, key, upstream, and route lifecycle including deletion, rotation, and
  enable/disable.
- Append-only audit log with actor, action, subject, source IP, and request id; retention
  is configurable.

### Operations

- Prometheus metrics, OpenTelemetry traces, structured logs, and a boot summary with
  advisories for risky configuration.
- Split liveness/readiness with a cached database probe and route-table staleness detection.
- Graceful drain on `SIGTERM`, per connection, with a configurable budget.
- Distroless image, compose stack, Kubernetes manifests, and a Caddy edge-TLS example.
- Cross-replica revocation over Postgres `LISTEN/NOTIFY`.

### Known limitations

- Rate limits, retry budgets, and breakers are per replica; the cluster limit is N ×.
- TLS terminates at the edge rather than in the gateway.
- Unknown-length request bodies are buffered up to the limit.
- Not security-audited. Review `docs/threat-model.md` before production traffic.
