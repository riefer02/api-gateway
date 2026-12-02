# Threat model

Scope: the gateway process, its Postgres database, the identity provider it trusts, the
runtime's separate database and worker role, and the trust boundary between callers and
upstreams. Out of scope: the upstream services themselves and the host OS.

## Runtime trust boundary

The runtime is a second service with its own Postgres database and its own access-token
validation. The gateway's gateway-owned headers are not trusted there, and the runtime
never reads the gateway database. It inherits these risks:

| Risk | Control | Residual |
|---|---|---|
| Forged runtime token | JWKS signature/issuer/audience/expiry, configurable claims, HTTPS JWKS in production | An IdP that mints a shared audience defeats this |
| Cross-tenant job access | Every read/cancel filters on `tenant_id` | Reads are tenant-wide, not subject-wide; any user in the tenant who knows a job id can read or cancel it. One-org deployments accept this; customer-scoped reads need a new dimension |
| Token/key substitution | No forwarded identity is believed; the runtime validates the token itself | `RUNTIME_JWKS_URL` over plaintext HTTP is a deployment error, not blocked outside production |
| Unbounded work | `RUNTIME_*` queue/worker limits, body ceiling, lease + max attempts | No per-tenant job quota yet; the ingress rate limits are the backstop |
| Evidence loss | Raw JSON evidence on stdout, `runtime_evidence_emitted_total`, dead-letter-free job log | stdout is at-most-once; a crash between commit and emit loses an event |
| Approval bypass | Write tools are not shipped; the runtime gates configured job types, binds scopes and payload hashes to each action, records immutable request/item decisions, revocation, and outcome, and the worker consumes the exact payload under its lease before executing. A connector checkpoint parks a running job for a newly planned action | A real write connector still needs the deployment scope policy and audit review (ADR 0012) |

## Trust boundaries

```
 untrusted caller ──▶ [ edge TLS terminator ] ──▶ [ gateway ] ──▶ [ upstream ]
                                                    │
                                                    ├──▶ [ Postgres ]
                                                    └──▶ [ IdP / JWKS ]
 operator ──▶ [ admin CLI / admin listener ] ───────┘
```

- The **caller** controls the request line, headers, and body. Nothing it sends is trusted.
- The **upstream** controls the response, including headers and status.
- The **operator** is trusted, but the admin token is still treated as a secret.
- **Postgres** is trusted; its contents are not exposed to callers.

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| Credential theft from a database dump | Verifiers only, HMAC-SHA256 with a server pepper; the secret is never stored | A pre-upgrade v1 verifier is unpeppered until its next successful use, which rewrites it to v2; a leaked pepper plus a leaked dump is offline-crackable only if the secret is weak; secrets are 256-bit |
| Key guessing | 256-bit secrets, constant-time comparison, rate limits on the auth path | None practical |
| Key id enumeration | Lookup by id then constant-time verify; auth failures are indistinguishable | Timing on the id lookup remains theoretically observable |
| Stolen admin token | Separate listener, named tokens with scopes, per-source-IP request ceiling, production token length floor, wildcard binds refused unless explicitly allowed | No mTLS/OIDC yet; rotate the token; a network policy is still the boundary when the bind is public |
| SSRF through route config | Upstream allowlist enforced at write and compile; redirects disabled; credentials in URLs rejected; production requires HTTPS by default; resolved addresses filtered by `UPSTREAM_EGRESS` at connect time, IP literals at compile time | The default policy blocks loopback, link-local, carrier-grade NAT, and the common cloud metadata endpoints, not every provider's; `allow-all` and `UPSTREAM_REQUIRE_HTTPS=false` are explicit downgrades |
| Path confusion (authorize one path, forward another) | Dot segments, backslashes, and matrix-parameter `;`/`%3b` rejected before matching | Upstreams that double-decode other encodings (e.g. `%252e`) remain out of our control |
| Request smuggling | Hyper rejects ambiguous `Content-Length`/`Transfer-Encoding`; hop-by-hop and `Connection`-named headers stripped | Depends on hyper's parser |
| Upstream session cookies | `Set-Cookie` is stripped from every upstream response, so a cookie-based upstream session does not work through the gateway | Use a token or a per-route escape hatch when an upstream requires cookies |
| Credential leakage to upstreams | `Authorization`, `Cookie`, `Host`, and forwarded headers stripped before forwarding | Upstreams that need caller identity get an exchanged token, never the inbound one |
| Token accepted for another service | JWT validation checks signature, issuer, audience, expiry, and algorithm; ID tokens are rejected | An issuer that mints a shared audience defeats this; configure a unique audience per gateway |
| Token passthrough / confused deputy | The inbound token is never forwarded; RFC 8693 exchange mints a token for the upstream audience; the gateway never issues tokens | Depends on the IdP binding `audience` correctly and on the upstream validating it |
| Tool-policy bypass | `tools/call` is parsed on enforcing routes; `tools/list` is filtered; malformed bodies are refused rather than passed; a body on a non-POST method is refused rather than forwarded unparsed | An upstream that accepts non-JSON-RPC shapes or a route left in `off` mode bypasses tool policy by design. Methods other than `tools/call` (`resources/read`, `prompts/get`, and similar) are outside the tool allow-list and must be authorized by the runtime. |
| Prompt injection through tool output | Tool allow-lists, admission-gated approvals, response caps, and audit | The gateway cannot make an unsafe or over-broad tool safe; record-level authz belongs in the data layer |
| Cross-tenant route access | Optional `routes.tenant_id`; a tenant route is invisible to other tenants and never falls through to a shorter prefix | A shared route with broad scopes is reachable by every tenant by design |
| Browser origin abuse / DNS rebinding | `Origin` is validated against an exact allow-list when CORS is configured; preflight is answered before auth; upstream CORS headers are stripped | With CORS unset, browser clients are not origin-checked; an MCP deployment should configure the allow-list |
| Audit tampering or gaps | Control-plane rows are hash-chained and `admin audit verify` walks the chain; clearing a row's marker and hash, editing it, reordering it, or placing a row outside the chain after it started breaks verification. Credential mutations write their audit intent to `audit_outbox` in the same transaction, so a crash cannot leave an active key with no event. Per-call audit is route-gated with status-derived decisions, a bounded queue and explicit drop/write-failure metrics; identifiers only | The chain is unkeyed and starts at the oldest retained row, so a writer who can recompute the suffix, clear a marker *and* rewrite what follows, or remove the oldest rows is not detected; export to an append-only sink for that threat. Data-plane audit still drops under sustained overload by design. |
| Call-ledger tampering or gaps | Opted-in routes write a synchronous, per-run `call_ledger` row in the same transaction that claims `seq`; writers for one run are serialized in-process and the database CAS remains the cross-replica guard; `admin ledger verify` walks one run or a tenant and names the first break. Editing a row, deleting a middle row, deleting the tail, a `seq` gap, an edit to the derived `run_state` counters, or an edit to `run_tools` membership is detected. A ledger write failure denies the call instead of leaving no evidence. `x-run-id` is namespaced by the authenticated tenant, so a caller cannot read or extend another tenant's chain | The chain is unkeyed and lives in the same database. A writer with database write access can recompute the suffix, and whole-run retention is indistinguishable from deleting a run. `run_tools` is policy state and is not chained, but its membership and first `seq` are checked against the ledger rows. A caller can start a fresh run id to reset a per-run budget; run ids are namespaced by `(tenant, principal)`, and per-tenant and per-user rate limits are the backstop. The ledger has no approval workflow and no external anchor in v1; export it to an append-only sink if the threat includes a database writer. |
| Secret leakage to logs | No secret is logged; upstream errors logged by kind, not `Display`; request ids sanitized; tool arguments are not audited | URL paths and tool arguments may still contain caller-chosen secrets if callers put them there |
| Resource exhaustion | Body limits, whole-request deadline, header-read timeout, connection cap, per-IP and per-tenant rate limits, a single-flight cached readiness probe that never holds its state lock across the ping. The opt-in call ledger adds one synchronous write and a caller-controlled run count | In-process limits are per replica; ledger growth is bounded by tenant/user rate limits and whole-run retention |
| Amplification via retries | Idempotent, body-less retries only, gated by a token-bucket retry budget | Retried requests still reach the upstream twice |
| Spoofed client identity | Forwarding headers are believed only from `TRUSTED_PROXIES`; the chain is walked right to left, skipping trusted hops | A misconfigured trusted CIDR lets a caller spoof its address |
| Tenant isolation failure | Tenant/client status checked per request for API keys and for OAuth (cached, invalidated over the revocation channel); scopes per route | A single cache entry serves one key; no cross-tenant sharing |
| Revocation lag | In-process revoke and account status changes invalidate immediately; cross-process via `pg_notify` names the affected tenant or client (a wildcard is the oversized-id fallback), with `AUTH_CACHE_TTL_SECS` only as the fallback for a disconnected listener | A replica whose listener is down still waits out the TTL |
| Per-user discovery disclosure | A filtered or merged response is marked `Cache-Control: private, no-store`, loses the upstream's validators, and carries `Vary: Authorization` | An intermediary that ignores HTTP caching directives |
| Metrics endpoint disclosure | `METRICS_TOKEN` gates `/metrics` and is required in production | Development deployments may still run with it unset |
| Credential rotation without an outage | New keys use `AUTH_PEPPER`; `AUTH_PREVIOUS_PEPPERS` keeps existing keys verifiable | Remove a previous pepper only after every key issued under it has been reissued or revoked; the cache lifetime is not the migration window |
| Container breakout | Distroless, non-root, no shell, no package manager | Standard container hardening still applies |

## Assumptions

- TLS terminates at a trusted edge (Caddy, nginx, a load balancer). The gateway surfaces
  `X-Forwarded-*` advisories by stripping client-supplied values.
- OAuth is delegated to the customer's identity provider. The gateway validates
  tokens and never issues them.
- The database is on a private network and its credentials are injected from a secret store.
- Operators are identified by named admin tokens; scopes bound what each may do, but all
  scopes are still coarse (`config:write` covers every route and upstream).
- One organization per deployment for v1. Shared deployments need tenant-scoped
  admin roles and audit partitioning before they are supported.

## Open work

- mTLS or OIDC for the admin listener, replacing static tokens.
- Distributed rate limiting so limits hold across replicas. `RATE_LIMIT_REPLICAS` only
  divides a static budget.
- A durable sink for data-plane audit; the in-process queue still drops under sustained
  overload by design.
- TLS verification for the Postgres connection, or a deployment check that requires it.
- Tool-schema pinning and drift alerts; a real write connector and deployment scope
  policy (admission, decisions, per-item decisions, revocation, expiry, outcomes,
  dashboard, retention, and the checkpoint are wired; see ADR 0012).
- Opaque-token introspection, with an explicit outage policy.
- Static upstream credentials, if a customer cannot use token exchange: envelope
  encryption/KMS, rotation, and a documented residual risk. The reference connector's
  read-only static token refuses production unless
  `RUNTIME_CONNECTOR_ALLOW_STATIC_TOKEN=true` explicitly accepts that model.
- Record-level authorization remains in the MCP server or data API; the gateway must
  not become the only authorization layer.
- Audit integrity has a known ceiling. The control-plane chain is unkeyed and anchored at
  the oldest retained row, so it detects edits and reordering but not a writer who
  recomputes the suffix or prunes the head. The per-call data-plane audit is unhashed by
  design and may drop. The call ledger is unkeyed too, and whole-run retention is a
  deliberate way to remove a run, so it detects quiet edits and missing rows but not a
  database writer who recomputes the chain. Ship the audit and the ledger to an
  append-only sink if the threat includes database write access.
- Approval for high-risk tools is enforceable for the admission-gated job shape: the
  runtime gates configured types, records payload-bound decisions, and the worker
  consumes the approved action before executing and supports a connector checkpoint.
  Do not enable write tools until the deployment scope policy and audit review are
  complete.
