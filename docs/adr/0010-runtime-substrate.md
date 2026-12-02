# ADR 0010 — Runtime execution substrate and repository layout

Status: accepted · 2026-12-02 · implements the boundary in
[ADR 0008](0008-agent-runtime-boundary.md); the workspace layout is superseded
by [ADR 0011](0011-independent-cargo-workspaces.md)

## Context

ADR 0008 fixed the boundary: the gateway admits and grants, the runtime
executes and proves, the data layer enforces record authorization. The next
decision is where the runtime lives and what it runs on. The wrong default is a
generic agent framework; the right default is the smallest durable substrate
that can prove the slice.

## Decision

### Layout

The runtime is an independent Rust workspace in the same repository:

```text
api-gateway/
├── src/                    # api-gateway binary, unchanged
├── runtime/                # api-runtime binary, separate deployable
│   ├── migrations/         # runtime database only
│   └── src/
│       ├── api.rs          # job API; also reachable through a configured /agent route
│       ├── auth.rs         # TokenValidator trait + honest placeholders
│       ├── config.rs       # every setting, validated and tested
│       ├── engine.rs       # Connector trait + executor
│       ├── evidence.rs     # the runtime half of the shared envelope
│       ├── domain/job.rs          # Job, NewJob, and the one transition table
│       ├── store/          # JobStore trait, Postgres and in-memory
│       └── worker.rs       # claim, execute, transition
├── schemas/                # language-neutral contract, shared
└── migrations/             # api-gateway database only
```

Two binaries, two databases, and two independent Cargo workspaces
([ADR 0011](0011-independent-cargo-workspaces.md)). The gateway's `src/` does
not move: the change is additive.

### Durable execution

The first slice uses a Postgres-backed state machine, not Temporal or Restate.

- `jobs` is the durable state; `SELECT … FOR UPDATE SKIP LOCKED` is the claim.
- `JobState::can_transition` is the only transition table. Every store calls it
  rather than encoding transitions in SQL, so a second store cannot invent a
  different state machine. `running -> queued` is the lease-expiry retry.
- Transitions use compare-and-swap (`AND state = $current`) so a concurrent
  writer loses rather than overwrites.
- A claim is a lease (`claimed_by`, `lease_expires_at`). `requeue_expired`
  returns abandoned jobs to the queue. The worker renews the lease while a
  connector runs, so the execution timeout may exceed the lease; a crash is
  recovered after lease expiry, and fencing rejects the stale writer.
- Admission is idempotent when the caller supplies `Idempotency-Key`: the same
  key and canonical request hash returns the original job; a different request
  is `409`. The key is scoped to `(tenant, subject)`, not the tenant alone, so
  two users cannot collide. A partial unique index makes the check race-free.
- Admission persists the W3C `traceparent` as `parent_trace_id`/`parent_span_id`;
  evidence emits `trace_id`/`span_id`, so a runtime job joins the gateway span
  that admitted it.

This is the smallest substrate that survives a process restart and is testable
without a new operational dependency. Graduate to a workflow engine when the
slice needs multi-step timers, high fan-out, or cross-service workflows — not
before.

### Seams, not stubs that lie

- `JobStore` has a Postgres implementation and an in-memory implementation;
  API and worker tests use the in-memory one. Production does not.
- `TokenValidator` has a `JwtValidator` (cached JWKS, issuer/audience/exp/nbf,
  clock-skew leeway, configurable claim mapping) and a `StaticValidator` for
  tests. It never trusts a forwarded header.
- `Connector` has an `UnconfiguredConnector` that fails loudly, an
  `EchoConnector` for tests, and the read-only HTTP reference connector. A
  connector that silently "succeeds" is worse than a red job.

### Job API

`POST /jobs`, `GET /jobs/{id}`, `DELETE /jobs/{id}`, and `GET /health`. The
runtime validates the token itself and scopes every read by `tenant_id` and job
subject (approvers may read across the tenant). The API is exposed on the runtime's own
listener and may be proxied by the gateway as a configured `/agent` upstream route; the
gateway does not interpret the state machine or the payload. The wire contract is
[`schemas/job-api.v1.yaml`](../../schemas/job-api.v1.yaml).

## Consequences

- The first slice is one crate, one table, one worker, one connector, and one
  evidence builder. There is no framework to outgrow.
- A job survives a process restart because its state is a row, not a stack.
- The runtime tests do not need the gateway's database. The Postgres store test
  is gated on `RUNTIME_DATABASE_URL`, so the gateway gate never applies runtime
  migrations to the gateway database.
- The cross-service identity, event, metric, and lifecycle map is
  [telemetry.md](../telemetry.md).
- JWKS validation is configuration: a missing issuer or JWKS URL is a startup
  error, not a permissive fallback. The IdP must issue the configured tenant,
  customer, and parent-request claims.

## Non-goals

- A generic agent framework, model router, plugin protocol, or multi-agent
  orchestrator.
- Hand-rolled retries with side effects before idempotency keys exist.
- A write tool before the deployment scope policy and audit review. The approval
  lifecycle, connector checkpoint, per-item decisions, dashboard, and retention have
  landed under ADR 0012.
- A shared database or shared schema with the gateway.
- Multi-tenant admin.

## Revisit when

- The worker needs concurrency beyond one job per process, or timers and
  fan-out that a row state machine makes awkward; then introduce a workflow
  engine behind the same `JobStore`/worker seam.
- IdP revocation semantics need a step-boundary test; the validator checks the
  token at admission, not every worker call.
- The first write tool lands; complete the deployment scope policy and audit review
  before the connector can write.
