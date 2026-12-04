# Telemetry and lifecycles

This is the cross-service map: identity, event and metric vocabulary, process and
job lifecycles, and where each piece of state is owned. The shared contract is
[`schemas/`](../schemas); the implementations are service-local, and there is no
shared Rust crate between the gateway and the runtime.

Read this with [observability-evidence.md](observability-evidence.md) (the
envelope contract) and [ADR 0008](adr/0008-agent-runtime-boundary.md) (the
boundary).

## Identity and join keys

| Term | Producer | Meaning |
|---|---|---|
| `request_id` | Gateway | One HTTP request; the parent of a detached job |
| `run_id` | Gateway | Caller-chosen ledger run, unique inside `(tenant, principal)` |
| `job_id` | Runtime | Durable job id minted by the runtime |
| `principal` | Gateway ledger | `oauth:<sub>` or `key:<client_id>`; the run namespace |
| `subject` | Evidence / runtime job | The end user (`sub`) the job acts for |
| `actor` | Evidence | The current acting party (`act`) |
| `trace_id` / `span_id` | W3C | Causal join; the runtime continues the gateway trace |

`principal` and `subject` are not interchangeable. The principal names a run
namespace and includes API-key clients; the subject names a user. A run id is
unique only inside `(tenant, principal)`. The runtime's `job_id` is its own
durable identity; it does not reuse the gateway's `run_id`.

## Time and clocks

- **Absolute timestamps are UTC.** Application code uses `time::OffsetDateTime`;
  Postgres uses `timestamptz`. There is no local-time arithmetic.
- **Durations use the monotonic clock.** `std::time::Instant` is for timeouts,
  cache freshness, breakers, rate limits, and request/job latency. A wall-clock
  change must not extend a lease or reset a limiter.
- **Ownership decides the clock.**
  - `created_at`/`updated_at` on database rows are written by the database
    (`now()`); retention for those rows compares against `now()` in SQL. This
    covers the runtime job table and the gateway `run_state`.
  - Approval request and decision timestamps are supplied by the caller and covered
    by the record hash, truncated to microseconds before hashing so the stored row
    verifies. Retention is measured from request `created_at`; approval rows are not
    swept on their own clock and cascade when the parent job is pruned.
  - Gateway data audit uses the application-generated `occurred_at`, and retention for
    those rows compares against the replica clock.
  - Gateway ledger retention uses the database-written `run_state.updated_at` and
    database `now()`, even though the ledger's own `occurred_at` is hashed material.
  - The runtime lease deadline is computed and compared by the store that owns the
    row (`now()` in Postgres), so replica clock skew cannot expire a live lease or
    keep a dead one alive; the fencing token, not the timestamp, decides ownership.
- **Precision is microseconds.** Postgres `timestamptz` stores microseconds; the
  ledger truncates `occurred_at` before hashing, and the runtime truncates
  evidence `occurred_at` before emitting. Nanosecond values would not round-trip
  through the store.
- **Token time has leeway.** OAuth validation uses `OAUTH_CLOCK_SKEW_SECS`
  (default 30, maximum 300) and validates `nbf`.
- **Lease vs timeout.** The worker renews its lease while a connector runs, so
  the lease can be shorter than the job timeout. A live worker keeps the claim; a
  dead worker is recovered when the renewed lease expires and the sweep runs.
  The lease is the crash-recovery upper bound, not the execution bound.
- **Replica skew is a real assumption.** Replicas are expected to be NTP-synced.
  The database clock is authoritative for DB-owned timestamps; the replica clock
  is authoritative for app-generated rows. Do not compare an app-generated
  timestamp to a DB-owned timestamp in a correctness decision.
- **Tests.** Prefer explicit timestamps and `tokio::time::pause`/`advance` for
  timers. Existing gateway tests that use real sleeps for `std::time::Instant`
  state are a slow-test gap, not runtime behavior.

The gateway strips caller-supplied `traceparent`/`tracestate`/`baggage` and
injects its own active context into the upstream request. The runtime parses a
`traceparent` at admission when one is present and persists
`parent_trace_id`/`parent_span_id` and the flags. It creates a `runtime.job` span parented
to that admission context; when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, the span is
exported over OTLP. Evidence keeps the parent `trace_id`/`span_id`, so the admission join
still works when span export is disabled.

## Events and metrics

Event vocabulary and envelope: [observability-evidence.md](observability-evidence.md).
The runtime emits `runtime.job.accepted`, `started`, `succeeded`, `failed`, and
`cancelled`, `runtime.job.retry`, plus the ADR 0012 approval family (`approval_requested`,
`approval_granted`, `approval_denied`, `approval_consumed`, `approval_revoked`,
`approval_expired`, `approval_outcome`), plus `runtime.job.progress` for connector
checkpoints.

Metric names live in one module per service:

- Gateway: [`src/metric_names.rs`](../src/metric_names.rs), prefix `gateway_`.
- Runtime: [`runtime/src/metric_names.rs`](../runtime/src/metric_names.rs), prefix `runtime_`.

Neither service uses a metric-name literal outside its module. The gateway
scrapes `/metrics` with a token; the runtime's `/metrics` is unauthenticated and
must be exposed only on the monitoring network or behind a policy.

Job retry counter (`runtime_jobs_retried_total`) is incremented when a transient
connector failure requeues a job. Approval counters (`runtime_approvals_{requested,granted,denied,consumed,revoked,expired}_total`,
`runtime_approval_outcomes_total{outcome}`, and
`runtime_approval_item_decisions_total{decision}`) live in
`runtime/src/metric_names.rs` and are incremented by admission, decisions, per-item
decisions, consumption, revocation, expiry, and outcomes.

## Lifecycles

### Gateway request

```text
request id → CORS/Origin → metrics → trace → panic guard → deadline → body limit
→ IP limit → authenticate → tenant limit → user limit → resolve route
→ authorize scopes → MCP policy → sequence/ledger → upstream auth → bulkhead
→ breakers → proxy → audit at body completion
```

The order is a contract in [`src/app.rs`](../src/app.rs); authentication runs
before route resolution so an unauthenticated caller cannot probe prefixes. The
caller identity comes from `ConnectInfo`, not forwarding headers.

### Gateway state

- Route table: compiled to memory per replica; swapped on a version bump.
- Credential cache: per replica; invalidated over `pg_notify`.
- JWKS and token-exchange caches: per replica, short-lived.
- Rate limits, retry budgets, breakers, bulkheads: per replica by design.
- Control-plane audit: append-only hash chain in Postgres, fed by a durable
  outbox in the same transaction as the mutation.
- Data-plane audit: bounded per-replica queue, batched, may drop with a metric.
- Call ledger: shared Postgres, synchronous, fail-closed, whole-run retention.

### Runtime job

```text
queued ──claim──► running ──terminal──► succeeded | failed | cancelled
   ▲                 │
   └──lease expiry───┘   (retry; attempts++ on the next claim)
```

`expired` is a reserved state for a queue-age policy; v1 does not emit it.
`awaiting_approval` is in the transition table; the decision API moves it to queued and
denial to failed. The worker consumes the approved action before execution.
A claim is a lease: `claimed_by`, `lease_expires_at`, an `attempts` counter, and a
`lease_id` fencing token. The worker renews the lease during execution, so a long
job stays claimed while a live worker is working; a hung connector is bounded by
the job timeout. A worker that resumes after its lease lapsed gets `LeaseLost` and
cannot overwrite the live attempt. A job above `RUNTIME_MAX_ATTEMPTS` fails instead of retrying forever.

A supervisor restarts a worker that exits without a shutdown; connector panics
are caught per job, so the worker normally survives. The worker touches a
heartbeat each iteration, and `/ready` fails when the heartbeat is older than
`RUNTIME_WORKER_STALE_MS` (validated above the job timeout). Readiness also
fails until the JWKS cache has loaded a key set, because such a replica cannot
validate any token.

The JWKS cache stays usable through an IdP outage: a stale set is served while
one throttled refresh runs in the background. Token expiry and signature
validation still bound a stale key; only an unknown `kid` waits for a fetch.

### Runtime approvals

Migration `0010_approvals`, the domain/store, and the API implement immutable action
intents, approval requests and items, decisions, and consumptions with append-only
triggers. A configured job type is admitted as `awaiting_approval`; an approver lists the queue,
decides, or revokes; an expiry sweep fails overdue requests; the worker consumes the
exact approved action under its lease before executing and records an append-only
outcome. Approval events are emitted for requested/granted/denied/consumed/revoked/
expired/outcome. `/dashboard` on the operations listener is a thin client over these
JSON endpoints. Per-item
manifest decisions and the connector checkpoint are wired
([ADR 0012](adr/0012-action-bound-approvals.md)).

### Runtime evidence

`accepted` is emitted by the API after the store commits; `started` and the
terminal event are emitted by the worker. The worker's `runtime.job` span is a
child of the admission trace; `runtime.job` spans are exported over OTLP when
configured, while evidence remains a raw JSON line on stdout. `event_id` is a UUID per emission, so
a retry does not reuse an id. `detail` carries identifiers only.

An `Idempotency-Key` replay returns the original job and identifies the replay
in response metadata. It emits no new admission event. The gateway records
the job ID returned by the runtime on a job submission, which the report can
join without an issuer-specific claim. A `DELETE` on a job that is already terminal does not emit a
`cancelled` event or increment the cancellation counter.

### Retention

| Data | Owner | Policy |
|---|---|---|
| Gateway data audit | Gateway | `DATA_AUDIT_RETENTION_DAYS` |
| Gateway call ledger | Gateway | `DATA_AUDIT_RETENTION_DAYS`; whole runs |
| Gateway control audit | Gateway | `AUDIT_RETENTION_DAYS`; append-only chain |
| Runtime jobs | Runtime | `RUNTIME_JOB_RETENTION_DAYS`; `0` keeps forever |
| Runtime approvals | Runtime | `RUNTIME_APPROVAL_RETENTION_DAYS`; then cascade with the parent job |

Gateway ledger retention removes whole runs so a retained chain starts at
`seq = 1`. Runtime retention removes terminal jobs; a reused idempotency key
after retention starts a new job by design.

Approval records (`action_intents`, requests, decisions, consumptions) reference `jobs`
with `ON DELETE CASCADE`, but the parent job is kept until both its own retention window
and `RUNTIME_APPROVAL_RETENTION_DAYS` from the latest approval activity have elapsed. The rows then
disappear with the job. `GET /approvals/export` is the path to a longer append-only
archive.

### Shutdown

- **Gateway:** stop accepting, drain HTTP, drain the audit queue and audit
  outbox within the configured drain budget, then shut telemetry down.
- **Runtime:** `SIGTERM` (or Ctrl-C) stops the HTTP listener; open connections
  drain up to `RUNTIME_SHUTDOWN_DRAIN_MS`, then the watch signal stops
  workers/lease sweep/retention from claiming or starting new work. The process
  waits for in-flight jobs up to the same budget (default 25 s). A job that
  outlives the budget is recovered by its lease; no worker holds a permanent
  claim.

## State ownership summary

| State | Scope | Owner |
|---|---|---|
| Route table | per replica | Gateway |
| Credentials, route rows | shared Postgres | Gateway |
| Data audit | per-replica queue, shared table | Gateway |
| Call ledger / run state | shared Postgres, per run | Gateway |
| Control audit / outbox | shared Postgres | Gateway |
| Runtime jobs | shared runtime Postgres | Runtime |
| Runtime approvals | shared runtime Postgres, immutable | Runtime |
| Runtime leases / attempts | job columns in the runtime DB | Runtime |
| Runtime metrics | per process | Runtime |
| Evidence envelope | language-neutral schema | Both (shared contract) |

## Known gaps

- Runtime evidence is one raw JSON envelope per stdout line, not a tracing
  field and not OTLP, so `RUST_LOG` cannot silence it. Job spans are OTLP when
  `OTEL_EXPORTER_OTLP_ENDPOINT` is set; the example collector still needs a
  filelog receiver for live evidence. Committed job state transitions and
  approvals can be exported from Postgres independently of that collector.
- `runtime.job.progress` is emitted when the connector checkpoints.
- The job state `expired` is reserved; approval expiry emits
  `runtime.job.approval_expired`.
- The runtime validates access tokens against a cached JWKS; issuer, audience,
  leeway, and claim names are configuration. The read-only reference connector is
  enabled by configuration; the egress proxy is not wired.
- Approvals are wired for admission, decision, per-item decision, revocation, expiry,
  outcome, dashboard, retention, and the connector checkpoint. A real write connector
  still needs a deployment scope policy and audit review.
- Contract tests assert required fields; they are not a full JSON Schema
  validator.
