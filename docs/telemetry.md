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

The gateway strips caller-supplied `traceparent`/`tracestate`/`baggage` and
injects its own active context into the upstream request. The runtime parses that
`traceparent` at admission and persists `parent_trace_id`/`parent_span_id`.
Runtime evidence uses those as its `trace_id`/`span_id`: it continues the
admission trace rather than starting a new one.

## Events and metrics

Event vocabulary and envelope: [observability-evidence.md](observability-evidence.md).
The runtime emits `runtime.job.accepted`, `started`, `succeeded`, `failed`, and
`cancelled`. `progress` and `approved` are future events.

Metric names live in one module per service:

- Gateway: [`src/metric_names.rs`](../src/metric_names.rs), prefix `gateway_`.
- Runtime: [`runtime/src/metric_names.rs`](../runtime/src/metric_names.rs), prefix `runtime_`.

Neither service uses a metric-name literal outside its module. The gateway
scrapes `/metrics` with a token; the runtime's `/metrics` is an internal scrape
endpoint.

## Lifecycles

### Gateway request

```text
request id → CORS/Origin → metrics → trace → panic guard → deadline → body limit
→ IP limit → authenticate → tenant limit → user limit → resolve route
→ authorize scopes → MCP policy → sequence/ledger → upstream auth → breakers
→ bulkhead → proxy → audit at body completion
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

`expired` is a reserved state for a queue-age policy; v1 does not emit it. A
claim is a lease: `claimed_by`, `lease_expires_at`, an `attempts` counter, and a
`lease_id` fencing token. The execution timeout is validated below the lease, so
a hung connector fails before another worker can claim the job. A worker that
resumes after its lease lapsed gets `LeaseLost` and cannot overwrite the live
attempt. A job above `RUNTIME_MAX_ATTEMPTS` fails instead of retrying forever.

### Runtime evidence

`accepted` is emitted by the API after the store commits; `started` and the
terminal event are emitted by the worker. `event_id` is a UUID per emission, so
a retry does not reuse an id. `detail` carries identifiers only.

An `Idempotency-Key` replay returns the original job and emits another
`accepted` event for the replay request, with a new `event_id`; consumers join
on `job_id`. A `DELETE` on a job that is already terminal does not emit a
`cancelled` event or increment the cancellation counter.

### Retention

| Data | Owner | Policy |
|---|---|---|
| Gateway data audit | Gateway | `AUDIT_RETENTION_DAYS` |
| Gateway call ledger | Gateway | whole-run retention |
| Gateway control audit | Gateway | append-only chain |
| Runtime jobs | Runtime | `RUNTIME_JOB_RETENTION_DAYS`; `0` keeps forever |

Gateway ledger retention removes whole runs so a retained chain starts at
`seq = 1`. Runtime retention removes terminal jobs; a reused idempotency key
after retention starts a new job by design.

### Shutdown

- **Gateway:** stop accepting, drain HTTP, drain the audit queue and audit
  outbox within the configured drain budget, then shut telemetry down.
- **Runtime:** the watch signal stops workers/lease sweep/retention from claiming
  or starting new work. The process waits for in-flight jobs up to
  `RUNTIME_SHUTDOWN_DRAIN_MS` (default 25 s). A job that outlives the budget is
  recovered by its lease; no worker holds a permanent claim.

## State ownership summary

| State | Scope | Owner |
|---|---|---|
| Route table | per replica | Gateway |
| Credentials, route rows | shared Postgres | Gateway |
| Data audit | per-replica queue, shared table | Gateway |
| Call ledger / run state | shared Postgres, per run | Gateway |
| Control audit / outbox | shared Postgres | Gateway |
| Runtime jobs | shared runtime Postgres | Runtime |
| Runtime leases / attempts | job columns in the runtime DB | Runtime |
| Runtime metrics | per process | Runtime |
| Evidence envelope | language-neutral schema | Both (shared contract) |

## Known gaps

- The runtime does not export its own OTLP spans yet; it continues the gateway
  trace. Its evidence is JSON on the `runtime.evidence` tracing target (stdout),
  not OTLP.
- `runtime.job.progress` and `runtime.job.approved` are future events.
- `expired` is reserved and not emitted.
- Token validation is `DenyAll` until JWKS; the connector is unconfigured;
  approvals and the egress proxy are not wired.
- `/ready` checks the store; there is no worker-liveness heartbeat.
- Contract tests assert required fields; they are not a full JSON Schema
  validator.
