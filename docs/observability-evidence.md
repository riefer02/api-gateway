# Observability and evidence contract

This is the cross-service contract for correlating a request, a long-running job, and the
work done inside it. It applies to the gateway, any MCP server or agent runtime behind it,
and any worker that executes detached work. It is deliberately about **identifiers,
propagation, and evidence** — not about which tracing vendor is in use.

The contract has one goal: a reader can answer both questions from durable records.

1. **Admission:** who was allowed to ask for what.
2. **Execution:** what actually ran, on whose behalf, and how it ended.

These are different claims made by different services. No service can prove another
service's work.

## What each layer proves

| Layer | Owner | Proves |
|---|---|---|
| Gateway admission | `api-gateway` | The caller authenticated, the route/tool was allowed or denied, and the request was accepted |
| Job lifecycle | Agent runtime | A job was accepted, started, and reached a terminal state |
| Tool/record access | MCP server or data API | The action was authorized against the user's own identity and this record |
| Cross-service causality | Every service | Which request, job, and parent span produced this event |

Traces explain causality and latency. They are sampled and are not evidence. Audit records
are evidence and are never sampled. The same identifiers must appear in both.

## Identifiers

| Identifier | Minted by | Lifetime | Trust |
|---|---|---|---|
| `request_id` | Gateway | One HTTP request | Opaque; echoed; never caller-authoritative |
| `run_id` | Caller (optional) | Caller-defined, unique inside `(tenant, principal)` | Correlation hint and budget key; never proof of identity |
| `job_id` | Agent runtime | The job's lifetime | Runtime-owned; used for status, cancel, and idempotency |
| `trace_id` / `span_id` | Tracing system (W3C format) | One trace/span | Causal join only; may be sampled out |
| `event_id` | Emitting service (gateway: the data-audit row id) | Permanent | Unique event identity for deduplication |

Rules:

- `event_id` is a per-event evidence identity, not a run or job identity. The gateway
  uses its durable data-audit row id (`data-audit-<id>`) rather than minting a second
  identifier. A runtime uses its own durable event id.
- The gateway mints `request_id` and forwards it upstream. A runtime persists it as
  `parent_request_id` when it accepts a detached job.
- `run_id` is a caller hint. Validate it, namespace it by `(tenant, principal)`, and never
  use it as an authorization key. A caller may start a fresh one.
- The runtime mints `job_id`. Return it to the caller in `Location` or an explicit job
  header, not in `X-Run-Id` on the response: the gateway owns that response header.
- A retry gets a new `request_id`; an idempotent job keeps its `job_id`. Use an
  `Idempotency-Key` at the runtime for duplicate submissions.
- Do not add a gateway-minted "agent run id". The runtime's job identity is the durable
  key; the gateway request identity is the parent.

## Propagation

Use W3C Trace Context (`traceparent`, `tracestate`). Treat `baggage` as optional,
non-authoritative, and bounded; never put secrets in it.

Synchronous hops:

- Extract the incoming context and continue the span.
- Record `request_id`, `tenant_id`, `subject`, current `actor`, `run_id`, and `job_id`
  (when known).
- Forward the context to the next hop.

Asynchronous hops are explicit. A queue message, job row, or worker handoff must carry,
or persist:

```text
parent_request_id
parent_trace_id
parent_span_id
tracestate
tenant_id
subject
actor
run_id
job_id
```

A worker that starts detached work should create a new trace root linked to the parent for
each detached step; continuing one trace across hours and fan-out produces an enormous,
partially sampled trace that looks authoritative but is not. The current runtime continues
the admission trace for its single `runtime.job` span, which has no fan-out; a future
multi-step worker should link a new root per step instead.

Inbound trace headers are trusted only from a trusted proxy. The gateway strips them from
untrusted callers and injects its own context upstream. The runtime currently accepts a
`traceparent` on its own listener without a trusted-proxy check; applying the same rule is
a prerequisite before that listener is exposed beyond the internal network.

## Evidence envelope

Every audit/evidence event uses this shape. Additional fields are allowed only through a
schema version.

```json
{
  "schema_version": 1,
  "event_id": "01J...",
  "occurred_at": "2026-12-01T15:04:05.123456Z",
  "service": {"name": "api-runtime", "version": "0.2.1"},
  "environment": "production",
  "tenant_id": "tenant-a",
  "subject": "user-123",
  "actor": {"sub": "api-runtime", "iss": "https://idp.example"},
  "request_id": "req-...",
  "job_id": "job-...",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "span_id": "00f067aa0ba902b7",
  "event_type": "runtime.job.accepted",
  "decision": null,
  "rule": null,
  "outcome": "accepted",
  "detail": {"customer_id": "customer-a"}
}
```

Constraints:

- `schema_version` is an integer; consumers ignore unknown optional fields within a version.
- `event_id` is unique per producer and is the deduplication key: a UUID/ULID for a
  runtime, `data-audit-<id>` for the gateway.
- `occurred_at` is UTC with at least microsecond precision. Ordering uses sequence numbers
  or the job's append-only log, not cross-host wall clocks.
- `subject` is the end user; `actor` is the current acting party. With RFC 8693 delegation,
  the current `act` claim is the actor; nested actors are history, not authorization input.
  The gateway currently fills `actor.sub` from the authenticated client id; parsing a full
  `act`/`may_act` chain is future work for deployments that use delegated tokens.
- `detail` holds identifiers, decisions, and classifications only. It never holds tokens,
  verifier material, request/response bodies, tool arguments/results, or record contents.
- `trace_id` and `span_id` are W3C hex forms when a trace exists; otherwise omit them.
  They name the admission context an event belongs to. Runtime evidence uses the
  persisted `parent_trace_id`/`parent_span_id`, not the `runtime.job` span: the span is
  OTLP-only, while the evidence join must survive with span export disabled.

Event vocabulary (minimum):

```text
gateway.admission          allow|deny, route, method, tool, rule
runtime.job.accepted       job_id, parent_request_id, trace_id, span_id
runtime.job.started        job_id, trace_id, span_id
runtime.job.succeeded      job_id, outcome
runtime.job.failed         job_id, error code
runtime.job.cancelled      job_id
runtime.job.retry          job_id, error code
runtime.tool.call          tool, decision, outcome          (future)

runtime.job.approval_requested  approval_id, action_id, tool_name, payload_hash
runtime.job.approval_granted    approval_id, action_id, decision, approver
runtime.job.approval_denied     approval_id, action_id, decision, approver
runtime.job.approval_item_granted  approval_id, action_id, decision, approver
runtime.job.approval_item_denied   approval_id, action_id, decision, approver
runtime.job.approval_consumed   approval_id, action_id, attempt
runtime.job.approval_revoked    approval_id, actor
runtime.job.approval_expired    approval_id
runtime.job.approval_outcome    approval_id, action_id, outcome, attempt
```

The approval names come from [ADR 0012](adr/0012-action-bound-approvals.md); the
runtime emits requested/granted/denied/item-granted/item-denied/consumed/revoked/expired/outcome. Approval events carry
`approval_id`, `job_id`, `action_id`, `step_id`, `tool_name`, decision, approver
identity, and `payload_hash` — never the payload.

`runtime.job.progress` is emitted for connector checkpoints; a generic `terminal`
event is not emitted, because the runtime emits the specific terminal event. A future heartbeat event must not replace the
terminal event.

A denial, timeout, cancellation, retry, and a missing heartbeat are events. "No event"
must never be the only evidence that something did not happen.

## Honesty rules

- **Sampling is visible.** Traces carry the sampling decision. Audit is never sampled.
- **Drops are visible.** Collector queue depth, export failures, audit queue drops, and
  backpressure are metrics with alerts. A degraded evidence pipeline is an incident.
- **Coverage is measured.** Every service emits one span per handled request or job step.
  A missing span is a defect, not a silent gap.
- **Producers are attributed.** Each event names the service, version, and instance that
  emitted it. No service writes another service's evidence.
- **Redaction is an allowlist.** Attribute and detail allowlists are enforced at the source
  and again at the collector. Never put PII, secrets, or payloads in telemetry labels.
- **Cardinality is budgeted.** Tenant and user are acceptable on spans and in audit; they
  are not acceptable as unbounded metric labels. Tool arguments are never labels.

## Storage and retention

- Traces and debug logs: short retention, sampled, query-oriented.
- Audit/evidence: durable, access-controlled, append-only. The gateway's control-plane
  chain is the model; the runtime's stdout evidence and the gateway's best-effort
  data-plane queue are not durable storage. Use a hash chain, WORM storage, or an
  external anchor when the threat model includes a database writer.
- Retention is a product decision per event class: admission, execution, and record access
  may have different legal and operational windows. Whole-run deletion is a retention
  action and must be distinguishable from tampering. Approval records have their own
  retention window. Archive the durable `GET /approvals/events` feed before enabling
  production write tools.
- Reading audit should itself be audited; the current admin read path does not
  yet write an access event.

## Verification

This contract is only real if CI and production prove it.

1. **Schema checks in CI:** required fields, schema version, forbidden keys (tokens,
   payloads), attribute allowlist, metric label cardinality.
2. **Propagation tests:** a request through gateway → runtime → worker → tool produces one
   queryable chain of spans and events.
3. **Synthetic canary:** known IDs traverse the stack; a query asserts the gateway
   admission event, runtime job events, and terminal state join on `request_id` and
   `job_id`.
4. **Chaos checks:** collector down, queue full, clock skew, worker killed. Drop counters
   and gaps must be visible.
5. **Coverage dashboard:** per-service emission, sampling rate, drop rate, join success.

## Ownership

- **Gateway team** owns ingress identifiers and admission events.
- **Runtime team** owns job identifiers and lifecycle events.
- **Platform/observability** owns the collector pipeline, schema registry, backends, and
  retention enforcement.
- **Security** owns classification, redaction policy, and access to evidence.

## Gateway data model

The gateway does not keep a second evidence table. One `data_audit_events` row is one
`gateway.admission` event:

- `id` is the durable event identity, exported as `data-audit-<id>`.
- The typed columns are the attribution/decision fields.
- `run_id`, `sequence_rule`, `trace_id`, and `span_id` are first-class nullable columns
  because they are the join/investigation keys. `detail` is the remaining domain detail
  (`claims`) plus the producer stamps `environment`/`service_version`/`schema_version`.
  The envelope promotes all of them to top-level fields; it does not replace the row. An
  exporter falls back to its own environment/version only for rows written before the
  stamp existed.
- The export is a read-only projection. The row remains the system of record, and the
  data-plane audit remains bounded/best-effort; the opt-in ledger is the fail-closed path
  for routes that require stronger admission evidence.

## Reference implementation

The gateway is the reference producer for `gateway.admission`:

- [`schemas/evidence-event.v1.json`](../schemas/evidence-event.v1.json) is the
  language-neutral envelope. Other services do not need Rust to implement it.
- `api-gateway admin audit data --format evidence` exports the durable data-audit rows
  as one JSON envelope per line. The default `table` format is unchanged.
- [`deploy/otel-collector.example.yaml`](../deploy/otel-collector.example.yaml) shows
  the collector split: sampled traces, unsampled evidence, and attribute redaction.
- The gateway writes `run_id`, `sequence_rule`, `trace_id`, and `span_id` as columns, and
  stamps `environment`/`service_version`/`schema_version` into `detail` at the sink. The
  envelope exposes all of them at the top level.

The runtime is a separate producer (service name `api-runtime`). Its job record
persists `parent_request_id`, `parent_trace_id`, `parent_span_id`,
`parent_trace_flags`, and `job_id`; its evidence uses the same schema and `runtime.*`
event types. It writes one raw envelope per stdout line (not a tracing field), not OTLP. When
`OTEL_EXPORTER_OTLP_ENDPOINT` is set, it also exports a `runtime.job` span parented to
the admission trace; evidence keeps the parent IDs, so the admission join works without
span export. The gateway does not need to parse the runtime's events. The full
identity/event/metric/lifecycle map is [telemetry.md](telemetry.md).

Try the contract locally:

```bash
cargo test evidence::tests
just evidence-demo
api-gateway admin audit data --format evidence --tenant tenant-a
```

The test suite validates the schema against the view and joins the example gateway and
runtime events in
[`schemas/evidence-event.v1.example.jsonl`](../schemas/evidence-event.v1.example.jsonl).

## Known gaps

- The data-audit row and the evidence envelope do not carry the ledger
  `principal`. Join an audit row to a run through the gateway ledger, where the
  run key is `(tenant, principal, run_id)`.
- Reading audit is not itself audited yet.
- Runtime evidence is written directly to stdout, not to durable storage; a
  crash between commit and emit loses that event.
- Approval records and their lifecycle feed commit together in Postgres. Use
  `GET /approvals/events` for an append-only archive of lifecycle events.
  `GET /approvals/export` remains available for snapshots of approval records.
  Other runtime stdout events still require a separate durability policy.

## Open questions

- Do detached workers call tools through the gateway, directly, or both? Direct calls must
  emit the same evidence envelope and enforce the same policy source.
- Which delegated-token model survives a job that outlives the original access token:
  re-exchange, job-scoped token, or service identity with an `act` chain?
- Are worker retries and fan-out one job trace with links, or one trace per attempt?
- What is the audit retention and external-anchor policy for this deployment?
