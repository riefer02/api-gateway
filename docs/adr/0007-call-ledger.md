# ADR 0007 — A synchronous, per-run call ledger

Status: accepted · 2026-11-30 · supersedes the data-plane paragraph of [ADR 0003](0003-audit-chain.md)

> The run key in this ADR is `(tenant_id, run_id)`. [ADR 0009](0009-principal-scoped-runs.md)
> replaced it with `(tenant_id, principal, run_id)`. Read this ADR for the chain
> design, not for the current key.

## Context

ADR 0003 drew a line between the control plane and the data plane. The control
plane is a low-volume record an auditor reads, so it is chained and serialised.
The data plane is high volume and batched, so it is not chained; ADR 0003 said a
chain would "prove something nobody asks it to prove."

That premise has changed. A consumer now asks a run-level question: which calls
did this run make, in what order, and what did it cost? Answering it by joining
per-call audit rows is both unreliable and less than evidence: the data-audit
writer deliberately drops under load, and a chain over rows that can disappear
is not a chain.

## Decision

Add a separate `call_ledger` table. Do not chain `data_audit_events`.

- **The ledger is opt-in per route.** A route opts in with a `sequence` object
  inside its tool policy, and a request opts in with a well-formed `x-run-id`
  header. A route can set `require_run_grant` to require a signed OAuth
  `railgate_run_id` claim on tool calls. In that mode the header is optional
  and any supplied value must match the claim.
- **The ledger is synchronous, on the request path.** A ledger row is inserted
  in the same transaction that reads `run_state`, evaluates the sequence rules,
  claims the next `seq`, and advances the chain. This is the cost of evidence:
  a Postgres write on the hot path, for opted-in routes only.
- **The audit keeps its own contract.** `data_audit_events` keeps its bounded
  queue, batch writer, and drop behaviour. There is no second writer to it.
- **Fail closed.** If the ledger row cannot be written, the call is denied. A
  call with no evidence is the thing this feature exists to prevent.
- **The ledger records the sequence decision, not the upstream outcome.** It is
  written before dispatch. A later timeout, exchange failure, or breaker
  rejection still appears in `data_audit_events` with its status and latency;
  the ledger answers what the run was allowed to touch and in what order.
- **The chain is per run.** `seq` is gap-free inside `(tenant_id, run_id)` and
  `chain_hash = sha256(prev_hash || canonical_encoding(row))`. The first row of
  a run points at a 32-byte zero genesis. Nullable or absent run ids are not
  part of any chain; in this design they simply do not exist.
- **Retention deletes whole runs.** A run older than the retention window is
  removed in one transaction: its ledger rows, its tool membership, and its
  `run_state`. Every retained chain therefore starts at `seq = 1` and is
  internally complete. There are no anchors in v1; whole-run retention makes
  them unnecessary until cross-run evidence has to be preserved.
- **`units` is `1` and `unit_kind` is `call` in v1.** The gateway does not
  interpret payloads, so it does not pretend to measure model tokens. There is no
  `max_units` policy field: units are calls, and `max_calls` is the only count limit.
  The unit columns remain evidence, and a row written by a release that accepted
  the separate unit cap may still carry `rule=max_units`. An optional per-tool
  `unit_cost_micros` records an integer cost the operator chooses; `cost_micros`
  and `cumulative_cost_micros` carry it. `request_bytes` is the MCP request body
  size; `response_bytes` is null in v1 because the ledger row is written before
  the response exists. `response_bytes` stays in the schema and the hash material:
  removing it would change the material of chains already written. Neither byte
  field is a policy input. A configured `max_cost_micros` caps the sum of
  configured costs charged on admission within the same transaction.
  Denied calls add no cost.

## Measured cost

One local development host, Postgres on loopback, debug build, 200 sequential calls to
one run, one call per transaction: **p50 = 1.4 ms, p99 = 4.7 ms** for the ledger
transaction itself. The upstream call is not included. Release builds and a networked
database will differ; measure the deployment before choosing a timeout budget. The point
of recording the number is that the synchronous write is a real cost, not a rounding
error.

## Why the exception is narrow

`AGENTS.md`, ADR 0001, and ADR 0005 favour per-replica, in-process state and keep
Postgres off the request path. This decision is an exception, and it is bounded
by one sentence:

> Shared state is forbidden where requests are independent. It is permitted
> where the protocol itself is sequential. A run is sequential by definition, so
> per-run state contends only with itself.

Nothing else may use this as precedent. Rate limits, retry budgets, and
circuit breakers remain per replica. A route without a `sequence` block behaves
exactly as it did before this ADR.

## Concurrency model

`run_state` is keyed by `(tenant_id, run_id)`. A writer:

1. inserts the row at `(0, genesis, 0, 0, 0)` if it does not exist;
2. reads the counters and the run's distinct tool set;
3. evaluates each call in order and builds the ledger rows;
4. updates `run_state` guarded by `WHERE last_seq = $expected`; and
5. inserts the ledger rows in the same transaction.

A lost race rolls the whole transaction back and retries with fresh counters.
Retries are bounded (eight attempts, exponential backoff with jitter, capped at
tens of milliseconds). Exhaustion is a failure, not an overshoot: the call is
denied and the audit row records `ledger_write_failed`. Different runs touch
different rows and never block each other.

Within one replica, a bounded map of per-run async mutexes serializes writers
before they start the transaction, so the optimistic CAS is exercised only
across replicas. The map is cleared at its cap; a guard already handed out keeps
its own allocation, and the database CAS remains the correctness boundary.

Rejected alternatives:

| Alternative | Why not |
|---|---|
| **`SELECT ... FOR UPDATE` on the run row** | Correct, but turns every concurrent call in a run into a lock wait. Optimistic CAS lets the common case proceed and makes a retry storm explicit |
| **One advisory lock per run** | Same contention, plus an extra lock namespace to operate. A row key already gives us per-run scope |
| **Serializable isolation** | Stronger than needed and pushes retries to the whole transaction, not the run row |
| **In-process counters flushed later** | Loses the evidence on a crash, and a replica restart would restart a sequence the caller already observed |
| **Global chain over all runs** | One busy run would serialise every other run, and the chain would order unrelated work |

## Chain scope: per run, not global

The run is the unit the caller correlates and the unit the policy constrains.
A global chain would have to serialise unrelated runs and would answer a
question nobody asked ("what did every tenant do, in one order?"). A per-request
chain would answer nothing at all. Per-run chains keep contention inside the
run, match the retention unit, and make the verification story one run at a
time or one tenant across independent runs.

## Canonical encoding

`chain_hash = sha256(prev_hash_bytes || utf8(canonical_json(material)))`.
`canonical_json` sorts object keys at every depth and emits no whitespace. The
material is one object with these fields:

- `tenant_id`, `run_id`, `auth_method`, `mcp_method`, `route_id`, `tool_name`,
  `decision`, `unit_kind`: strings;
- `subject`, `assistant`, `rule`, `request_id`, `token_id`: string or null;
- `seq`, `units`, `cumulative_units`, `cost_micros`, `cumulative_cost_micros`:
  numbers;
- `request_bytes`, `response_bytes`: number or null;
- `occurred_at`: a decimal string of Unix nanoseconds, truncated to
  microseconds because that is Postgres's `timestamptz` precision;
- `detail`: the stored `jsonb`, canonicalised recursively.

The `BIGSERIAL id` is deliberately excluded: it is a surrogate assigned by the
insert and is not part of the logical row. `prev_hash` is the 32-byte prefix,
not a JSON field. The `call_ledger` read endpoint returns both hashes as hex so
an external verifier can reproduce this without the binary.

## Residual risks of a caller-supplied run id

`x-run-id` is a correlation key, not an authorization boundary. Two
consequences follow, and they are accepted rather than hidden:

- **A caller can start a fresh run to reset a per-run budget.** The `sequence`
  limits are per run, so the caller's per-tenant and per-user rate limits are
  the backstop. If a contract requires a hard budget the caller cannot reset,
  runs must be bound to a server-issued token, which is a different design.
- **Run ids are a shared namespace inside a tenant.** The key is
  `(tenant_id, run_id)`, not `(tenant_id, subject, run_id)`. A caller who reuses
  another user's run id in the same tenant can consume that run's budget or add
  rows to its chain. The rows still record the actual `subject`; the run is a
  tenant-scoped correlation unit. Include the subject in the key if runs are
  meant to be private to one user.

## What the chain does and does not detect

The chain is **unkeyed** and lives in the same database as the rows it covers.
It detects an edit, an insertion, a reordering, or a deletion that leaves a
gap, and it names the first row that fails. Verification also recomputes
`calls`, `units`, `distinct_tools`, and `cumulative_cost_micros` from the rows
and compares them to `run_state`, so a quiet edit to the policy counters is a
break too. It does not detect a writer with database write access who
recomputes the suffix, and it cannot distinguish whole-run retention from
deletion of a whole run. `run_tools` is policy state rather than evidence; the
table itself is not chained, but verification reconstructs its membership and
first `seq` from the ledger rows and reports a mismatch. New rows use hash material
version 2, which includes the run key's `principal`, so relocating a run to another
principal breaks the chain. Rows written before the upgrade remain version 1 and verify
under their original material. Export the ledger to an append-only sink if the threat
includes a database writer.

Whole-run retention is deliberate: a partial prune would leave a chain that
cannot be verified from its start. The price is that the oldest runs disappear
as units, not as rows.

## Consequences

- Opted-in routes pay one synchronous Postgres transaction per request (or per
  call in a batch) before dispatch. The ADR records the measured cost.
- A ledger outage is a denial for opted-in routes, not a silent gap.
- `data_audit_events` is unchanged; existing deployments see byte-identical
  audit rows when no route opts in.
- `run_state` and `run_tools` grow with runs until retention removes whole runs.
  An idle run is removed after the data-audit retention window.
- Verification reads the head and the rows from one repeatable-read snapshot, so a
  concurrent writer cannot look like a missing tail. A very large run holds a read
  transaction for the walk; verification is a scheduled or manual task, not hot-path.
- Approval is deferred in the gateway ledger. There is no `approval` decision, no
  approval policy field, and no approval rule value in v1. Adding one is a migration,
  not a reserved string that no code can emit. (The runtime owns the action-bound
  approval lifecycle separately; see ADR 0012.)
- Anchors are deferred. With whole-run retention there is no pruned prefix to
  anchor.

## Alternatives

| Alternative | Why not |
|---|---|
| **Chain `data_audit_events`** | The writer drops by design; a gap-free sequence there is impossible without changing the audit's availability contract |
| **A parallel in-memory ledger** | Does not survive a replica restart and cannot be verified by a separate process |
| **Redis/Kafka** | A new datastore for a per-run row and a table; Postgres already holds the route and audit state |
| **HMAC each row** | Moves trust to key custody without closing the database-writer gap; the key would live beside the DB in this deployment shape |
| **Signed daily checkpoints** | The right upgrade when an external auditor asks; it needs a signer and a destination this template does not have |

## Revisit when

- an external auditor requires evidence an operator cannot recompute;
- cross-run evidence must survive whole-run retention — then add per-run anchors
  keyed `(tenant_id, run_id, day)`;
- the measured p99 write cost is too high for a deployment — then the options
  are a dedicated ledger connection pool or a batched writer with an explicit
  durability trade-off, not a silent queue.
