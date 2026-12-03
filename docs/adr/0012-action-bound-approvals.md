# ADR 0012 — Action-bound human approvals

Status: accepted · 2026-12-02 · admission policy, decisions, per-item decisions, worker
consumption, revocation, expiry, outcomes, per-action scopes, a read/decision dashboard,
independent approval retention, and the connector checkpoint are wired. Per-action and
manifest share one primitive; rolling plans remain open.

## Context

Write tools need human-in-the-loop approval. The runtime is the only component
that sees the exact action an agent is about to take, so it owns the approval
record and the pause/resume point. The approval must be:

- **action-bound**, not a blanket permission for a job;
- **non-editable** after the decision;
- **traceable through the job lifecycle**, including retries, cancellation,
  expiry, and revocation;
- **auditable** from a dashboard without making the dashboard the source of
  truth;
- **payload-bound**, so the approved action cannot be swapped after approval.

An end user thinks in goals ("reconcile Q4"), not individual calls. They want to
approve the plan once and walk away, while still being protected if the agent
invents a new action. The model must support both a single action and an
enumerated plan without becoming two subsystems.

At the time of this decision v1 had no approval state: the job state machine in
[`runtime/src/domain/job.rs`](../../runtime/src/domain/job.rs) had `queued`,
`running`, and terminal states only. This ADR adds `awaiting_approval` and the
pause/decision path.

## Decision

### The primitive: an action intent

Every approvable thing is an immutable **action intent**, created before the
action executes:

```text
action_id, job_id, step_id, action_index, tool_name,
canonical_arguments, target, risk_classes,
payload_hash, policy_version, created_at
```

`action_id` is deterministic: `(job_id, step_id, action_index, payload_hash)`.
The payload hash is part of the id, so re-planning the same step with different
arguments is a **new action** with a new id; an old approval cannot be reused
for the new payload. `payload_hash` is SHA-256 over a versioned canonical
encoding of the tool name, canonical arguments, target, risks, policy version,
and action identity. The action is frozen at creation; it is never edited.

Canonicalization is over the parsed `serde_json::Value`, not raw request bytes.
Arguments must therefore be I-JSON: a cross-language caller that parses numbers
with a different precision model can execute a different payload than the one
hashed. If exact large integers or high-precision decimals are needed, this
decision has to be revisited with a shared canonical number model.

`risk_class` is a policy input, not the connector's self-assessment. A tool or
route declares what approval it needs, for example:

- `read` — no approval by default;
- `artifact_write` — creates or updates data, files, or records;
- `external_cost` — calls a paid third-party service or spends budget;
- `sensitive` — regulated, irreversible, or high-impact.

A single action can carry several risk classes. The approval policy decides
which classes require approval, who may approve, and whether a plan may be
approved in bulk.

### Approval scope is not a schema fork

An **approval request** covers one or more action intents:

```text
approval_id, job_id, mode, manifest_hash, request_hash,
requested_by (sub/iss), tenant_id, customer_id, created_at, expires_at
```

`approval_request_items` binds the request to each action:

```text
approval_id, action_id, item_index
```

- **single-action approval** is a request with one item;
- **manifest approval** is a request with many items, where `manifest_hash` is
  the hash of the ordered list of item hashes (a Merkle root if partial
  verification is ever needed).

Nothing else changes between the two modes. The decision, consumption, evidence,
and dashboard read the same records.

### Immutable decisions and consumption

```text
approval_decisions(
  id, approval_id, approver_sub, approver_iss, decision,
  reason, decided_at, decision_hash
)

approval_consumptions(
  approval_id, action_id, attempt, consumed_at
)
```

Per-item decisions (`approval_item_decisions`) are the additive table for
manifests; the request decision remains the release gate. The consumption row is
the reservation; the execution outcome is a separate append-only event, because
an append-only row cannot be updated with it later.

A correction is a new event, never an edit. `BEFORE UPDATE` triggers reject an
update even if a future code path forgets the rule. `DELETE` is allowed only
through retention cascading from a terminal job; deployment-specific database
grants should restrict direct deletes, because the trigger cannot distinguish a
retention cascade from a manual delete. (An earlier draft claimed the app role
had no `DELETE`; the migration does not grant or revoke roles, so that claim is
corrected here.)

`request_hash` covers the request identity, job/tenant/customer, mode, manifest
hash, requester, and both timestamps. The decision hash covers its id, request,
approver, decision, reason, and `decided_at`. A row edited outside the append-only
path is detected on read as `Corrupt`.

Both hashes are unkeyed SHA-256. They detect edits by a party without INSERT,
not a database role that can forge a self-consistent row. Authenticity needs an
HMAC or signature with a key outside the database; that is an open question, not
a v1 claim.

The database is the system of record. Evidence events are the export:

```text
runtime.job.approval_requested
runtime.job.approval_granted
runtime.job.approval_denied
runtime.job.approval_consumed
runtime.job.approval_revoked
runtime.job.approval_expired
runtime.job.approval_item_granted
runtime.job.approval_item_denied
runtime.job.approval_outcome
```

They carry `approval_id`, `job_id`, `action_id`, `step_id`, `tool_name`,
`decision`, approver identity, and `payload_hash` — never the payload.

### Pause without holding a worker

A configured job type is admitted directly into `awaiting_approval` with its
pending action intent, so no worker holds a lease while a human decides. Approval
moves the job to `queued`; the worker claims it and consumes the exact action
before executing. A connector that plans new work mid-run will use the same
primitive through the connector checkpoint, which returns "needs approval".

An approval expires. Expiry, denial, cancellation, and revocation are terminal
for that action and emit an event; they never silently allow.

### Authorization

The approver is authenticated by the runtime with the same IdP. The approval API
is tenant-scoped and role-scoped (for example, an `approver` claim), on the
runtime's internal listener; the gateway may proxy the dashboard but does not
own the approval. The requester cannot approve their own action; the store
rejects it before a decision row is written. Separation of duties is enforced,
not left to a UI.

### Retries and consumption

A retry with the same `action_id` and `payload_hash` can reuse the approval; a
changed payload has a different action id and cannot. The consumption row is
unique per `(action_id, attempt)`. The worker calls `run_approved` for one
consumed action with its stable action ID as the downstream idempotency key.
A confirmation commits before the worker advances or marks the job successful.
If a worker loses confirmation, an action that has not opted into safe replay
produces `outcome_unknown` and requires reconciliation.

`create` is idempotent for an identical single-action retry: it returns the
existing pending/allowed request instead of creating a second one. A denied or
expired request is not reused; a new request may reference the same immutable
action intent. The store takes `now` from the caller for decision, consumption,
and pending queries, so one request is judged against one clock.

### Dashboard

The dashboard is a read model over jobs, action intents, approval records, and
evidence: a pending queue, a per-job timeline, approver/decision history, and
expiry. Approving is a separate API action that appends a decision. Reading
approval history is itself an audited action (currently a gap in the gateway
read path; approvals must not repeat it).

## How the two UX modes fall out

| | Single-action request | Manifest request |
|---|---|---|
| Items | one action intent | many action intents |
| Hash | the item hash | ordered list/Merkle root of item hashes |
| Decision | allow/deny the action | allow/deny all, or per-item |
| Consumption | one row | one row per item |
| Change after approval | new request for that action | new request for the changed set |
| Best for | dynamic agents, high-risk writes | enumerated plans, end-user "do this and walk away" |

A manifest can include read-only context actions that do not themselves require
approval; the approval policy decides which items are gated. A **rolling
manifest** is a new request for a prefix or delta; an approval never silently
extends to actions the agent invents later.

Per-action is the smallest blast radius and the simplest non-editable invariant.
Manifest approval is the same machinery with more items and a bulk decision; it
is a policy/UI choice, not a second data model.

## Consequences

- The job state machine gains `awaiting_approval` and a resume path; the
  connector contract has "needs approval" and a durable progress checkpoint.
- A worker must release its lease while waiting, so approval latency does not
  consume workers or attempts.
- New runtime tables, approval routes, a dashboard read model, retention, and
  evidence events. Admission, decisions, per-item decisions, worker consumption,
  revocation, expiry, outcomes, the dashboard, retention, and the connector checkpoint
  have landed.
- `policy_version` is frozen on the action intent, so a later policy change does
  not retroactively alter what an approval meant.
- `attempt` is the job's monotonic attempt counter; `(action_id, attempt)` is
  the consumption key. A new job attempt can spend the same approval again only
  because it is a retry of the same exact action; the connector's idempotency
  contract still governs duplicate side effects.
- Approval latency becomes part of job latency; SLOs must exclude or account for
  the waiting state.
- The payload hash and approver identity become join keys for audit; the payload
  itself is not copied into evidence.

## Alternatives considered

- **Job-level blanket approval.** Rejected: it authorizes an unknown set of
  actions and makes the non-editable invariant meaningless.
- **A separate manifest subsystem.** Rejected: it duplicates decisions,
  consumption, evidence, and dashboard logic for a different batch size.
- **Approval as a bearer token.** Rejected for v1: a token is easy to replay and
  hard to revoke per action; the database record is the authority.
- **Only evidence, no approval table.** Rejected: stdout evidence is
  at-most-once and cannot be the sole record of a security decision.

## Implementation status

The lifecycle is wired; the remaining slices are listed at the end:

- **Landed:** the immutable action intent and canonical hash (with the hash in
  the action id), risk classes, approval request/decision/consumption records,
  Postgres and in-memory stores, migration `0010_approvals` with append-only
  triggers, idempotent single-action create with an advisory lock, batched
  per-job reads, requester-subject checks in Postgres, redacted `Debug`, and the
  store-level invariant tests (decision single-use, consumption per attempt,
  changed-payload denial, tenant and expiry checks, trigger enforcement).
- **Landed:** `awaiting_approval` in the job state machine, and the atomic
  `AdmissionStore` seam: `create_with_approval` inserts the job, action, and
  request in one transaction; `decide_and_resume` appends the decision and moves
  the job to queued/failed in one transaction. The job id is minted before the
  action inside that transaction. Runtime claims now carry issuer, scopes, and
  roles; evidence has an approval constructor.
- **Landed:** the admission policy (`RUNTIME_APPROVAL_TYPES`,
  `RUNTIME_APPROVAL_RISK`, `RUNTIME_APPROVAL_TTL_SECS`), `RUNTIME_REQUIRED_SCOPES`,
  the `approver` role, the pending/per-job/decision routes, and worker consumption
  with the lease `Claim`. A stale lease cannot spend an approval.
- **Landed:** the approval dashboard (`GET /dashboard`), revocation
  (`POST /approvals/{id}/revoke`), expiry sweep, append-only outcome events,
  `RUNTIME_ACTION_SCOPES` bound to the action hash, and approval retention that
  outlives job retention (`RUNTIME_APPROVAL_RETENTION_DAYS`).
- **Landed:** per-item manifest decisions (`approval_item_decisions`), the item
  decision route, and item-level denial at consumption. The request decision is the
  release gate; an item decision refines one action. A request allow releases the
  job, but denied items are skipped and never executed. Changing an allowed set is a
  new request, never an edit.
- **Landed:** the connector checkpoint. A connector returns `NeedsApproval` with
  planned actions; the worker parks the running job in one transaction, and on
  resume dispatches the consumed approved actions one at a time. The consumption
  row reserves an attempt and the receipt is a separate append-only event.
- **Identity and grant enforcement:** `Claims` now carries `iss`, scopes, and
  roles, so an approval can record an approver issuer and the API can require an
  approver role. The runtime still does not check that an action stays inside the
  caller's original scope grant; enforce that at admission and consumption
  before the connector can write. "Approval gates, it never grants."
- **Evidence:** `runtime.job.approval_requested`, `approval_granted`,
  `approval_denied`, `approval_consumed`, `approval_revoked`, `approval_expired`,
  and `approval_outcome` are emitted. Approval lifecycle changes also enter
  the transactional, resumable `/approvals/events` feed.
- **Retention:** approvals outlive the job by `RUNTIME_APPROVAL_RETENTION_DAYS`
  (default 90, `0` keeps them forever); export or archive them for a longer audit
  policy.
- **Enabled:** the approval lifecycle and connector checkpoint are wired. A real
  write connector still requires the deployment's scope policy and audit review.

## Open questions

1. Does the first UI ship single-action requests only, with manifest approval
   added once the plan is enumerable end to end? (The data model supports both
   from day one.)
2. Which risk classes require approval for the first connector, and does an
   export/report count as `artifact_write` or `external_cost`?
3. Approval expiry default, and whether expiry is retryable or terminal.
4. May a requester approve their own action under any policy?
5. Does the approval API live only on the runtime's internal listener, or is a
   gateway-proxied dashboard API required from day one?
6. Is a per-job hash chain needed for approvals, or are append-only rows plus
   database privileges sufficient for the threat model?
