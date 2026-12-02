# ADR 0012 — Action-bound human approvals

Status: accepted (model) · 2026-12-02 · per-action and manifest are one
primitive; UI phasing and policy details are open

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

v1 has no approval state. The job state machine in
[`runtime/src/domain/job.rs`](../../runtime/src/domain/job.rs) has `queued`,
`running`, and terminal states only.

## Decision

### The primitive: an action intent

Every approvable thing is an immutable **action intent**, created before the
action executes:

```text
action_id, job_id, step_id, action_index, tool_name,
canonical_arguments, target, risk_class,
payload_hash, policy_version, created_at
```

`action_id` is deterministic: `(job_id, step_id, action_index)`. `payload_hash`
is SHA-256 over a versioned canonical encoding of the tool name, canonical
arguments, target, and action identity. The action is frozen at creation; it is
never edited.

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
approval_id, job_id, mode, manifest_hash,
requested_by, tenant_id, customer_id, created_at, expires_at
```

`approval_request_items` binds the request to each action:

```text
approval_id, action_id, item_index, item_hash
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
  approval_id, approver_sub, approver_act, decision,
  reason, decided_at, decision_hash
)

approval_item_decisions(
  decision_id, action_id, decision
)

approval_consumptions(
  approval_id, action_id, attempt, consumed_at, outcome
)
```

The application role has `INSERT`/`SELECT` on these tables, not `UPDATE` or
`DELETE`. A correction is a new event (`revoked`, `superseded`), never an edit.
The only delete is retention cascading from a terminal job; that is recorded as
a retention action, not an approval mutation.

The database is the system of record. Evidence events are the export:

```text
runtime.job.approval_requested
runtime.job.approval_granted | approval_denied
runtime.job.approval_consumed
runtime.job.approval_expired | approval_revoked
```

They carry `approval_id`, `job_id`, `action_id`, `step_id`, `tool_name`,
`decision`, approver identity, and `payload_hash` — never the payload.

### Pause without holding a worker

A job enters `awaiting_approval` before the action. The worker persists the
pending action intent and releases its claim; it does not sit on a lease while a
human decides. Approval moves the job back to `queued`; a worker resumes from the
checkpoint. This requires a new state and transition rows, and a connector
contract that can return "needs approval" without being re-run.

An approval expires. Expiry, denial, cancellation, and revocation are terminal
for that action and emit an event; they never silently allow.

### Authorization

The approver is authenticated by the runtime with the same IdP. The approval API
is tenant-scoped and role-scoped (for example, an `approver` claim), on the
runtime's internal listener; the gateway may proxy the dashboard but does not
own the approval. The requester cannot approve their own action unless a
deployment policy explicitly allows it. Separation of duties is a policy
decision, not a code default.

### Retries and consumption

A retry with the same `action_id` and `payload_hash` can reuse the approval; a
changed payload cannot. The consumption row is unique per `(action_id, attempt)`,
so two attempts cannot both consume the same approval. If a worker crashes after
consumption but before the action completes, the job is indeterminate and must
not silently re-run a write; that is the connector's idempotency contract, not
something the approval can solve.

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
  connector contract gains "needs approval" and a checkpoint.
- A worker must release its lease while waiting, so approval latency does not
  consume workers or attempts.
- New runtime tables, an approval API, a dashboard read model, retention, and
  evidence events.
- `policy_version` is frozen on the action intent, so a later policy change does
  not retroactively alter what an approval meant.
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
