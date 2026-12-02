# ADR 0012 — Per-action human approvals

Status: proposed · 2026-12-02 · per-action is the recommended default; the
manifest alternative in [Manifest approval](#manifest-approval) is open

## Context

Write tools need human-in-the-loop approval. The runtime is the only component
that sees the exact action an agent is about to take, so it owns the approval
record and the pause/resume point. The approval must be:

- **per action**, not a blanket permission for a job;
- **non-editable** after the decision;
- **traceable through the job lifecycle**, including retries, cancellation,
  expiry, and revocation;
- **auditable** from a dashboard without making the dashboard the source of
  truth;
- **payload-bound**, so the approved action cannot be swapped after approval.

v1 has no approval state. The job state machine in
[`runtime/src/domain/job.rs`](../../runtime/src/domain/job.rs) has `queued`,
`running`, and terminal states only.

## Decision

### One approval per exact action

An approval request is created before an action executes and binds:

```text
approval_id, job_id, step_id, action_index, tool_name,
payload_hash, requested_by, tenant_id, customer_id,
created_at, expires_at
```

`payload_hash` is SHA-256 over a canonical encoding of the exact action: tool
name, canonical arguments, target records, `step_id`/`action_index`, and a
schema version. The action is frozen when the request is created.

One decision covers one action. If the plan changes, a new request is created;
the old request is not edited.

### Immutable records

Three append-only tables, or one table with append-only event rows:

| Record | Contents | Mutation |
|---|---|---|
| `approval_request` | the action identity and payload hash | insert only |
| `approval_decision` | approver, allow/deny, reason, time | insert only |
| `approval_consumption` | the attempt that executed the action | insert only |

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

They carry `approval_id`, `job_id`, `step_id`, `tool_name`, `decision`,
approver identity, and `payload_hash` — never the payload.

### Pause without holding a worker

A job enters `awaiting_approval` before the action. The worker persists the
pending action and releases its claim; it does not sit on a lease while a human
decides. Approval moves the job back to `queued`; a worker resumes from the
checkpoint. This requires a new state and transition rows, and a connector
contract that can return "needs approval" without being re-run.

An approval expires. Expiry, denial, cancellation, and revocation are terminal
for that action and emit an event; they never silently allow.

### Authorization

The approver is authenticated by the runtime with the same IdP. The approval
API is tenant-scoped and role-scoped (for example, an `approver` claim), on the
runtime's internal listener; the gateway may proxy the dashboard but does not
own the approval. The requester cannot approve their own action unless a
deployment policy explicitly allows it. Separation of duties is a policy
decision, not a code default.

### Retries and consumption

An action id is deterministic: `(job_id, step_id, action_index)`. A retry with
the same payload hash can reuse the approval; a changed payload cannot. The
consumption row is unique per action id, so two attempts cannot both consume the
same approval. If a worker crashes after consumption but before the action
completes, the job is indeterminate and must not silently re-run a write; that
is the connector's idempotency contract, not something the approval can solve.

### Dashboard

The dashboard is a read model over jobs, approval records, and evidence: a
pending queue, a per-job timeline, approver/decision history, and expiry.
Approving is a separate API action that appends a decision. Reading approval
history is itself an audited action (currently a gap in the gateway read path;
approvals must not repeat it).

## Manifest approval

A **manifest** is a bounded, ordered list of the exact actions the agent plans
to take in a step or workflow. Instead of approving each action separately, the
approver approves one hash over the whole list (or a Merkle root over per-action
entries). At execution each action is checked against its entry in the approved
manifest. Any action not in the manifest, or any changed parameter, requires a
new manifest approval.

Variants:

- **whole manifest** — one decision covers every listed action;
- **item-level** — the approver may allow or deny individual entries, but the
  manifest hash binds the set;
- **rolling manifest** — only a prefix is approved; later actions need a new
  manifest.

| | Per action | Manifest |
|---|---|---|
| Blast radius | one action | the whole listed plan |
| Approver effort | one decision per action | one decision for many actions |
| Fits dynamic agents | yes; approve what is about to happen | only when the plan is fully enumerable up front |
| Change handling | new approval for the changed action | any change invalidates the manifest; re-approve |
| Audit shape | one timeline entry per action | a plan entry plus per-action consumption |
| Failure mode | approval fatigue | rubber-stamping a long plan |

Per-action is the default because it has the smallest blast radius, it matches
agents that decide their next step at runtime, and it keeps the non-editable
invariant simple: one decision, one exact action. Manifest approval is the
scalability option when a workflow is deterministic, fully enumerated, and
approval fatigue is measured rather than assumed. A hybrid — manifest for a
bounded batch of read-only or low-risk actions, per-action for writes and
high-risk actions — is safe; a blanket "approve whatever the agent decides
later" is not.

## Consequences

- The job state machine gains `awaiting_approval` and a resume path; the
  connector contract gains "needs approval" and a checkpoint.
- A worker must release its lease while waiting, so approval latency does not
  consume workers or attempts.
- New runtime tables, an approval API, a dashboard read model, retention, and
  evidence events.
- Approval latency becomes part of job latency; SLOs must exclude or account for
  the waiting state.
- The payload hash and approver identity become join keys for audit; the payload
  itself is not copied into evidence.

## Alternatives considered

- **Job-level blanket approval.** Rejected: it authorizes an unknown set of
  actions and makes the non-editable invariant meaningless.
- **Approval as a bearer token.** Rejected for v1: a token is easy to replay and
  hard to revoke per action; the database record is the authority.
- **Only evidence, no approval table.** Rejected: stdout evidence is
  at-most-once and cannot be the sole record of a security decision.

## Open questions

1. Is per-action final, or should first-class manifest approval be added now?
2. May a requester approve their own action under any policy?
3. Approval expiry default, and whether expiry is retryable or terminal.
4. Does the approval API live only on the runtime's internal listener, or is a
   gateway-proxied dashboard API required from day one?
5. Is a per-job hash chain needed for approvals, or are append-only rows plus
   database privileges sufficient for the threat model?
