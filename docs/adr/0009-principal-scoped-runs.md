# ADR 0009 — Principal-scoped run identity

Status: accepted · 2026-12-02 · closes the residual risk named in
[ADR 0007](0007-call-ledger.md)

## Context

ADR 0007 keyed the call ledger by `(tenant_id, run_id)` and accepted a
caller-supplied `x-run-id`. It named the consequence rather than hiding it: a
caller who reused another user's run id in the same tenant could consume that
run's budget or append to its chain.

That was tolerable while the runtime was the only client. It stopped being
tolerable when users gained the ability to call the gateway's MCP tool routes
directly. A run id is caller-chosen, and two users must not be able to collide.

## Decision

A run is identified by **`(tenant_id, principal, run_id)`**.

- `principal` is the authenticated identity, in its own namespace: `oauth:<sub>`
  for an OAuth caller, `key:<client_id>` for an API key.
  `Principal::run_principal` is the one place that decides. The namespace keeps
  the two auth methods from sharing a run, and no real principal can collide
  with the pre-migration `legacy` sentinel. The column accepts up to 512 bytes
  via `octet_length`; the OAuth subject is bounded at 256 bytes, so the
  namespaced value fits with room to spare. A 128-byte cap would turn a long
  subject into a fail-closed denial.
- The ledger, `run_state`, and `run_tools` are keyed by the three-part key. The
  unique index on `call_ledger` becomes `(tenant_id, principal, run_id, seq)`.
- `RunKey` is the only handle. No production function takes a bare `run_id`
  plus a tenant; the type makes the argument-order mistake unrepresentable.
- The admin read and verify surfaces require a principal. A run id alone no
  longer names a run.
- `x-run-id` remains a correlation hint, never an authority.

Rows written before the migration are grouped under the sentinel principal
`legacy`. They were created under the old namespace and cannot be attributed to
one principal after the fact. The migration drops the column default after
backfill, so a forgotten bind fails instead of silently inheriting the sentinel.

## The principal is now hash material (version 2)

The original decision kept `chain_hash` unchanged: adding `principal` to the
canonical material would invalidate every retained chain. The follow-up adds a
per-row `hash_version` instead: rows written from that migration onward use
version 2, which includes `principal`; earlier rows stay version 1 and verify
under their original material. A writer that relocates a whole run to another
principal therefore breaks the chain without a re-genesis.

## Consequences

- Two principals with the same run id get independent chains, counters, and
  budgets. A test proves it by writing one call each and asserting both start
  at `seq = 1`.
- Admin callers must name the principal. This is a breaking change to the
  admin ledger endpoint and CLI, which is acceptable while there are no
  external consumers.
- Pre-migration runs remain verifiable under `legacy`.
- The migration's down path is destructive for non-`legacy` runs: the old key
  cannot represent them, so it deletes rather than silently merging chains.
- **Rollout:** drain old binaries before applying the migration. The migration
  drops the `principal` default, so an old binary's `run_state` insert fails
  closed; and the down path is data loss, not a restore. The PK and unique-index
  rebuilds take locks on the busiest write tables, so schedule the migration in
  a maintenance window (or use a concurrent index build on a large ledger).

## Rejected alternatives

| Alternative | Why not |
|---|---|
| **`(tenant, subject, run)`** | API keys have no subject; the client id is the real principal for them |
| **Server-minted internal run key** | Smaller change to scope by principal; minting a new id changes the public correlation story |
| **Reject a run id owned by another principal** | Separate namespaces are the intended semantics; rejection makes a legitimate retry harder without adding safety |
| **Include principal in the hash material without a version** | Breaks every retained chain; version 2 (`hash_version`) avoids the re-genesis |

## Revisit when

- A retained chain must prove which principal wrote it without trusting the
  database; version 2 now binds it, and version 1 rows remain read-only history.
- Run ids become server-issued; the principal dimension can then be advisory
  rather than load-bearing.
