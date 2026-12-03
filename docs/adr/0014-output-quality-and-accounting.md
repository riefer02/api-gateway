# 0014 — Output provenance, accounting, and quality

## 1. Execution provenance

Each runtime deployment can declare `RUNTIME_MODEL_ID`,
`RUNTIME_PROMPT_REVISION`, and `RUNTIME_TOOL_POLICY_VERSION` together.
Use opaque revision identifiers. The runtime saves the tuple at admission,
copies it to evidence, and refuses new dispatch under a different tuple.
Recovery of recorded outcomes still works. Legacy jobs and deployments
without labels retain unknown provenance. Enable the labels after all replicas
have upgraded. The labels describe the deployed configuration and rely on
operators to keep it accurate. The reference connector executes a deterministic
read and summary. A label does not attest to an external model invocation.
Provenance is outside ledger and approval hash material.

## 2. Artifact costs

An accounting operator registers each observed artifact and copies its
originating ledger rows into a batch. Use the runtime job ID when there is a
job so the artifact can be joined by tenant and job ID to authoritative
provenance. Artifact time is the time the operator records production.
Registration is independent of dispatch and late registration can place an
artifact in a later billing window. A stable external reference prevents
duplicate registrations in the artifact namespace. With no reference, confirm
whether a prior registration succeeded before retrying. Ledger coordinates,
decisions, and recorded costs are copied before retention. An attempt can
belong to a batch without a resulting artifact. An attempt with a known
output can be linked to that output.

Denied calls count as attempts and contribute their recorded cost of zero.
An allowed attempt that fails downstream still carries its admitted cost.
A retry is a distinct attempt carrying its own recorded cost. The batch's cost per
produced artifact shares the cost of unsuccessful attempts across produced
artifacts. A batch with no outputs has no calculated cost per artifact. The
ledger's cost is the configured admission charge. Actual provider settlement
requires evidence from the provider.

## 3. Fixture gate

Six reference cases cover the normal CI path. The nightly gate also runs
fourteen held-out cases. The gate expects the exact declared behavior including
correct item counts, missing item arrays, malformed responses, and summaries.
Revise held-out cases through independent review to preserve their value.
These fixtures cover deterministic prompts and tool behavior. An integration
that adds a generative model must supply its own representative cases and
quality criteria.

## 4. Principal ceiling

A tenant can schedule a cost ceiling for each principal starting the following
UTC day. Calls in different runs charge the same database counter for an active
ceiling. Charging shares the ledger transaction, so a concurrent overspend
cannot commit. An over-budget batch uses the existing ledger failure response
and leaves all its run counters unchanged. This preserves the gateway handler
and sacrifices partial acceptance and a dedicated entitlement error for this
failure. The ceiling covers opt-in calls with a configured charge. Zero-cost
and unmetered routes remain outside the ceiling. The UTC boundary can allow
two days' spending in quick succession.

## 5. Price history

Record one effective price per tenant, unit kind, and UTC effective day.
Invoices select one unit kind for one inclusive billing period and use the
rate known at the end of the closed invoice day. Each unit kind represents a
separate pricing agreement. Artifact billing counts produced artifacts once,
while call billing counts allowed call units. Existing prices are retained,
and a new agreement leaves historical cost rows untouched. Call invoices
require retained ledger facts or a corresponding archive. Export invoice
inputs before ledger retention removes them. Currency identifies the
agreement. Conversion, settlement, and margin calculations remain external.

## 6. Service reconciliation

Read the two databases separately and match within tenant by the persisted
parent request ID. The admission feed requires a route dedicated to job
creation, a retained successful `202` audit row, and an issuer or integration
that supplies the matching parent claim. The existing reference deployment
does not populate that claim automatically. Shared identifiers can be ambiguous,
and two independent snapshots plus asynchronous audit delivery can briefly
produce apparent gaps. Use closed reporting windows and review the report
before enabling alarms. The report reads one day on either side of the
reporting period to identify cross-window matches. Retention cutoffs and
refund or non-billable classifications must come from operator evidence.
Matching totals is never used to infer an explanation.

## 7. Corrective events

A named operator with `ledger:correct` appends one correction linked to an
existing row hash in the existing chained admin audit trail. The original
sequence, counters, cost, and hash remain available. The reason is a
controlled code. A correction records a disposition and does not itself issue
a refund or change a spend counter. Read the correction through `audit:read`.
Archive corrections before the existing audit retention deadline. Database
recovery has a separate restore procedure for outages or compromised data.

## 8. Daily quality

Run the scorer after the previous UTC day closes with one transient
observation per produced artifact. Rules check every summary's shape.
Evidence checks examine exactly ten percent rounded up and validate cited
ledger references. Cited evidence must belong to the artifact. That check
does not verify each factual assertion in a summary. Fifteen high-priority
assignments rank a rules-based uncertainty weight times observed cost.
A database-seeded random draw supplies up to fifteen unranked assignments
from the entire eligible set, and assignments can overlap. One human verdict
is shared when the same artifact appears in both slices. The journal saves
identifiers, verdicts, reason codes, reviewers, and timestamps.
Trusted local review operators supply the reviewer identifier through the CLI.
The runtime collector can recover only summaries and retained ledger
coordinates. An adapter for other output forms supplies its own observations.
The scorer buffers up to eight MiB of observations per day. Larger batches
require a streaming scorer.

The correction rate counts known corrected outputs over all scored outputs
and is a lower bound when reviews are incomplete. The silent-error rate
uses reviewed randomly selected outputs that passed daily rules. The trend
includes sample coverage. Fifteen reviews can surface a doubling when the
underlying rate is high enough. They cannot estimate a precise rate or
reliably detect a doubling at a low baseline. A nightly cadence leaves a
morning regression invisible until the next day. The release gate remains
the primary control.
