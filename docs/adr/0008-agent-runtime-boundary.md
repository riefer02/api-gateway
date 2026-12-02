# ADR 0008 — The agent runtime boundary

Status: accepted · 2026-12-01

## Context

The gateway is the governed front door: it authenticates, authorizes, applies
ingress policy, exchanges tokens, records admission evidence, and meters the
request. It is deliberately small and off the execution path.

A separate agent runtime now owns long-running work: jobs, workers, lease-based
retries, cancellation, execution evidence, and the approval lifecycle (admission,
decisions, per-item decisions, revocation, expiry, outcomes, retention, and the
connector checkpoint). Job-scoped delegated tokens and gateway job-API proxying remain
the target. The consumer question
has changed from "what did this request do?" to "what did this job do, for whom, and
under whose authority?"

There is a strong pull to let the gateway own the job loop because it already
owns identity and evidence. That would turn the gateway into an orchestrator: a
job table, worker state, retry logic, and a second policy system. The gateway's
value is that it does not do that.

## Decision

The runtime is a separate deployable. It never shares the gateway's Postgres
schema, its admin scopes, or its process. The gateway admits and grants; the
runtime executes and proves.

| Concern | Gateway | Runtime | Data / tools |
|---|---|---|---|
| Authentication and principal | Owns | Validates the token | Validates the token |
| Route and user scopes | Owns | Consumes | — |
| Ingress tool policy | Owns | — | — |
| Token grant at job admission | Owns, planned | — | — |
| Downstream token refresh | — | Owns (with the IdP), planned | — |
| Admission evidence and ingress metrics | Owns | — | — |
| Job lifecycle, queue, retries, cancellation | Never | Owns | — |
| Checkpoints (`progress`) | Never | Owns, planned | — |
| Execution evidence and job metrics | Correlates | Owns | — |
| Approvals / HITL | Ceiling only, planned | Owns (admission/decision/worker wired) | Enforces the write |
| Customer and record authorization | Never | Never | Owns |
| External egress policy | — | Routes through the proxy | Proxy owns |

The table is the target ownership. v1 does not implement refresh, persisted delegated
tokens, or gateway job-API proxying; the approval lifecycle and progress checkpoint are
implemented, and the gateway runtime route is a configured upstream rather than a
control-plane feature. See "The runtime" below.

### The gateway

- Authenticates the caller and resolves tenant, subject, and client.
- Enforces route and user scopes.
- Enforces ingress tool policy for traffic that enters the gateway.
- At job admission, exchanges the caller's token for a runtime-audience token. This is
  the target contract, not implemented: the runtime API is currently called directly.
  The job-scoped delegated token (`sub` = user, `act` = runtime, a data audience
  ceiling, and a refresh token) is also future work.
- Records admission evidence and ingress metrics.
- Does not proxy the control-plane job API yet, and never interprets job state when it
  does. The runtime exposes the API on its own internal listener today; gateway
  proxying is planned.

### The runtime

v1 implements validation, the job state machine, queue, workers, leases, admission-time
cancellation, evidence, the approval lifecycle, progress checkpoints, and the connector
checkpoint. Token refresh, persisted delegated tokens, and direct authenticated calls to
internal systems remain future work; the first connector defines the persisted token
contract.

- Validates the token itself. It never trusts a forwarded identity header.
- Owns the job state machine, queue, workers, lease-based retries, and
  cancellation. Checkpoints are planned.
- Refreshes or exchanges within the granted ceiling directly with the IdP
  (planned; the first connector defines the persisted token contract).
- Calls internal systems directly with the job-scoped token (planned).
- Owns execution evidence and job metrics.
- Owns approval state and workflow: admission, decision, per-item decisions, worker
  consumption, revocation, expiry, outcomes, retention, and the connector checkpoint
  are wired. The dashboard is a thin client over the JSON read model.

### The data and tool layer

- Validates the token and enforces customer and record authorization.
- Emits data-access evidence.

### External egress

Workers call external APIs through a separate egress proxy that enforces an
allow-list, DLP, and its own audit. Internal proprietary calls go direct and do
not traverse the proxy. The egress proxy is not the gateway: ingress and egress
have different scaling, failure, and ownership profiles.

## Identity and lifetime

The gateway grants at admission; the IdP refreshes; the runtime uses. Why not
have the gateway broker every exchange: that would put the gateway inside the
lifetime of every job and make it authorization-server-adjacent. The gateway is
the door for *who may get what*, not the pipe for every refresh.

Revocation is part of the contract, not an assumption. A job whose user is
revoked must stop. v1 validates the access token at admission and treats its
expiry as the revocation SLA; step-boundary checks are not implemented and are
the gap to close before write tools. ADR 0010 records the admission-time
decision.

If the IdP cannot express `act`, an audience ceiling, and a refresh token on the
delegated grant, the gateway must broker every exchange. That is a fallback with
a named cost — job availability becomes coupled to the gateway — not a default.

## Job API

The control-plane contract is language-neutral: [`schemas/job-api.v1.yaml`](../../schemas/job-api.v1.yaml).
The runtime owns its transitions. The gateway does not proxy the API yet; the runtime
listener is internal and callers use it directly. The proxy is planned.

- `POST /jobs` → `202` with `Location`; `Idempotency-Key` makes retries safe.
- `GET /jobs/{id}` → status, progress, outcome.
- `DELETE /jobs/{id}` → cancellation.

States align with the evidence envelope's `outcome` vocabulary: `queued`
(`accepted`), `running` (`started`), `succeeded`, `failed`, `cancelled`,
`expired`. A streaming event endpoint is deferred; polling is enough for the
first slice.

## Evidence

Three sources, one join: gateway admission, runtime execution, and data access.
Both sides use the existing envelope in
[`schemas/evidence-event.v1.json`](../../schemas/evidence-event.v1.json), which
already carries `job_id`, `actor`, `request_id`, `trace_id`, and `span_id`.
Correlate on trace context plus `parent_request_id` and `job_id`. There is no
shared database.

The gateway's honest claim is "I admitted the job and enforced ingress policy."
It is not "I enforced every tool call." The runtime and data evidence fill that
gap, and the ADR says so rather than overclaiming.

## Tenancy

The tenant is the organization operating the deployment. Its customers are a
`customer_id` claim carried in the job token and enforced by the data layer.
Multi-tenant admin is deferred; the first deployment is one organization.

## Run identity

The runtime mints the durable `job_id` (UUID), unique by construction. The
gateway does not mint agent run ids. The gateway's `x-run-id` namespace becomes
principal-scoped so two users in one tenant cannot share a ledger run.

## Approvals

The runtime owns approval state and workflow. The gateway enforces the granted
ceiling at admission once admission lands. An approval is job-bound and action-bound:
it references the job and step for traceability and hashes the exact action payload so
it cannot be edited or replayed. Admission, the decision API, and worker consumption
are implemented, along with per-item decisions, revocation/expiry/outcome events,
retention, and the connector checkpoint. See [ADR 0012](0012-action-bound-approvals.md).
A real write connector still needs the deployment scope policy and audit review.

## Non-goals

- A gateway-owned job table or state machine.
- A shared gateway/runtime Postgres schema, or the gateway reading job tables.
- A gateway-minted agent run id.
- Runtime admin scopes.
- The gateway in the worker data path.
- Multi-tenant admin before the first slice works.
- A generic agent framework, model router, or plugin protocol.

## Consequences

- The gateway stays small. Its dependency on the runtime is a routed upstream,
  not a library.
- Long jobs do not depend on gateway uptime after admission.
- Evidence is correlated, not centralized. A trace query replaces a join table.
- The runtime must be a correct policy enforcement point for its own grants;
  conformance tests against the shared vocabulary are required.
- The gateway gives up the claim that it audits every data access. It gains a
  claim it can actually prove: admission and ingress policy.

## Revisit when

- The IdP cannot express the delegation ceiling; fall back to gateway-brokered
  exchange and record the availability cost.
- The gateway must answer job queries; then read an export, never the runtime's
  tables.
- Workers need external calls the egress proxy cannot express.
- Multi-tenant admin lands.
- Approvals must gate individual writes across services.
