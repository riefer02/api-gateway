# api-runtime

The durable agent runtime. It is a separate service from `api-gateway`: its own
Cargo workspace, its own `Cargo.lock`, its own database, its own gate. There is
no shared Rust code; the contract is [`schemas/`](../schemas).

- Boundary: [`docs/adr/0008-agent-runtime-boundary.md`](../docs/adr/0008-agent-runtime-boundary.md)
- Substrate: [`docs/adr/0010-runtime-substrate.md`](../docs/adr/0010-runtime-substrate.md)
- Workspaces: [`docs/adr/0011-independent-cargo-workspaces.md`](../docs/adr/0011-independent-cargo-workspaces.md)
- Job API: [`schemas/job-api.v1.yaml`](../schemas/job-api.v1.yaml)

## Module map

```text
src/
├── domain/     # pure: Job, JobState, the transition table, action intents and hashes
├── contract/   # wire DTOs, evidence envelope, schema conformance tests
├── store/      # JobStore + ApprovalStore ports; Postgres and in-memory adapters
├── auth.rs     # TokenValidator port + JwtValidator/StaticValidator
├── auth/jwks.rs # JWKS cache, signature/issuer/audience validation
├── engine.rs   # Connector port + Unconfigured/Echo adapters
├── connector.rs # Read-only HTTP JSON connector with checkpointed pagination
├── evidence.rs # EvidenceSink port + raw stdout adapter
├── worker.rs   # claim, execute, transition, emit
├── api.rs      # HTTP adapter; uses contract, not domain rows
├── config.rs   # every setting, validated and tested
├── bin/mock_idp.rs # development-only IdP; feature-gated, never in the image
└── main.rs     # composition only
```

`fixtures/` holds the public development key used by the mock IdP and the JWKS
tests.

`domain` does no I/O and does not know about HTTP or SQL. `contract` is the
runtime's projection of `schemas/`; a test checks the evidence envelope's
required fields against the checked-in JSON Schema. Adapters depend inward.

## Run locally

```bash
just db-up            # gateway Postgres from compose.yml
just db-up-runtime    # creates the separate api_runtime database
export RUNTIME_DATABASE_URL=postgres://api_gateway:...@127.0.0.1:5432/api_runtime
export RUNTIME_AUDIENCE=runtime
# Either a real IdP, or the local one: `just mock-idp` in another terminal.
export RUNTIME_ISSUER=http://127.0.0.1:8099
export RUNTIME_JWKS_URL=http://127.0.0.1:8099/jwks
cd runtime && cargo run
```

Migrations under `runtime/migrations` apply on boot. The gateway never reads
this database.

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `RUNTIME_DATABASE_URL` | required | The runtime database; must be `postgres://` or `postgresql://`. There is no fallback to the gateway's `DATABASE_URL`. |
| `RUNTIME_BIND` | `127.0.0.1:8081` | Job/approval API listener |
| `RUNTIME_OPS_BIND` | unset | Separate listener for `/health`, `/ready`, `/metrics`, and `/dashboard`; keep it off the API prefix |
| `RUNTIME_AUDIENCE` | required | Audience the access token must carry |
| `RUNTIME_ISSUER` | required | Expected `iss` |
| `RUNTIME_JWKS_URL` | required | `https://` or `http://` JWKS endpoint |
| `RUNTIME_CLOCK_SKEW_SECS` | `30` | Validation leeway; maximum 300 |
| `RUNTIME_JWKS_TTL_SECS` | `300` | Key age at which background refresh begins |
| `RUNTIME_JWKS_MAX_AGE_SECS` | `3600` | Maximum usable age of cached signing keys |
| `RUNTIME_TENANT_CLAIM` | `tenant` | Claim mapped to the job tenant |
| `RUNTIME_CUSTOMER_CLAIM` | `customer_id` | Claim mapped to the data partition |
| `RUNTIME_PARENT_REQUEST_CLAIM` | `parent_request_id` | Claim mapped to the gateway request |
| `RUNTIME_SCOPE_CLAIM` | `scope` | Space-delimited scope claim (for example Entra uses `scp`) |
| `RUNTIME_ROLES_CLAIM` | `roles` | Role/group claim used for approver authorization |
| `RUNTIME_APPROVAL_TYPES` | empty | Comma/space-separated job types that require approval |
| `RUNTIME_ACTION_SCOPES` | empty | `job.type=scope scope,...` scopes bound to that job type's action |
| `RUNTIME_APPROVAL_RISK` | `artifact_write` | Risk class recorded on the job action |
| `RUNTIME_APPROVAL_TTL_SECS` | `86400` | Approval lifetime; 1..=604800 seconds |
| `RUNTIME_APPROVER_ROLE` | `approver` | Role required to list or decide approvals |
| `RUNTIME_REQUIRED_SCOPES` | empty | Scopes every admission token must carry |
| `RUNTIME_MODEL_ID`, `RUNTIME_PROMPT_REVISION`, `RUNTIME_TOOL_POLICY_VERSION` | unset | Optional execution identifiers. Set all three together on every upgraded replica. Tagged jobs dispatch under the same tuple. |
| `RUNTIME_APPROVAL_RETENTION_DAYS` | `90` | Approvals outlive the job by this long; `0` keeps jobs with approvals forever |
| `RUNTIME_CONNECTOR_BASE_URL` | unset | Reference connector origin; unset means `UnconfiguredConnector` |
| `RUNTIME_CONNECTOR_COLLECTION_PATH` | `/records` | Allow-listed collection path appended to the origin |
| `RUNTIME_CONNECTOR_TOKEN` | unset | Dedicated read-only bearer token; never an admin token. Production requires the explicit override below |
| `RUNTIME_CONNECTOR_ALLOW_STATIC_TOKEN` | `false` | Allow a static read credential on a partitioned production connector |
| `RUNTIME_CONNECTOR_TENANT` and `RUNTIME_CONNECTOR_CUSTOMER` | unset | Fixed data partition. Required when a reference connector is configured in production |
| `RUNTIME_CONNECTOR_MAX_RESPONSE_BYTES` | `1048576` | Hard response cap per page |
| `RUNTIME_CONNECTOR_TIMEOUT_MS` | `30000` | Per-request timeout before the worker timeout |
| `RUNTIME_WORKER_ID` | `runtime-<pid>` | Lease owner shown in the database |
| `RUNTIME_WORKER_CONCURRENCY` | `4` | Jobs executed concurrently per process |
| `RUNTIME_DB_MAX_CONNECTIONS` | `10` | Pool size; must exceed the worker concurrency |
| `RUNTIME_TENANT_JOB_LIMIT` | `1000` | Maximum queued, delayed, running, and approval-waiting jobs combined per tenant, shared across replicas. Use the same value on all replicas. Replays still work at capacity. |
| `RUNTIME_TENANT_RUNNING_LIMIT` | `4` or the lower admission cap | Maximum running jobs per tenant across replicas. Use the same value everywhere and keep it below the total worker slots to reserve capacity for other tenants. |
| `RUNTIME_WORKER_IDLE_MS` | `1000` | Idle sleep between queue polls; jittered |
| `RUNTIME_JOB_TIMEOUT_MS` | `300000` | Per-job execution timeout |
| `RUNTIME_JOB_LEASE_MS` | `60000` | Claim lease; the worker renews it while executing, so it can be shorter than the timeout |
| `RUNTIME_LEASE_SWEEP_MS` | `30000` | How often expired claims are requeued |
| `RUNTIME_MAX_ATTEMPTS` | `3` | A poison job fails after this many claims |
| `RUNTIME_JOB_RETENTION_DAYS` | `30` | Terminal jobs older than this are deleted; `0` keeps them |
| `RUNTIME_RETENTION_INTERVAL_MS` | `21600000` | How often the job/approval retention sweep runs |
| `RUNTIME_MAX_BODY_BYTES` | `1048576` | Admission body ceiling |
| `RUNTIME_SHUTDOWN_DRAIN_MS` | `25000` | In-flight work budget after a shutdown signal |
| `RUNTIME_WORKER_STALE_MS` | `600000` | `/ready` fails when the worker heartbeat is older; must exceed `RUNTIME_JOB_TIMEOUT_MS` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | OTLP/gRPC span export; logs and stdout evidence when unset |
| `APP_ENV` | `development` | Evidence `environment` |
| `RUNTIME_DB_MIGRATE_ON_STARTUP` | `true` in development, `false` in production | Apply migrations at boot or verify an explicitly migrated schema. Run `api-runtime migrate` as the migration role. |

A claim carries a fencing token. A worker that resumes after its lease expired
gets `LeaseLost` and cannot overwrite the live attempt's terminal state.

## Approval workflow

`domain/approval.rs` and `store/approval.rs` implement immutable action intents,
payload-bound canonical hashes, approval requests and items, decisions, and
consumptions, with migration `0010_approvals` and append-only triggers. The job
state machine has `awaiting_approval`; `AdmissionStore` inserts the job, action,
and request in one transaction, and `decide_and_resume` appends the decision and
moves the job to queued/failed in one transaction.

The API gates a configured job type, exposes the pending queue and per-job
history to an approver role, and accepts allow/deny decisions. `RUNTIME_ACTION_SCOPES`
binds required scopes to the action payload, so an approval cannot add authority the
caller did not already hold at admission. The worker consumes and dispatches each
approved action separately. It records a confirmed per-action result before moving on
or finishing the job. A non-replay-safe action without confirmation produces
`outcome_unknown` and stops the job for reconciliation. `RUNTIME_APPROVAL_TYPES` turns the gate on;
`RUNTIME_APPROVER_ROLE` names the approver role; the mock IdP issues `approver` by
default. The approver role grants access to approval records throughout its tenant.
Job owners need the original effective customer grant to read, replay, or cancel.
An idempotent replay preserves the original admission scopes and emits no new admission
evidence. Workers check current required scopes and the configured approval gate before
dispatch. If the job's original scopes or its approval do not cover the current policy,
it fails with `approval_scope_changed` or `approval_required` and needs a new admission.
Jobs created before migration 0020 have no recorded scopes. They can dispatch work that
requires no scopes and meets the current approval policy.

Expiry, revocation, and outcomes are append-only events. An approver can revoke a
request; a waiting or queued job fails with `approval_revoked`. Revoking a request whose
job is already running records the event and returns `409`. A consumption committed
before revocation may still dispatch. Later actions must pass the revocation check.
The expiry sweep fails overdue `awaiting_approval` jobs. Consumption also fails an
expired approval with `approval_expired`. `RUNTIME_APPROVAL_RETENTION_DAYS`
keeps approval rows after the job would otherwise be pruned.

An unresolved consumption holds its job and approval history past retention, including
after cancellation. Tenant approvers can list terminal jobs with unresolved attempts
at `GET /approvals/reconciliation` and record a verified result at
`POST /approvals/{id}/items/{actionId}/reconcile`. The receipt goes into the approval
history and event feed. See the verification procedure in the
[runbook](../docs/runbook.md#recover-a-stuck-approval-queue).

`GET /approvals/export` pages snapshots of approval records by request creation time.
For an incremental archive, use `GET /approvals/events` and save the last event's
`cursor` after committing the page to the destination. Deduplicate by `event_id`.
Later decisions, consumptions,
and results get new cursors. Events follow approval retention. Keep the archive
consumer within that window. The feed waits for older database transactions before
advancing past newer commits.

`GET /dashboard` on the operations listener serves a dependency-free console over the
same JSON endpoints. It prompts for a bearer token and keeps it only in page memory; it
is a read model plus the decision/revoke actions, not a second source of truth. With
`RUNTIME_OPS_BIND` set, `just runtime-route` proxies only the job API under `/agent`;
the dashboard stays on the private operations port and never crosses the gateway.

Per-item manifest decisions are available at
`POST /approvals/{id}/items/{actionId}/decision`; the request decision remains the
release gate and an item denial blocks that action at consumption.

A connector can return `NeedsApproval` with planned actions. The worker parks the
running job, creates the request, and releases the lease. Each approved action is
dispatched through `run_approved` with a stable action ID for downstream deduplication.
Retries skip confirmed actions. Read-only steps and replay-safe actions retry transient
failures with bounded backoff. Manifest actions finish individually. A replay-safe
single action can checkpoint across connector calls. The dashboard is available behind the gateway `/agent`
route when token exchange is configured (see `docs/chaos.md`). Approval rows still
cascade after approval retention; export or archive them before production write
tools (ADR 0012).

## Credential provider

Connectors request credentials through `CredentialProvider` in
`runtime/src/credentials.rs`. The reference connector uses `StaticTokenProvider` with
a read-only credential. With a fixed partition the provider refuses jobs whose tenant
or customer differs from the configured values. Scope the upstream origin and credential
to the same partition. A multi-customer deployment or production write connector needs
the job-scoped exchange/refresh adapter in
[ADR 0013](../docs/adr/0013-job-scoped-connector-credentials.md).

## Reference connector

The first connector is a deliberately small read-only HTTP JSON client. It is
enabled by `RUNTIME_CONNECTOR_BASE_URL`; without it the runtime uses
`UnconfiguredConnector` and fails every job honestly. It accepts only:

```json
{"tool":"list","limit":50}
{"tool":"search","q":"needle","limit":50}
{"tool":"get","id":"record-1"}
```

The upstream is the configured origin plus `RUNTIME_CONNECTOR_COLLECTION_PATH`.
`list` and `search` expect `{"items":[...],"next_cursor":"..."}`. A non-null
cursor becomes a durable checkpoint and the next page is fetched on resume; the
connector never accumulates all pages in memory. `get` appends a validated id to
the collection path. There is no caller-supplied host, path, method, or redirect:
the client is GET-only and follows no redirects.

`RUNTIME_CONNECTOR_TOKEN` must be a dedicated read-only service credential. The
connector sends it as `Authorization: Bearer …` and also sends an
`Idempotency-Key` derived from the job, tool, and cursor. The real connector must
do the same downstream: the runtime gives at-least-once execution, so the
external system owns deduplication for side effects.

## Mock identity provider (development only)

`just mock-idp` starts a loopback-only IdP with a fixed development key. It
serves discovery, a JWKS, a `password` grant for local users, and the RFC 8693
token-exchange grant the gateway uses in development; the runtime validates tokens
from the same issuer.

It is a **development fixture**, not a model of the gateway's production exchange:
it performs no client authentication, enforces no scope ceiling or audience grant,
and accepts the audience and scope the caller asks for. Never deploy it.

```bash
just mock-idp
# issuer: http://127.0.0.1:8099
# jwks:   http://127.0.0.1:8099/jwks
# token:  http://127.0.0.1:8099/token
```

Get a user token:

```bash
curl -s -X POST http://127.0.0.1:8099/token \
  -d grant_type=password -d username=user-1 \
  -d audience=http://127.0.0.1:8080/mcp
```

Exchange it for a runtime/data audience:

```bash
curl -s -X POST http://127.0.0.1:8099/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$USER_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=runtime -d scope=data:read
```

The exchanged token keeps the user as `sub`, sets `act.sub=api-runtime`, and
carries `tenant`, `customer_id`, and `parent_request_id`. Point the runtime at it
with `RUNTIME_ISSUER=http://127.0.0.1:8099` and
`RUNTIME_JWKS_URL=http://127.0.0.1:8099/jwks`; point the gateway at it with the
commented `OAUTH_*` block in `.env.example`.

Configuration: `MOCK_IDP_BIND`, `MOCK_IDP_ISSUER`, `MOCK_IDP_GATEWAY_AUDIENCE`,
`MOCK_IDP_RUNTIME_AUDIENCE`, `MOCK_IDP_TENANT`, `MOCK_IDP_CUSTOMER`,
`MOCK_IDP_SCOPE`, `MOCK_IDP_ROLES` (space-delimited, default `approver`),
`MOCK_IDP_TOKEN_TTL_SECS`, and `MOCK_IDP_ALLOW_REMOTE`. The
key lives in [`fixtures/`](fixtures/) and is public by design. The chaos stack sets `MOCK_IDP_QUEUE_PROBE_TENANT` to give its
fixed `queue-probe` test subject a separate tenant for the mixed-load check.

Not implemented here: refresh tokens and job-bound claims (`job_id`, `run_id`).
Those belong to the job-scoped token contract that lands with the first
connector. The provider survey behind that decision is in
[`docs/idp-token-exchange.md`](../docs/idp-token-exchange.md).

## Telemetry and lifecycle

- `/health` is liveness; `/ready` checks the store, the worker heartbeat, and
  that a JWKS key set has loaded; `/metrics` is Prometheus. With
  `RUNTIME_OPS_BIND` set, these and `/dashboard` are served only on that listener.
- Metric names live in `src/metric_names.rs` with the `runtime_` prefix.
- Evidence is one raw JSON envelope per stdout line; `RUST_LOG` cannot silence
  it. When `OTEL_EXPORTER_OTLP_ENDPOINT` is set, the runtime also exports a
  `runtime.job` span parented to the gateway's admission trace; evidence keeps
  the parent IDs so the join works without span export.
- `runtime_oldest_queued_seconds` is the age of the oldest queued job, including delayed
  retries. The per-tenant admission cap reserves capacity until a job becomes terminal.
- Each worker is supervised: an unexpected exit restarts it. The heartbeat is
  touched every iteration; a long job is bounded by the job timeout, which is
  validated below the stale threshold.
- `SIGTERM` or Ctrl-C drains open HTTP connections and stops new claims, then
  waits for in-flight jobs up to `RUNTIME_SHUTDOWN_DRAIN_MS`; leftover leases
  recover.
- A stale JWKS is served through an IdP outage while one throttled background
  refresh runs. Once the configured maximum age is reached, validation fails closed and readiness fails until refresh succeeds.
- `expired` is reserved for a queue-age policy; v1 does not emit it.

## Container

```bash
docker build -f runtime/Dockerfile runtime -t api-runtime:dev
docker run --rm api-runtime:dev --version
docker run --rm --env-file .env api-runtime:dev
```

The image is a distroless build of the runtime binary; the gateway image is a
separate build because the lockfiles and sources are separate.

## Chaos

`deploy/chaos/README.md` runs the gateway, runtime, mock IdP, and a fault-injecting
upstream locally. `scripts/chaos_smoke.py` covers transient retry, pagination,
checkpoint restart, self-approval, revocation, and the gateway proxy. See
[`docs/chaos.md`](../docs/chaos.md) for the current limits.

## Test

```bash
just check-runtime     # fmt, clippy, tests, dependency policy
just test-db-runtime   # the same tests with RUNTIME_DATABASE_URL required
just test-migrations-runtime
just test-runtime-restore
just test-runtime-rollout
```

The fast gate skips the Postgres store tests when `RUNTIME_DATABASE_URL` is absent.
`test-db-runtime` requires a separate runtime database. The migration check uses
retained jobs and approval records, and the restore drill starts two temporary
Postgres containers to replay a restored approval feed.

## Deliberately stubbed

- `engine::UnconfiguredConnector` fails every job when no connector origin is
  configured. The read-only HTTP reference connector is the first real adapter.
- Approval admission, decisions, per-item decisions, revocation, expiry, outcomes,
  dashboard, retention, progress checkpoints, and the connector checkpoint are wired.
  The egress proxy is not. A real write connector still needs the deployment scope
  policy and audit review.
- Cancellation marks the job cancelled and invalidates the claim. The worker observes
  claim loss at renewal. An external system may still complete a request it accepted.
- Job-scoped delegated tokens and refresh handles are unresolved until the production
  IdP and connector are chosen.
