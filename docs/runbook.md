# Runbook

Operational procedures for the gateway. Every command assumes the same environment as the
server: at minimum `APP_ENV` and `DATABASE_URL`; production also needs `AUTH_PEPPER` and
`UPSTREAM_ALLOW_HOSTS`, and audience management needs the `OAUTH_*` block. The CLI talks to
Postgres directly and does not read admin tokens. It does **not** migrate automatically;
run `api-gateway admin migrate` explicitly (or let `serve` apply migrations on boot).
The shell examples use `$ADMIN`, `$TOKEN`, `$AUDITOR_TOKEN`, and `$METRICS_TOKEN`
from your environment; define them from `ADMIN_TOKENS`/`METRICS_TOKEN` first.
`$RUN_ID` is the caller's `X-Run-Id` value, not the gateway request id.

## Health

```bash
curl -sf localhost:8080/health   # process alive
curl -sf localhost:8080/ready    # route table fresh; database reachable (or cached)
curl -s -H "Authorization: Bearer $METRICS_TOKEN" localhost:8080/metrics \
  | grep -E 'gateway_(requests|circuit|upstream)'
```

`/ready` fails when the route table has not refreshed within its staleness window, when the
compiler rejected the current configuration, when OAuth readiness is enabled and
the replica has no usable JWKS, or when Postgres has been unreachable for longer
than the credential cache can cover. Set `OAUTH_JWKS_REQUIRED_FOR_READINESS=false` only when API-key traffic must stay
in rotation through an identity-provider outage. A short database blip is tolerated on purpose:
the process can still serve from cache, and draining the fleet would turn the blip into an
outage. It does **not** mean the process is unhealthy: keep it running so it can recover.

## Rotate a customer's key

```bash
api-gateway admin key rotate <key-id>
```

Issues a replacement with the same client, scopes, and remaining lifetime, then revokes the
old key in one transaction. An already-expired key is refused (`409`); issue a new key
instead. The token is printed once. If the old key is missing or already revoked, no
replacement is inserted, so you never leave an unprinted active key behind.

## Rotate the key pepper

Set the new value in `AUTH_PEPPER`, move the old value into `AUTH_PREVIOUS_PEPPERS`, and
roll the fleet. New keys use the new pepper; keys issued with the old one keep verifying.
Keep the old pepper until every API key issued under it has been rotated or revoked.
`AUTH_CACHE_TTL_SECS` is irrelevant here: the cached value is a verifier, and every cache
miss or restart must still derive it with the pepper the key was issued under. Removing
the entry earlier makes those keys fail immediately.

## Revoke access

```bash
api-gateway admin key revoke <key-id>
```

Immediate in this process and broadcast to every replica over Postgres `LISTEN/NOTIFY`.
The cache TTL (`AUTH_CACHE_TTL_SECS`) is only the fallback if a replica's listener drops.

Suspend a client or a whole tenant through the control plane. The change is audited and
invalidates that account's cached credentials on every replica immediately, so it does
not wait for `AUTH_CACHE_TTL_SECS`:

```bash
api-gateway admin client suspend acme-app
api-gateway admin tenant suspend acme
```

Reactivate with `client activate` / `tenant activate`. Both actions require the
`tenants:write` admin scope, and `tenant list` / `client list` require `accounts:read`.

Suspension applies to **every** auth method. API keys carry the account status in
the credential row; OAuth has no such row, so the gateway checks the account
status through the same cache and revokes it over the same channel. A tenant
that is suspended therefore stops OAuth traffic too, not only API-key traffic.
If a replica's listener is down, both fall back to `AUTH_CACHE_TTL_SECS`. Deleting an
OAuth-only tenant is not a suspension: the row is gone, unknown is active, and its
tokens are admitted again. Suspend before deleting, or revoke at the identity provider.

During a rolling upgrade, replicas still running the previous build do not understand the
`tenant:`/`client:` invalidation payloads; finish the rollout before relying on immediate
suspension across the fleet. Until then, those replicas fall back to
`AUTH_CACHE_TTL_SECS`.

## Revoke an OAuth user

The gateway does not hold a user directory. Disable the person in the identity
provider, and their access token stops working when it expires. Access-token
lifetime is the revocation SLA for JWT credentials; if the customer requires
immediate revocation, lower the token lifetime or add an introspection/revocation
check in front of sensitive routes, and accept the availability cost.

## JWKS outage or key rotation

Symptoms: OAuth requests return `503 service_unavailable`, logs mention
`JWKS unavailable`, or every token returns `401 invalid_token` after a rotation.

- A `503` means the gateway cannot fetch the issuer's key set and has no cached key
  for the token. Check `OAUTH_JWKS_URI` and the issuer's availability. Do not change
  the gateway's issuer/audience to "fix" an outage.
- An unknown `kid` triggers one refresh per cooldown (`10 s`). A rotation inside that
  window is delayed, not rejected forever.
- A matching cached key can serve requests during a background refresh. After
  `OAUTH_JWKS_MAX_AGE_SECS` (3600 by default), authentication fails closed until
  a refresh succeeds. Background refresh continues for replicas outside rotation.
- Check `gateway_oauth_jwks_age_seconds` and alert on
  `gateway_auth_failures_total{reason="oauth_unavailable"}`.

## Token exchange failure

Symptoms: a route with an audience returns `502 upstream_auth_failed`, or `503` on
the authorization server.

Check `OAUTH_TOKEN_ENDPOINT`, the client credentials, and whether the IdP permits
the `audience` and scope. The gateway never falls back to forwarding the inbound
token: that would be token passthrough. Failures are not retried as a tool call.

## Roll back a route change

Route versions are not kept as rows yet, so rollback means re-running the previous
definition. Keep route definitions in version control next to your deploy config:

```bash
api-gateway admin route put billing-v1 \
  --prefix /v1/billing --upstream billing --scope billing:read
```

A replica that fails to load a new table keeps serving the last good snapshot and logs
`route table refresh failed`. One invalid row rejects the whole snapshot, so remove or
disable the routes that reference a host before removing it from `UPSTREAM_ALLOW_HOSTS`,
and apply an `UPSTREAM_REQUIRE_HTTPS` change after the stored URLs satisfy it.

When editing an upstream over HTTP, omit the fields you do not mean to change.
`PUT /v1/upstreams/{id}` preserves the stored `timeout_ms`, `audience`, and
`exchange_scope`; an explicit `null` clears the audience or scope and stops token
exchange for that upstream. The CLI `upstream put` is a full definition and applies
its flag defaults.

## Circuit breaker stuck open

```bash
curl -s localhost:8080/metrics | grep gateway_circuit_open_total
```

The breaker re-probes after `CIRCUIT_COOLDOWN_SECS`. If it keeps reopening, the upstream is
still failing; fix the upstream or raise `CIRCUIT_FAILURE_THRESHOLD` temporarily. Restarting
the gateway also resets breakers, because they are in-process.

## Who changed what

```bash
api-gateway admin audit list --limit 50
curl -s "$ADMIN/v1/audit?limit=50" -H "Authorization: Bearer $TOKEN"
```

Rows carry the actor bound to the admin token, the action, the subject, the source IP, and
the request id from the response. Tokens can be scoped (`config:read`, `keys:write`, …), so
`actor` answers *who* and the token's scopes bound *what they could do*. A `route.put` row
includes the `sequence` policy when one is present, so a budget or flow-rule change is
visible in the control-plane trail.

## Audit integrity

```bash
api-gateway admin audit verify
```

Walks the control-plane chain from the oldest retained row and exits non-zero at the first
row that does not verify. Rows written before the chain (or by a replica that had not been
upgraded) are counted as outside the chain, not trusted. A mixed-version rollout can
therefore look like a break until every replica runs the current version: verify after the
upgrade, not during it. The chain is unkeyed and anchored at the oldest retained row, so it
detects edits and reordering, not a writer who recomputes the suffix or prunes the head.

Credential mutations queue their audit intent in `audit_outbox`. A row that fails five
times is left in place with `attempts` and `last_error` set, stops blocking later rows, and
raises `gateway_audit_outbox_dead_lettered_total`. Inspect it with:

```sql
SELECT id, actor, action, subject, attempts, last_error
FROM audit_outbox
WHERE attempts >= 5
ORDER BY id;
```

A backlog is `gateway_audit_outbox_pending`; it should return to zero within a second on a
healthy database.

## Decommission

Delete from the leaves up; foreign keys refuse to orphan rows, so a wrong order returns
`409` rather than losing data.

```bash
api-gateway admin route rm billing-v1
api-gateway admin upstream rm billing     # 409 while routes still reference it
api-gateway admin key revoke <key-id>
api-gateway admin client rm acme-app      # 409 while keys still exist
api-gateway admin tenant rm acme          # 409 while clients OR routes still exist
```

To take a route out of service without deleting it, re-register it disabled:

```bash
api-gateway admin route put billing-v1 --prefix /v1/billing --upstream billing --disabled
```

## Audit retention

`AUDIT_RETENTION_DAYS` (default 90) prunes `audit_events` at boot and every six hours. Set
it to `0` to keep everything forever, and make sure the table is backed up if you do.

Per-call data-plane audit is pruned separately by `DATA_AUDIT_RETENTION_DAYS`
(default 90). The synchronous call ledger uses the same window and prunes whole runs
(`call_ledger`, `run_state`, and `run_tools`) so a retained chain is always complete.
Watch `gateway_data_audit_dropped_total` and
`gateway_data_audit_write_failures_total`: a non-zero rate means the queue or the
database cannot keep up, and the audit trail has gaps. The ledger does not drop; a
ledger write failure is a denial and is visible as `gateway_sequence_denials_total`
with `rule="ledger_write_failed"`. Writers for one run are serialized in-process,
so a burst of parallel calls with the same `x-run-id` queues instead of exhausting
the optimistic retry budget; the database CAS remains the cross-replica guard.

Runtime approvals are not in the gateway database. Migration `0010_approvals` rejects
updates, and every approval row references `jobs` with `ON DELETE CASCADE`. A terminal
job is kept until both `RUNTIME_JOB_RETENTION_DAYS` and `RUNTIME_APPROVAL_RETENTION_DAYS`
(from the latest approval activity; default 90, `0` keeps them forever) have elapsed, then the
approval rows cascade. Export or archive approvals for a longer audit policy before
production write tools. The runtime has admission, decisions, per-item decisions, revocation, expiry,
outcomes, a dashboard, worker consumption, and the connector checkpoint (ADR 0012).

## Roll back a tool policy

Tool policy is part of the route row. A route PUT that omits `--tool-policy`, `--tenant`,
`--scope`, or the enable flags preserves the stored value; only an explicit value changes
it. To turn policy off:

```bash
api-gateway admin route put mcp \
  --prefix /mcp --upstream corp-mcp --method POST \
  --tool-policy '{"mode":"off","roles":{}}'
```

`off` stops inspecting MCP bodies; it does not widen route scopes. Prefer narrowing
the allow-list over turning policy off. A policy without a `sequence` object also removes
the ledger opt-in; omitting `--tool-policy` preserves the stored policy, including its
sequence block.

## Inspect data-plane audit

```bash
api-gateway admin audit data --limit 20
api-gateway admin audit data --limit 20 --tenant acme \
  --since 2026-11-01T00:00:00Z
curl -s "$ADMIN/v1/data-audit?limit=20&tenant=acme" -H "Authorization: Bearer $AUDITOR_TOKEN"
```

To keep reading older rows, pass the previous page's `next_cursor` back as `--cursor`
(HTTP: `cursor`). The listing is newest-first and keyset-paged, so rows written while you
page do not shift the boundary.

Rows carry identifiers and decisions, never payloads or tokens. `subject` is the
OIDC `sub`, not an email; resolve it through the IdP if a human-readable identity is
needed. Export rows to the customer's SIEM if the contract requires it.

## Call ledger and sequence policy

A route opts in with a `sequence` object inside its tool policy, and a request opts in
with a well-formed `X-Run-Id`. Both are required: without a run id the feature is off,
with no ledger row and no policy evaluation.

```bash
api-gateway admin route put mcp \
  --prefix /mcp --upstream corp-mcp --method POST \
  --tool-policy '{
    "mode":"allow_list",
    "roles":{"support":["search","read"]},
    "sequence":{
      "max_calls":40,
      "max_distinct_tools":8,
      "deny_after":[{"tool":"export_*","then":["outbound_*"]}],
      "unit_cost_micros":{"search":100,"*":1}
    }
  }'
```

The run is the only scope, so there is no `window` field. `max_calls` counts allowed
calls; v1 units are calls, so there is no separate unit limit. Rows written before this
release may carry the legacy `rule=max_units`; the migration folded the effective limit
(the smaller of `max_calls` and `max_units`) into `max_calls`.
`max_distinct_tools` and `deny_after` use the run's actual tool membership. A denial
writes a ledger row with its rule and never reaches the upstream. A JSON-RPC batch that
the **sequence policy** partially denies forwards only the allowed calls and returns
per-item errors for the rest. If the upstream answers that batch with non-JSON or a
non-2xx status, the gateway still returns a local response for every id, marking the
forwarded calls "may have executed". A batch that fails the **allowlist** or argument
validation is rejected whole and answers every request id; nothing executes. A ledger
write failure denies the call: evidence is not optional on an opted-in route.

Read one run's ledger:

```bash
curl -s "$ADMIN/v1/runs/$RUN_ID/ledger?tenant=acme&principal=oauth:user-1&limit=100" \
  -H "Authorization: Bearer $AUDITOR_TOKEN"
```

`tenant` and `principal` are required. The principal is the run namespace:
`oauth:<sub>` or `key:<client_id>`. A run under another tenant or principal is
`404`, never `403`. The listing is
oldest-first and keyset-paged by `seq`; pass the previous page's `next_cursor` back as
`cursor`. `audit:read` is a global admin scope: the `tenant` parameter scopes the query,
not the credential. Tenant-scoped admin roles remain future work (ADR 0002).

Verify a run or every run in a tenant:

```bash
api-gateway admin ledger verify --tenant acme --principal "$PRINCIPAL" --run "$RUN_ID"
api-gateway admin ledger verify --tenant acme
```

`--principal` is the OAuth subject (`oauth:<sub>`) or the API-key client id
(`key:<client_id>`); a run id is unique only inside `(tenant, principal)`. Both commands
exit non-zero at the first break and print the tenant, principal, run, and `seq` that
failed. A tenant walk checks runs in `(principal, run_id)` order and stops at the first
broken run, so the reported break is deterministic. A run removed by whole-run retention between listing
and verification is skipped and counted as such, not reported as a break. The check
covers: the first row links to genesis, every `seq` increments by one, every
`prev_hash` matches the preceding `chain_hash`, every recomputed `chain_hash` matches its
row, the final row matches `run_state.last_seq`/`last_hash`, the derived
`calls`/`units`/`distinct_tools`/`cumulative_cost_micros` counters match the rows, and
`run_tools` membership matches the distinct allowed tools and their first `seq`. A
deleted middle row, a deleted tail, an edit, a reorder, a `seq` gap, a counter edit, or a
membership edit is a break.

`gateway_ledger_chain_breaks_total` is incremented by the verification path. There is no
background verifier; if you want an alert, schedule `admin ledger verify` and scrape the
process that runs it, or add a verifier as a separate task.

If it reports a break:

1. Stop treating that run's ledger as evidence. Do not "repair" the chain by recomputing
   hashes in place; that destroys the only signal you have.
2. Preserve the database state before any retention job runs: take a snapshot or export
   the affected `(tenant_id, principal, run_id)` rows from `call_ledger`,
   `run_state`, and `run_tools`.
3. Compare the first break with the audit rows for the same request ids and with the
   upstream's own logs. The chain is unkeyed and lives beside the rows it covers; a
   database writer can recompute a suffix, so the break is evidence of an inconsistency,
   not proof of who caused it.
4. If the break is a missing tail, check whether the run was pruned as a whole. Whole-run
   retention removes `run_state` too; a surviving `run_state` with missing rows is not
   retention.
5. Rotate or restrict database credentials before restoring from a trusted backup, and
   export the ledger to an append-only sink if the incident scope includes database write
   access.

Ledger retention follows `DATA_AUDIT_RETENTION_DAYS` and deletes whole runs, not rows. A
run older than the window disappears with its `run_state` and `run_tools`, so every
retained chain starts at `seq = 1`. Reusing the same `X-Run-Id` after retention starts a
new chain; that is deliberate, not a continuation.

## Roll back below this release

`routes.tenant_id` and `tool_policy` are security attributes that older binaries do not
understand. A mixed-version rollout or a rollback below this release can serve a
tenant-bound MCP route to every tenant and ignore tool policy. Treat this release as
**forward-only** unless this query returns zero:

```sql
SELECT count(*) FROM routes
WHERE tenant_id IS NOT NULL OR tool_policy->>'mode' <> 'off';
```

If it is non-zero, drain the old version, remove or re-scope those routes deliberately,
and only then roll back. The schema down migration drops `data_audit_events`; export it
first. Rolling back below this release also drops `call_ledger`, `run_state`, and
`run_tools`; export the ledger first if it is evidence.

The sequence policy shape is forward-only too. An older admin binary writes `window` with
every sequence policy, and this release rejects that field. Finish the rollout before
changing a sequence policy; a policy written by the old binary would fail route compile.

The audit chain tolerates one rolling-upgrade shape. A replica from before the `chained`
marker writes a valid `row_hash` but leaves `chained=false`; the verifier treats it as a
legacy hashed row, verifies its contents, and continues. A row with **no hash** after the
chain has started is still a break — that is the shape a blanked hash produces. Finish the
rollout so new rows carry the marker, and run `admin audit verify` afterwards.

## Roll out run grants and action receipts

Complete the gateway rollout before configuring `sequence.require_run_grant` or
`max_cost_micros`. A gateway that predates these fields rejects policies containing
them. The issuer controls `railgate_run_id`. End each grant before ledger retention
can remove its run, and apply the budget consistently across governed routes.
Configured costs are admission charges. Provider billing and execution order
belong to the downstream system.

Each runtime replica serves the job API and runs workers. Roll the runtime
replicas against their existing Postgres database. The queue and approval
history live there. The gateway can roll independently. Keep the same tenant
job limit and approval configuration on every runtime replica during the rollout.

### Upgrade across migration 0020

A legacy job is any job admitted by a binary that did not record caller scopes.
This includes jobs submitted to an old replica while the new version is rolling
out. A fresh installation has no such jobs. The submission pause below is
specific to crossing this migration.

1. Pause regular job submissions before the upgrade. Keep the existing API
   available for reading job status and deciding approvals. Point
   `RUNTIME_DATABASE_URL` at the target runtime database and run
   `just runtime-rollout-status`. It reports queued, running, and
   approval-waiting jobs without recorded scopes, grouped by type and state.
2. Let the old workers finish eligible work. Resolve held approvals or record
   which jobs will need fresh admission. Run the status command again while
   submissions are still paused and account for any remaining rows before
   rolling the replicas. New workers refuse new scoped dispatch for legacy jobs
   with `approval_scope_changed`. A retry with the old idempotency key returns the
   original job. For a fresh submission, use a fresh key and acquire any
   required approval. Verify previous target effects before resubmitting work
   that may already have dispatched.
3. Roll the replicas, let old workers shut down gracefully, then confirm every
   replica is on the new version before enabling new approval operations or
   changing policy. Run the configured-target canary and resume producers.

Adding a new approval gate requires a fresh admission for previously ungated
queued jobs of that type. Runtime migrations have a five-minute statement
deadline and a five-second lock deadline. Rehearse against a recent snapshot
if the target has a large approval history. In a local checkout, run
`just test-runtime-rollout` to exercise the previous and current images with
actual in-flight and approval-waiting jobs on a disposable database.

The previous runtime image rejects the upgraded schema on startup. Prefer a
forward fix once migration 0020 has run. If a database rollback is necessary,
pause runtime traffic and workers, export the approval feed and reconciliation
receipts, and account for jobs and target effects after the chosen recovery
point. Recover the database to a compatible version before starting old binaries.
Reversing migrations 0019 and 0021 leaves affected consumptions without a
confirmed result in the approval records. For a gateway rollback, remove the
new policy fields before replacing the binaries.

## Back up and restore

Back up Postgres on a schedule and test a restore into an empty database before relying on
it. The gateway and runtime databases are independent: a gateway restore does not restore
jobs or approvals, and vice versa.

- Gateway: `data_audit_events`, `audit_events`, `api_keys`, `clients`, `tenants`,
  `upstreams`, `routes`, and, when a route opts into a sequence policy, `call_ledger`,
  `run_state`, and `run_tools` must be in the same snapshot. A ledger restored without its
  `run_state` cannot verify the chain.
- Runtime: restore jobs, approvals, events, consumptions, checkpoints, and the
  runtime evidence journal from the same snapshot. With physical recovery, start archiving
  from an empty cursor if the archive was ahead of the recovery point. Deduplicate
  by `event_id`.
- After a restore, run `api-gateway admin ledger verify --tenant <id>` for every tenant
  with sequence routes and compare the restored audit head with the last exported row.
- Prefer point-in-time recovery for the ledger and approvals because their
  continuity depends on the recovery point.

After a logical runtime restore to a different Postgres cluster, keep runtime
writers and archive readers paused. The restored feed contains transaction
IDs from the source cluster. Reassign them on the destination as the table owner.

```bash
psql "$RUNTIME_DATABASE_URL" -X -v ON_ERROR_STOP=1 \
  -f scripts/rebase-runtime-approval-feed.sql
```

The repair preserves event IDs and payloads. Clear the saved archive cursor,
then resume export when the runtime is back and deduplicate by `event_id`.
Before starting a runtime that can write to a target, use target-side history
to account for actions that may have executed after the recovery point. Once
the runtime is up, verify archive pagination and check the reconciliation queue.
Run `just test-runtime-restore` to rehearse this on fresh clusters.

For a deployment recovery drill, record a probe job's ID, submission time,
terminal state, journal event IDs, and target receipt in an independent archive.
After a fault or point-in-time restore, stop writes, compare both restored
databases and the target with that archive, and classify missing events by
recovery point. Measure time until the configured-target canary passes and
the newest transaction recovered on each database. Compare those results with
the deployment's chosen recovery targets before enabling write connectors.

To replay retained job lifecycle events without using stdout, grant a private
export role `SELECT` on `job_lifecycle_evidence` and run:

```bash
python3 scripts/export_job_evidence.py --tenant <tenant> --after <cursor>
```

Start at `0:0`. Append by `event_id` and advance the saved cursor only after the
archive confirms the page. Comparisons should allow for a running transaction
and gateway audit delivery. Retention removes journal rows with the job, so
schedule export and check cursor progress before those rows expire.

## Rotate an admin token

`ADMIN_TOKENS` is read at boot. Add the new `name:token` entry alongside the old one,
roll the fleet, switch callers, then remove the old entry and roll again. A token removed
from the list stops working only after the process restarts; revoke any credential the old
token could reach in the same window. The audit actor is the entry's name, so keep names
stable across a rotation.

## Recover a stuck approval queue

`GET /approvals?limit=...` is the pending queue; `/dashboard` is the same read model.
Check `runtime_approvals_requested_total` against `runtime_approvals_consumed_total` and
`runtime_jobs_failed_total{code="approval_expired"}`.
The expiry sweep fails `awaiting_approval` jobs once the request TTL passes and emits
`runtime.job.approval_expired`. If a request was decided but its job did not resume, look
for a lost lease (`runtime_leases_lost_total`) or a failed `decide_and_resume`; the
approval decision is committed once, so retry the decision endpoint only after reading the
record. Use `GET /approvals/export` for a snapshot and `GET /approvals/events`
for continuous archiving. Save the event cursor after committing each page to
the destination. An empty page can reflect an open database transaction. Retry
with the same cursor.

Use `GET /approvals/reconciliation` to find terminal jobs with unresolved
consumptions. Filter by `job_id` when investigating a specific cancellation or
`approval_outcome_unknown` failure. Retention holds the job and its approval
history until all attempts are resolved. Older transient-failure receipts still
leave the result uncertain. The worker stops for review if the connector
cannot safely repeat the action.

Confirm that the original attempt can no longer execute and verify the action ID
against the target's execution or deduplication history. A tenant approver other
than the requester can then submit the attempt number, `executed` or
`not_executed`, and a reason to
`POST /approvals/{approvalId}/items/{actionId}/reconcile`. Use identifiers in the
reason and keep credentials and target payloads out. The receipt preserves the
job's terminal state. Escalate if the target cannot establish the result.

## Run the configured-target release canary

Use a short-lived bearer token for a dedicated read-only fixture partition.
Set `RUNTIME_CANARY_TOKEN` through the deployment's secret mechanism. Point the
canary at the gateway's configured runtime route to exercise token exchange,
job admission, worker dispatch, and the connector read.

```bash
python3 scripts/runtime_canary.py \
  --base-url https://gateway.example/agent \
  --expected-outcome 'list: 1 items across 1 page(s)'
```

The canary fails if the job ends in failure, produces an unexpected outcome, or
exceeds the deadline. The staging proof uses the same canary with Keycloak and
PostgREST.

## Operate output accounting and quality

Use `admin accounting artifact` with a tenant, principal, and batch when an
output is observed. Supply `--job-id` for runtime work and an opaque
`--external-ref` when needed. Use `admin accounting attempt` with the same
batch key and the source run and sequence to copy each ledger attempt.
Link the attempt with `--artifact` when the output is known. The command
returns the source `ledger_id` for evidence checks. Use
`admin accounting report` to read totals and per-artifact costs.

To investigate a tagged output, read its `runtime_job_id` from the artifact
report and select that row's `provenance` from the runtime's `jobs` table,
matching the artifact's tenant as well as its job ID.
Keep tagged jobs on replicas with the same execution identifiers until they
finish. If a revision changes while jobs are queued, the worker reports
`execution_config_changed` and those jobs need fresh admission.

Use `admin accounting spend-limit` to schedule a principal cap for tomorrow
UTC. Use `admin accounting price` for a dated agreement and
`admin accounting invoice` with one unit kind and a closed UTC period.
Use `--close` to save the priced units and total while the underlying facts
are retained. Later reads with the same period and invoice day return the
saved invoice. If the retention window has passed and no snapshot exists,
recover the facts from an archive before issuing an invoice.
For an erroneous ledger sequence, submit a correction to
`POST /v1/ledger/corrections` with a named operator token granted
`ledger:correct`. Use the existing ledger read endpoint to obtain the
exact sequence and hash, then read the filed correction by ID.

Schedule `scripts/reconcile_services.py` after the audit pipeline has flushed.
Configure the two database connections, one dedicated job-admission route,
and the retained-since cutoffs for each service. Inspect both lists and counts
before enabling `--alarm`. Explicit refund and non-billable dispositions
can be passed as a JSON array of tenant, request ID, and category records
with keys `tenant_id`, `request_id`, and `category`.

For runtime-linked artifacts, schedule
`python3 scripts/score_runtime_quality.py --tenant <tenant>` after midnight UTC
with read access to both databases and the gateway admin binary available.
The adapter uses retained successful runtime outcomes and linked ledger IDs.
For other outputs, schedule `api-gateway admin quality score --tenant
<tenant>` and pipe a JSON array from the deployment's output source into stdin.
Each element needs `artifact_id` and `output`, where the reference output is
an object with a `summary` string. Include `evidence_refs` as an array of
source ledger IDs. The nightly command rejects missing or repeated
observations and scores yesterday by default. Use `quality queue` to read
assignments, `quality review` for human verdicts, and `quality trend` for
ninety days of coverage and rates. Keep observation payloads out of files
and logs. Use reason codes and opaque reviewer identifiers.

## Database outage

Symptoms: `/ready` returns 503, authenticated requests return `503 service_unavailable`,
logs show `credential store query failed`.

The route table keeps serving from memory, and the credential cache keeps working for its
TTL. Neither is a substitute for the database. Restore Postgres; the pool reconnects on its
own.

Routes without a `sequence` policy keep proxying from the in-memory route table and the
credential cache. Routes that opt into the ledger fail closed while the database is
unavailable: the call is denied with a JSON-RPC error and an audit row carrying
`sequence_rule="ledger_write_failed"`. That is deliberate; a call with no evidence is the
thing the ledger exists to prevent.

## Overload

Symptoms: `429` and `503` rates rising, `gateway_request_duration_seconds` climbing.

Shedding is the intended behaviour. Check whether the cause is traffic (raise
`RATE_LIMIT_*`) or a slow upstream (breaker opens, `gateway_upstream_requests_total` shows
5xx). Do not disable limits to "fix" an upstream problem.

## Graceful restart

`SIGTERM` stops accepting connections and drains for `SHUTDOWN_DRAIN_SECS` (25 s default).
Orchestrators must allow a matching grace period; the compose file uses 30 s. A drain
timeout logs `drain timed out; exiting with connections still open` and exits 0.

## Runtime

The agent runtime (`runtime/`) is a separate service with its own database and metrics.
It validates tokens itself against the IdP's JWKS. Its API is exposed on its own
listener; the gateway can proxy it as a configured `/agent` upstream route with OAuth
exchange. The gateway does not interpret job state.

The job API and the operations surface are separate listeners. `RUNTIME_BIND` carries
`/jobs` and `/approvals`; `RUNTIME_OPS_BIND` carries `/health`, `/ready`, `/metrics`, and
`/dashboard`. Only the API listener is reachable through `/agent`, and the operations
service/policy should be private to monitoring and operators. On a single-listener local
run, leave `RUNTIME_OPS_BIND` unset.

- **Cold start / JWKS outage.** `/ready` returns 503 when the replica has no usable
  key set. Background refresh continues through an outage. At
  `RUNTIME_JWKS_MAX_AGE_SECS` (3600 by default), authentication fails closed until
  refresh succeeds. Check `runtime_jwks_age_seconds`, the API's 503 count, and pod logs.
- **Database outage.** `/ready` also depends on the store ping. Statements are bounded by
  `statement_timeout` 15 s and `lock_timeout` 5 s; a stuck pool shows `runtime_store_errors_total`.
- **Queueing.** All unfinished jobs count against the tenant cap, including jobs
  awaiting approval and delayed retries. New submissions at capacity return
  `429 tenant_job_limit`. Check `runtime_oldest_queued_seconds` and connector
  latency before raising the cap.
- **Leases.** The default lease is 60 s and the worker renews it every 20 s while a
  connector runs; the sweep runs every 30 s. A crashed worker is recovered after the
  lease expires. Under a healthy database and available workers, the sweep can
  release the claim within lease + sweep. `RUNTIME_JOB_LEASE_MS` and
  `RUNTIME_LEASE_SWEEP_MS` tune that SLO.
- **Shutdown.** `SIGTERM` stops the listener, signals workers immediately, and shares one
  `RUNTIME_SHUTDOWN_DRAIN_MS` budget across HTTP drain and in-flight jobs. A job that
  outlives it recovers by lease; its next claim increments `attempts`. A deploy can
  therefore consume one attempt, and `runtime_jobs_failed_total{code="max_attempts"}`
  means a job survived too many deploys without completing.
- **Evidence.** One raw JSON envelope per stdout line, independent of `RUST_LOG`.
  Export committed job and approval evidence from Postgres for recovery. Use
  `runtime_evidence_emitted_total` to monitor the separate live stdout stream.
- **Retention.** `RUNTIME_JOB_RETENTION_DAYS` deletes terminal jobs and their idempotency
  keys. A replay after retention starts a new job by design.
- **Cancellation.** The job owner with the original customer grant or a tenant
  approver can cancel idempotently. The worker observes the lost claim at lease
  renewal. The target can still complete an external request it accepted.
- **Approvals.** The domain/store, `0010_approvals`/`0012_approval_lifecycle`,
  `awaiting_approval`, admission policy, pending/per-job/decision/revoke endpoints,
  expiry sweep, append-only outcomes, dashboard, worker consumption, per-item decisions,
  approval retention, and the connector checkpoint are in place. A real write connector
  still needs the deployment scope policy and audit review (ADR 0012).
- **Migration.** The runtime uses its own database. Production startup verifies
  the schema history. Run `api-runtime migrate` with the candidate runtime image
  and a separate migration credential first.

## Deploy checklist

1. `just check-all` is green (gateway, runtime, and schemas).
2. Use the [release procedure](#publish-and-promote-a-release). Apply migrations
   separately, then verify schema history with the serving roles.
3. `AUTH_PEPPER`, `ADMIN_TOKENS`, and `METRICS_TOKEN` come from the secret store, never
   from the image. Production rejects a short admin token and a missing metrics token.
4. `UPSTREAM_ALLOW_HOSTS` is non-empty in production. `UPSTREAM_REQUIRE_HTTPS` stays true
   unless the upstream is internal and the network is the boundary. Both production
   database URLs use `sslmode=verify-full` and a trusted CA.
5. `ADMIN_BIND` is loopback or private. A wildcard/public bind requires
   `ADMIN_ALLOW_PUBLIC_BIND=true` and a NetworkPolicy or mesh in front of it.
6. `/ready` is in the load balancer; `/health` is the liveness probe.
7. Scrape `/metrics` from the monitoring network only.
8. `TRUSTED_PROXIES` names the edge proxy's actual address on the network the
   gateway sees. Verify it end to end: send a request through the edge and confirm
   the audit row (or the upstream's `X-Forwarded-For`) shows the caller, not the
   proxy. If it shows the proxy, every caller shares one per-IP bucket and the audit
   address is wrong.
9. If OAuth is enabled, `OAUTH_AUDIENCE` is this endpoint's unique audience, the
   issuer metadata advertises PKCE `S256`, and `/.well-known/oauth-protected-resource`
   is reachable without a token.
10. `CORS_ALLOWED_ORIGINS` lists exact browser origins (if any); server-to-server
    connectors do not need it. A wildcard is rejected at boot. If OAuth is enabled,
    allow egress from the gateway to the IdP's `OAUTH_JWKS_URI` and
    `OAUTH_TOKEN_ENDPOINT` on 443; a default-deny NetworkPolicy will otherwise block
    every OAuth request.
11. `DATA_AUDIT_ENABLED` is true and the data-audit tables are in the backup set. If any
    route uses a `sequence` policy, include `call_ledger`, `run_state`, and `run_tools`
    in the backup set too, and schedule `admin ledger verify` at least as often as the
    retention window.
12. Tool policies are `off` or an explicit allow-list; a route left in `off` mode
    is a deliberate decision, not an oversight.
13. The runtime has its own database and migrations. Run `just test-migrations-runtime`
    before deploying, set `RUNTIME_DATABASE_URL` independently of `DATABASE_URL`, and
    allow egress to the IdP's JWKS URL and the connector host from the runtime pod.
    `RUNTIME_APPROVAL_TYPES` is empty until an approval policy is configured.
14. Back up the runtime job and approval tables. Archive `GET /approvals/events`
    before enabling a write connector, and keep the archive within approval retention.
    Verify target-side idempotency and reconciliation in the target sandbox.
15. A configured production reference connector requires
    `RUNTIME_CONNECTOR_TENANT` and `RUNTIME_CONNECTOR_CUSTOMER`. If a static read
    credential is explicitly enabled, bind its origin and permissions to that
    partition. Use delegated credentials for writes.

## Publish and promote a release

Merging to `main` runs CI and publishes a commit-tagged pair after both Rust
gates and image smoke tests pass. The publish job scans the same images and
creates signed provenance and SBOM attestations. Its step summary records the
gateway and runtime digest references. Use those references as the release
manifest. A GitHub Release can link a version tag to the same tested commit.

Configure a `main` ruleset in GitHub to require a pull request and the fast CI
checks. Keep extended stack and source scanning workflows on their nightly
schedule. Set each package's intended registry visibility when it first exists.

1. Record the running digest pair, database recovery points, and configuration
   versions. Verify the candidate digest attestations against the repository.
2. Restore a recent snapshot in the target's rehearsal environment. Measure
   lock waits while applying migrations from the candidate images. Verify
   old and new API behavior across the transition. Record whether the prior
   binary starts against the resulting schema and measure recovery if it cannot.
3. Pause producers and drain incompatible work when changing admitted scopes,
   provenance, connector permissions, or claim policy. Keep the previous
   serving workloads running only if the rehearsal proved compatibility.
4. Run `api-gateway admin migrate` and `api-runtime migrate` as one-off jobs
   with schema-owner database credentials. Serving credentials need read access
   to `_sqlx_migrations` and the appropriate table privileges. Check the
   post-migration schema from the new images with those serving credentials.
5. In the deployment pipeline, run the configured-target canary against the
   candidate route before promoting traffic. Check edge client attribution,
   private operations endpoints, and queue age. Record the digest pair and
   canary output in the deployment log.
6. If the canary fails, halt promotion. Use the recorded rollback when the
   previous schema and image pair are compatible. Otherwise pause writes,
   recover forward or restore to the rehearsed recovery point, and reconcile
   against the archive and target receipts before reopening submissions.
