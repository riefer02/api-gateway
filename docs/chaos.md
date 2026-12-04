# Chaos testing

The local chaos stack is documented in
[`deploy/chaos/README.md`](../deploy/chaos/README.md). It runs the gateway,
runtime, mock IdP, fault upstream, and Postgres in one Compose project with an
isolated volume.

```bash
just chaos-up
just chaos-smoke
just chaos-down
just alerts-check
```

## Release and queue checks

`just release-smoke` builds and boots the gateway and runtime images. It admits
an approval-gated single-page read through the gateway, confirms the downstream
request waits for a decision, and checks the persisted action result through the
approval feed. It also matches a gateway audit row to a persisted runtime
job by its response job ID and checks that a retry is classified as a replay.
The main-branch publish job runs this before publishing its images. Stack
integration repeats it nightly and on manual dispatch. Nightly and extended
manual runs also cover recovery, mixed-tenant
queueing, the old-to-new runtime rollout, logical restore, and the
[read-only staging proof](../deploy/staging/README.md).

Pull requests run both workspaces' Rust suites with Postgres, the six-case
reference evaluation included in the runtime tests, and the format,
architecture, dependency, schema, manifest, and alert checks. Fresh database
tests apply the forward migrations. Migration round-trips and held-out
evaluation run nightly and on manual CI dispatch.

`just queue-smoke` measures a quiet baseline and submits 1,024 requests to a
single tenant with a 1,000-job cap and a slow connector. Both replicas are
up. The test requires admission backpressure and two other-tenant jobs to
start within five seconds. The timing includes request admission and polling.
This is a fixture budget. Set a deployment SLO from representative load.
The queue-age alert warns when the oldest queued job exceeds 30 seconds for
five minutes. `just alerts-check` exercises its firing and clearing.

## Covered by the smoke suite

| Scenario | What it proves |
|---|---|
| Paginated read | cursor checkpoints, bounded pages, idempotency header on every call |
| 503 from upstream | transient classification, retry backoff, `max_attempts`, retry evidence |
| 400 from upstream | permanent failure is terminal, no retry burn |
| Oversized response | streaming cap fails closed before parsing |
| Self-approval | requester cannot approve their own action |
| Write-side effect | a killed fleet replays with the same idempotency key; the upstream records one effect |
| Multi-replica | three runtime workers process distinct jobs without duplicate effects |
| Approval expiry | a one-second TTL runtime expires the request and fails the job |
| Job retention | an aged terminal job is pruned by the one-second retention sweep |
| Prometheus | runtime scrape succeeds and the approval rule group loads |
| Gateway `/agent` | token exchange, dashboard relative paths, proxied approval API |
| Runtime restart | checkpoint survives a killed worker; recovery resumes from the cursor |
| Revocation | append-only revocation fails the waiting job |

## Learnings applied

- **Recovery is lease-bound, but execution is renewed.** A live worker renews
  its lease while the connector runs, so the lease can be much shorter than the
  job timeout. The chaos stack uses a 5-second lease to make crash recovery
  testable. Tune `RUNTIME_JOB_LEASE_MS` to the recovery SLO; the default is 60
  seconds. The smoke suite also runs a connector longer than its lease and
  asserts no duplicate effect.
- **Transient errors must not be terminal.** The fault upstream caught the
  original gap: connector 5xx/network failures were being failed permanently.
  They now requeue with jittered backoff and a durable `retry_at` gate.
- **Admin CLI and the gateway must share a database.** The chaos route is
  created by executing the admin CLI inside the gateway container so it sees the
  same `DATABASE_URL`. A host CLI pointed at the dev database would silently
  configure the wrong stack.
- **Test isolation is mandatory.** The chaos project uses its own Compose project
  name and Postgres volume. Without that, `down -v` can delete the developer
  database.
- **Route-table refresh is asynchronous.** A route created through the admin CLI
  is visible to the data plane after the refresh interval; smoke tests wait for
  it rather than racing.

## Not yet covered

- Alert-rule **firing**; the stack proves scrape and rule loading, not the
  notification path.
- Approval retention across a job with an aged approval row; job retention is
  exercised end to end, approval retention is covered by the DB tests.
- A real write connector's target-system idempotency. The chaos upstream
  simulates the boundary contract with its own effect ledger.
