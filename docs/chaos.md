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

- **Recovery is lease-bound.** A killed worker is recovered when its lease
  expires, then the lease sweep requeues it. The chaos stack shortens the lease
  to 30 seconds so this is testable. The production default is 600 seconds; tune
  `RUNTIME_JOB_LEASE_MS` to the recovery SLO, and keep it above
  `RUNTIME_JOB_TIMEOUT_MS`. Lease renewal is not implemented yet; that is the
  next improvement for long jobs that need a short recovery bound.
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
