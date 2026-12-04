# 0015 — Release and recovery controls

## Release

A push to `main` runs both workspace gates, then smoke-tests, scans, and
publishes the same gateway and runtime images. Publish records include a
commit tag, full image digests, signed build provenance, and SBOM attestations.
The scanner blocks fixable critical vulnerabilities. Rust advisory policy runs
in both workspace gates. Nightly source scanning, chaos, and restore drills
keep the pull request path short. Successful publication produces a paired
release candidate. A target deployment promotes the pair by digest after its
own canary. Its provisioning, credentials, and approvals belong to the operator.

## Database availability and rollout

Production verifies the Postgres hostname and certificate. Serving binaries
verify their embedded migration history in a read-only transaction by default.
Apply migrations with a separate schema-owning role using the candidate image.
Development still applies migrations during startup. The exact schema check
rejects an older binary on a newer schema, so incompatible upgrades need a
tested forward recovery or coordinated database recovery. Existing workers
must drain before enabling a different claim policy or execution provenance.

Gateway connections use bounded statements and locks. A lazy two-connection
pool isolates maintenance from the serving pool, at the cost of two additional
connections per replica. Both pools still share the database and cannot provide
availability during database failover. Token exchange fails fast at sixteen
in-flight exchanges per replica and backs off briefly after issuer errors.
Valid cached grants still work during cooldown. A 429 from the issuer slows
new exchanges across that replica, including unrelated audiences of that issuer.

## Tenant capacity

Admission limits queued work. Claim transactions serialize the capacity check
per tenant and use a fresh read-committed snapshot after taking the lock.
Workers claim the oldest runnable job from tenants with a free slot. A race
for the same tenant can defer a claim to the next poll. Running jobs count as
occupied until their state changes, including expired leases until the sweep.
The limit applies to durable claims. A target request that has already been
accepted may still complete after the runtime loses a claim. Keep limits
identical across replicas and below the total worker slots to reserve capacity.
This caps the throughput of a deployment with one tenant.

## Evidence and accounting

Job state changes write a lifecycle event in the same transaction into the
existing approval journal. The approval-only view preserves export contracts.
Events contain coordinates and state, and cover changes after the migration.
The journal follows job retention, so external archives must export before
pruning. Either database can lose commits beyond its recovery point, and a
retained independent archive or target receipt is needed to establish what
preceded the loss. Gateway access audit and live stdout remain best effort.
Reconciliation compares gateway rows and runtime jobs by tenant and runtime
job ID, and classifies replays separately. A lost gateway row can still
produce an unexplained runtime job. Independent reads can briefly disagree.

Invoice previews require a period inside configured call-ledger retention.
Closing an invoice stores the statement inputs and totals from that query in
one audited transaction. A repeated close returns the original. Archive raw
invoice inputs separately when downstream settlement requires line-level proof.
Snapshots preserve the result at closure and rely on the operator to confirm
that facts were available at that time, including after prior retention changes.

## Operations

Runtime retention deletes up to 100 eligible jobs per transaction with one
replica pruning at a time. Approval holds and unresolved effects still protect
jobs from pruning. Use available storage and job-age data to validate cleanup
throughput before enabling a large retention change. The runnable-age metric
excludes jobs in retry backoff and tenants already at their execution ceiling.
It supports queue-driven scaling after the cluster has a metrics adapter.
