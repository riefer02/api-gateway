# Local chaos stack

A self-contained local stack for the gateway, runtime, mock IdP, fault upstream,
Prometheus, and an extra runtime replica. It composes on top of the root file and
therefore needs the same `.env` as `docker compose up` (copy `.env.example` first).

```bash
just chaos-up
just chaos-smoke
just chaos-down
just alerts-check
```

Ports:

| Service | Host port | Purpose |
|---|---|---|
| gateway | 8080 | data plane and `/agent` proxy |
| runtime | 8081 | job/approval API |
| runtime ops | 8082 | probes, metrics, and `/dashboard` |
| runtime-expiry | 18083 | short-TTL approval/expiry test API |
| mock IdP | 8099 | password tokens and RFC 8693 exchange |
| fault upstream | 18080 | connector target and `/__chaos` control |
| Prometheus | 19090 | scrape and rule evaluation |
| Postgres | 15433 | isolated chaos database and volume |

The upstream is controlled at runtime:

```bash
# ok, slow, status, redirect, bad_json, oversized, repeat_cursor,
# huge_cursor, missing_items
curl -s -X POST http://127.0.0.1:18080/__chaos \
  -H 'content-type: application/json' \
  -d '{"mode":"ok","pages":3,"page_size":2}'
curl -s http://127.0.0.1:18080/__stats
```

The smoke suite covers pagination, idempotency keys, transient retry budgets,
permanent 4xx failures, oversized responses, self-approval, revocation, write
side-effect deduplication after a fleet kill, multi-replica duplicate work,
approval expiry, job retention, Prometheus scrape/rules, gateway proxy, and
checkpoint resume after a runtime restart.

Run `just test-runtime-rollout` with the chaos stack down to rehearse migration
0020 against a separate, disposable database. The drill builds the previous
runtime from Git history, drains its in-flight job after the new replica comes
up, and checks how approval-waiting legacy work is handled. It also checks that
the old image refuses to restart against the upgraded schema.

The stack runs under the `api-gateway-chaos` Compose project with its own
Postgres volume and host port, so `chaos-down` cannot wipe the normal dev
database. It is development-only: the mock IdP is fixed-key, the connector uses
its explicitly acknowledged static read-only token, and `UPSTREAM_EGRESS` is
opened for the loopback upstream.
