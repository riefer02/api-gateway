# Local chaos stack

A self-contained local stack for the gateway, runtime, mock IdP, and a
fault-injecting JSON upstream.

```bash
just chaos-up       # build and start db, mock IdP, upstream, runtime, gateway
./scripts/chaos_smoke.py
just chaos-down     # remove containers and the chaos database volume
```

Ports:

| Service | Host port | Purpose |
|---|---|---|
| gateway | 8080 | data plane and `/agent` proxy |
| runtime | 8081 | job/approval API and `/dashboard` |
| mock IdP | 8099 | password tokens and RFC 8693 exchange |
| fault upstream | 18080 | connector target and `/__chaos` control |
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

The smoke script asserts pagination, idempotency headers, transient retry
budget, permanent 4xx failure, oversized response rejection, self-approval
rejection, checkpoint resume across a runtime restart, and revocation.

The stack runs under the `api-gateway-chaos` Compose project with its own
Postgres volume and host port, so `chaos-down` cannot wipe the normal dev
database. It is development-only: the mock IdP is fixed-key, the connector uses
its explicitly acknowledged static read-only token, and `UPSTREAM_EGRESS` is
opened for the loopback upstream.
