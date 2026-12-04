# Kubernetes manifests

Apply order: `configmap.yaml`, `secret.yaml` (from `secret.example.yaml`),
`deployment.yaml`, `service.yaml`, `scaling.yaml`, `networkpolicy.yaml`. The runtime
has the same set in `runtime.yaml` and `runtime-scaling.yaml`.

Before applying, replace the placeholders that make the sample fail closed:

- **Images.** Set the paired digest references from the release workflow.
  Run the [migration and canary steps](../../docs/runbook.md#publish-and-promote-a-release)
  with the same pair.
- **Secrets.** `secret.example.yaml` is a shape, not a value. Set
  `DATABASE_URL`, `AUTH_PEPPER`, `ADMIN_TOKENS`, `METRICS_TOKEN`, and the runtime
  `RUNTIME_DATABASE_URL` from your secret manager. Use `sslmode=verify-full`.
  For a private CA, mount its trust bundle and point `sslrootcert` at that file.
- **Identity provider.** `RUNTIME_ISSUER` and `RUNTIME_JWKS_URL` are examples. Add the
  IdP's CIDR to the runtime NetworkPolicy egress placeholder; a public issuer is not a
  pod IP. Without it `/ready` stays `503`.
- **Upstreams.** `UPSTREAM_ALLOW_HOSTS` names internal hosts. Add an `ipBlock` rule for
  every external upstream and keep `UPSTREAM_REQUIRE_HTTPS` true.
- **Client address.** `TRUSTED_PROXIES` must name the ingress controller's pod CIDR, or
  every caller shares the ingress pod's rate-limit bucket.
- **Operations listener.** Probes and `api-runtime-metrics` use port 8082
  (`RUNTIME_OPS_BIND`); keep it private to monitoring and operators. Only the job API on
  8081 is exposed through the gateway.
- **Limits.** `RATE_LIMIT_REPLICAS` matches the gateway HPA maximum. Set the
  same runtime admission and running limits on every replica. Allow up to 12
  Postgres connections per gateway replica and 10 per runtime replica at the
  sample settings, plus surge replicas, migrations, and operator sessions.
- **Placement.** Both deployments require two eligible worker nodes for their
  minimum replica count. Use a zone-spread overlay when the production cluster
  spans zones and rehearse losing one node while jobs and requests are active.
- **Scaling.** The sample HPAs use CPU. With a Prometheus-to-Kubernetes metrics
  adapter, export `max(runtime_oldest_runnable_seconds)` as an external metric
  and merge [the optional queue scaling patch](runtime-queue-scaling.patch.yaml)
  into the runtime HPA. CPU remains a second signal. Check ramp-up,
  stabilization, Postgres pool headroom, and the effect of tenant caps before
  raising the HPA maximum.
- **Reference connector.** Configure both `RUNTIME_CONNECTOR_TENANT` and
  `RUNTIME_CONNECTOR_CUSTOMER` when enabling it in production. Scope the origin
  and its read credential to that partition.

The manifests are a production-shaped baseline, not a turnkey deployment. Run
`just check-all` and the migration checks before applying.
