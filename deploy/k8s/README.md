# Kubernetes manifests

Apply order: `configmap.yaml`, `secret.yaml` (from `secret.example.yaml`),
`deployment.yaml`, `service.yaml`, `scaling.yaml`, `networkpolicy.yaml`. The runtime
has the same set in `runtime.yaml` and `runtime-scaling.yaml`.

Before applying, replace the placeholders that make the sample fail closed:

- **Images.** `ghcr.io/example/*` must point at your registry.
- **Secrets.** `secret.example.yaml` is a shape, not a value. Set
  `DATABASE_URL`, `AUTH_PEPPER`, `ADMIN_TOKENS`, `METRICS_TOKEN`, and the runtime
  `RUNTIME_DATABASE_URL` from your secret manager.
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
- **Limits.** `RATE_LIMIT_REPLICAS` matches the HPA maximum; per-replica limits are
  divided by it. This is an approximation, not a shared limiter.

The manifests are a production-shaped baseline, not a turnkey deployment. Run
`just check-all` and the migration checks before applying.
