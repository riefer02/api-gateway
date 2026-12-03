# Read-only staging proof

Run `just staging-proof` to start this disposable stack, verify its contracts, and
tear it down. The stack uses the gateway and runtime images from this checkout,
Keycloak 26.3, PostgREST 13, and Postgres 18. It publishes loopback ports 18085,
18086, 18088, and 18089.

The proof obtains tokens for two synthetic customers from Keycloak, checks the
issued audience and scopes, and exercises the gateway's authenticated token
exchange. PostgREST validates the token for the data API and Postgres row-level
policy applies the tenant, customer, and read scope. The proof also submits a
job through the gateway and checks both a successful read and the reference
connector's partition restriction.

This stack uses a disposable realm, synthetic records, and a short-lived
fixture token for the runtime's fixed-partition provider. Use the organization's
IdP and target sandbox to validate the deployment's delegated connector grants,
downstream idempotency, and reconciliation before enabling writes.

[Keycloak standard token exchange](https://www.keycloak.org/securing-apps/token-exchange)
and [PostgREST authentication](https://docs.postgrest.org/en/v13/references/auth.html)
describe the external contracts the fixture uses.
