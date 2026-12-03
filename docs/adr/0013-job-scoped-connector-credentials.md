# ADR 0013 — Job-scoped connector credentials

Status: accepted · 2026-12-02 · the `CredentialProvider` seam, static development
provider, and redaction/failure tests are implemented. The production adapter waits on
the first IdP/write connector.

## Context

The runtime currently ships a read-only HTTP reference connector with one dedicated
read-only token. Production refuses that shared-token model unless the operator sets
`RUNTIME_CONNECTOR_ALLOW_STATIC_TOKEN=true`. That is acceptable for the reference
connector and unacceptable for a write connector or a multi-tenant deployment.

A connector credential must not be:

- an admin or control-plane credential;
- injected by the job input or editable by the caller;
- copied into evidence, checkpoints, logs, or error bodies;
- a long-lived service token shared by every job.

## Audience and the egress proxy

The **audience is the connector's resource server** (the upstream API), not the egress
proxy. RFC 9700 and RFC 8707 treat the audience as the resource that validates the token
and enforces its scopes. An egress proxy is a network/enforcement hop, not the resource
being called. It should pass the token through, validate it if it is an enforcement
point, or authenticate the worker with its own mTLS/service credential; it should not
require the upstream token to name the proxy as an audience. A second audience for the
proxy would weaken the single-resource boundary and make replay across upstreams easier.

If the proxy performs record-level authorization for the upstream, it can validate the
upstream audience and scopes without becoming the audience. Keep worker→proxy
authentication separate from user→upstream authorization.

## Decision

1. **The gateway grants at admission; the runtime uses.** The gateway exchanges the
   caller's credential for a runtime-audience token carrying the user as `sub`, the
   runtime as `act`, the tenant/customer claims, and a connector audience/scope ceiling.
2. **The runtime resolves per-job credentials through a seam.** Add a
   `CredentialProvider` used by connectors. The connector receives a credential handle
   or short-lived token for the current job; it never reads a global connector token.
3. **No raw credential is persisted.** The runtime stores a job-bound grant or an
   encrypted/opaque refresh handle with a lifetime no longer than the job. If the IdP
   cannot express `act`, an audience ceiling, and a refresh handle, the gateway brokers
   every exchange instead. That is a fallback with a named availability cost.
4. **Step boundaries revalidate.** The provider checks expiry and revocation before a
   connector call. A write connector does not run on an expired or revoked grant.
5. **Static service tokens are development-only.** The reference connector may use
   `RUNTIME_CONNECTOR_TOKEN` in development or with an explicit production override
   and a fixed tenant/customer partition. A write connector must use delegated access.
6. **Credential material is redacted.** `Debug`, evidence, metrics labels, and errors
   carry identifiers and status only. A connector error must strip request URLs and
   tokens before logging.

## Ownership

| Concern | Gateway | Runtime | IdP |
|---|---|---|---|
| Caller authentication | Owns | Validates its token | Issues |
| Job grant / exchange | Owns at admission | Uses | Issues |
| Per-step refresh | — | Owns | Issues |
| Revocation | Signals at admission | Checks at step boundaries | Source of truth |
| Connector credential use | — | Owns, via provider | — |

## Current implementation

- `CredentialProvider` and `StaticTokenProvider` live in `runtime/src/credentials.rs`.
- The reference connector asks the provider once per `run` and checks credential expiry
  before sending. It never stores a global token on the connector.
- The static provider is development/reference only. The production guard in
  `runtime/src/config.rs` requires a fixed tenant/customer for the reference
  connector and refuses a static token unless explicitly acknowledged.
- Tests cover per-job provider calls, expired/revoked/unavailable credentials, and
  redaction.

## Consequences

- The runtime needs a provider implementation, grant persistence, and tests for
  expiry, revocation, audience mismatch, and redaction.
- The first write connector cannot ship until the provider is wired and the IdP
  supports the chosen exchange/refresh shape.
- The reference connector and its static-token guard remain a development path, not
  the production write path.
- This ADR does not choose a secret manager or encryption scheme; that is a deployment
  decision recorded with the provider implementation.

## Open questions

1. Does the chosen IdP support refresh-on-exchange, or must the gateway broker every
   exchange?
2. Is the connector credential audience the upstream API, the egress proxy, or both?
3. Where is the encrypted grant held: runtime Postgres, an external vault, or a
   short-lived in-memory cache after admission?
