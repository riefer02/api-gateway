# Identity-provider token exchange and refresh

Status: research note for the job-scoped token contract. Revised 2026-12-02.

The question is narrow: if the gateway mints a delegated token for a job, can the
runtime rely on getting a **refresh token** from the exchange so a long job can
outlive the user's access token?

Short answer: **not portably.** The common denominator is a short-lived access
token, and refresh-on-exchange is provider-specific, opt-in, or absent.

## What the providers actually do

| Provider | Exchange grant | Refresh token from the exchange? | Delegation claims |
|---|---|---|---|
| **RFC 8693** | `urn:ietf:params:oauth:grant-type:token-exchange` | The RFC says a refresh token is typically **not** issued when exchanging one temporary credential for another. | `act`/`may_act` are defined for delegation. |
| **Keycloak** 26.2+ | Standard token exchange V2, RFC 8693, enabled by default. | Only if the client enables **Allow refresh token in Standard Token Exchange**; default is **No**. Delegated exchange is transient and returns no refresh token. Exchanged access-token expiry is capped by the subject token. | Delegation (`act`/`may_act`) is preview and needs consent. |
| **Auth0** | Custom Token Exchange and On-Behalf-Of use RFC 8693. | Custom Token Exchange can return a refresh token if `offline_access` is requested and allowed by the tenant/policy. | Delegation/actor support is newer and feature-gated. |
| **Okta** | On-Behalf-Of token exchange, RFC 8693. | **No** for service apps: `offline_access` and OIDC scopes are rejected, so no refresh token. | `act` chain, maximum depth 5. |
| **Microsoft Entra ID** | On-Behalf-Of, but **not RFC 8693**: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of`. | Only when `offline_access` is requested; the token is bound to the middle-tier client. | No standard `act`; different claim model (`azp`, `appid`, `oid`, `tid`). |
| **Google** | No standard RFC 8693 exchange; Cloud STS / service-account impersonation issues short-lived tokens. | No refresh token from the exchange. | No `act`. |
| **AWS Cognito** | No standard token-exchange grant. | Not applicable. | Not applicable. |

Sources:

- RFC 8693, OAuth 2.0 Token Exchange (refresh-token guidance).
- Keycloak, [Configuring and using token exchange](https://www.keycloak.org/securing-apps/token-exchange).
- Auth0, [A Developer's Guide to Flexible Token Exchange](https://auth0.com/blog/developers-guide-flexible-token-exchange-auth0) and On-Behalf-Of token exchange docs.
- Okta, [Set up OAuth 2.0 On-Behalf-Of Token Exchange](https://developer.okta.com/docs/guides/set-up-token-exchange/main/).
- Microsoft, [OAuth 2.0 On-Behalf-Of flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow).
- Google, Cloud OAuth / service-account impersonation docs.

## What this means for the contract

None of the admission-time grant below is implemented yet: the runtime API is called
directly today, the gateway does not mint job tokens or enforce a ceiling, and a
configured `/agent` upstream route only proxies the call. This is the target contract
referenced by [ADR 0008](adr/0008-agent-runtime-boundary.md).

**v1 should not depend on refresh.** The only portable contract is:

- A short-lived access token, audience-scoped to the connector, with read-only
  scopes and `sub` / `act` / `tenant` / `customer_id` / `parent_request_id` /
  `run_id`.
- The gateway mints it at admission; the runtime stores it encrypted with the job,
  never logs or serializes it, and deletes it with job retention.
- The token lifetime must cover the queue plus the configured job timeout. If the
  job outlives it, the job fails with `reauthorization_required` and evidence;
  it does not silently continue or reuse an expired credential.
- No refresh token is stored or requested in v1.

This is deliberately conservative: it works with Keycloak (default), Okta, the
RFC baseline, and short read-only jobs, without a provider capability matrix in
the hot path.

**Refresh is a v2 capability.** When the target IdP is known, add it behind a
per-deployment capability flag and record what the IdP actually issues:

- does the exchange return a refresh token, and under which client setting?
- is the refresh token bound to the actor client, the subject session, or both?
- does revoking the subject token revoke the exchanged refresh chain?
- can the runtime use it directly, or must the gateway broker the refresh?

Until those answers exist, persisting a refresh handle would be a promise the
runtime cannot keep on another IdP.

## Open decisions for the first connector

1. **Token TTL vs. queue time.** If admission mints the token, a long queue can
   expire it before a worker claims the job. Either bound the queue by the token
   TTL (and fail fast), or mint at claim time through a gateway/IdP exchange.
2. **`job_id` in the token.** The runtime mints `job_id`; the gateway does not
   know it at admission. Putting `job_id` in the token needs a two-phase
   admission (reserve the id, then mint) or a second exchange. v1 can join on
   `run_id` + `parent_request_id` and add `job_id` later.
3. **Token storage.** Encrypted column with a runtime key (`RUNTIME_CREDENTIAL_KEY`)
   and deletion at retention, or in-memory only and jobs are not restartable
   until claimed. The durable job contract argues for encrypted storage.
4. **Downscoping.** One connector audience and read-only scopes per deployment;
   never reuse the inbound gateway token.
