# ADR 0011 — Independent Cargo workspaces per service

Status: accepted · 2026-12-02 · supersedes the workspace-layout paragraph of
[ADR 0010](0010-runtime-substrate.md)

## Context

ADR 0010 put the gateway and the runtime in one Cargo workspace with
`default-members` covering both. The services are separate deployables with
separate databases, failure domains, and release concerns. A shared workspace
quietly couples them:

- one lockfile, so a dependency change in one service re-resolves the other;
- one gate, so a runtime compile or test failure fails the gateway's gate and
  vice versa;
- one `cargo` command that hides which service is changing.

The contract between the services is `schemas/` (OpenAPI and JSON Schema), not
Rust code, so the build does not need to be shared to keep the contract.

## Decision

- The repository root is the gateway workspace (`api-gateway`). `runtime/` is
  excluded from it.
- `runtime/` is its own workspace (`api-runtime`) with its own
  `runtime/Cargo.lock`.
- There is no shared Rust crate. The contract is `schemas/`.
- Each service has its own gate: `just check` (gateway), `just
  check-runtime` (runtime), `just check-all` (both).
- CI has separate jobs and a separate Postgres database for the runtime
  (`api_runtime`, port `5433` in CI).
- The runtime's Postgres test runs in CI with `RUNTIME_DATABASE_URL`;
  `just test-db-runtime` is the local equivalent. `just check-runtime` is the
  fast gate and skips the DB test, so a DB-affecting change needs the explicit
  recipe.

## Consequences

- Dependency versions may diverge: the gateway can be on a different patch
  version than the runtime. That is intentional; each lockfile belongs to its
  service.
- Two lockfiles and two target directories. More disk, two commands, no shared
  compilation cache.
- The compiler no longer sees both sides of the contract, so conformance tests
  in the runtime are required. A shared Rust crate would hide the boundary
  rather than prove it.
- A runtime failure cannot break the gateway gate, and vice versa.

## Alternatives

| Alternative | Why not |
|---|---|
| **One workspace (ADR 0010)** | Couples dependency resolution and gates; the services are separate deployables |
| **Separate repositories** | Deferred: one clone and one contract document are still worth more than independent remotes for one team |
| **A shared Rust `contract` crate** | Makes the boundary a compile-time dependency and invites shared implementation; the contract is a document, not code |

## Revisit when

- The services need different owners or release cadences; then separate
  repositories and a versioned contract.
- Duplicated dependency declarations become a maintenance burden; then use
  `[workspace.dependencies]` inside each service, never across them.
- The contract needs generated types; generate per service from `schemas/`,
  never share a Rust crate.
