#!/usr/bin/env python3
"""Prove the read-only contract with Keycloak, PostgREST, and both Railgate images."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import time
from uuid import uuid4

from chaos_smoke import ROOT, create_job, http, wait_for, wait_job

ISSUER = "http://keycloak:8080/realms/railgate-proof"
IDP = "http://127.0.0.1:18085/realms/railgate-proof/protocol/openid-connect"
GATEWAY = "http://127.0.0.1:18086"
RECORDS = "http://127.0.0.1:18089/records"
COMPOSE = [
    "docker", "compose", "-p", f"railgate-staging-proof-{uuid4().hex[:8]}",
    "-f", "deploy/staging/compose.yml",
]


def compose(*args: str, check: bool = True) -> None:
    subprocess.run([*COMPOSE, *args], cwd=ROOT, check=check)


def login(user: str, scopes: str) -> str:
    status, value = http("POST", f"{IDP}/token", form={
        "grant_type": "password", "client_id": "proof-cli",
        "username": user, "password": "local-proof-user", "scope": scopes,
    })
    assert status == 200, f"Keycloak login failed ({status})"
    return value["access_token"]


def exchange(source: str, audience: str, scopes: str) -> str:
    access = "urn:ietf:params:oauth:token-type:access_token"
    status, value = http("POST", f"{IDP}/token", form={
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id": "gateway-broker", "client_secret": "local-proof-broker",
        "subject_token": source, "subject_token_type": access,
        "requested_token_type": access, "audience": audience, "scope": scopes,
    })
    error = value.get("error", "") if isinstance(value, dict) else ""
    assert status == 200, f"Keycloak exchange for {audience} failed ({status}, {error})"
    return value["access_token"]


def verify_claims(token: str, customer: str, scopes: set[str], audiences: set[str]) -> str:
    # Inspect claim contents. The services verify signatures on every request below.
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    aud = claims["aud"]
    assert set([aud] if isinstance(aud, str) else aud) == audiences, "unexpected token audience"
    assert set(claims["scope"].split()) == scopes, "unexpected granted scopes"
    assert claims["iss"] == ISSUER, "unexpected issuer"
    assert claims["tenant"] == "staging-tenant", "unexpected tenant"
    assert claims["customer_id"] == customer, "unexpected customer grant"
    assert claims.get("sub"), "the issuer did not include the subject"
    return claims["sub"]


def configure_route(
    name: str, origin: str, audience: str, exchange_scope: str,
    prefix: str, required_scopes: tuple[str, ...], methods: tuple[str, ...],
    rewrite: str | None = None,
) -> None:
    admin = ("exec", "-T", "gateway", "/usr/local/bin/api-gateway", "admin")
    compose(*admin, "upstream", "put", name, "--base-url", origin,
            "--audience", audience, "--exchange-scope", exchange_scope)
    extra = ["--rewrite", rewrite] if rewrite is not None else []
    method_args = [arg for method in methods for arg in ("--method", method)]
    scope_args = [arg for scope in required_scopes for arg in ("--scope", scope)]
    compose(*admin, "route", "put", name, "--prefix", prefix, "--upstream", name,
            *method_args, *scope_args, *extra)


def read_records(url: str, bearer: str, *, wait: bool = False) -> list[str]:
    deadline = time.monotonic() + (30 if wait else 0)
    while True:
        status, body = http("GET", url, token=bearer)
        if status == 200:
            return [record["id"] for record in body]
        error = body.get("error", body.get("code")) if isinstance(body, dict) else None
        if isinstance(error, dict):
            error = error.get("code")
        assert wait and status in {404, 503} and time.monotonic() < deadline, (
            f"authenticated record read failed ({status}, {error})"
        )
        time.sleep(0.25)


def prove() -> None:
    compose("up", "-d", "db", "keycloak")
    wait_for(f"{IDP}/certs")
    status, jwks = http("GET", f"{IDP}/certs")
    assert status == 200 and jwks["keys"], "Keycloak did not publish signing keys"
    os.environ["PROOF_JWKS"] = json.dumps(jwks)

    requested = "data:read runtime:jobs"
    first = login("customer-a", requested)
    second = login("customer-b", requested)
    limited = login("customer-a", "runtime:jobs")
    inbound_scopes = {"identity", "gateway-audience", "data:read", "runtime:jobs"}
    gateway_audiences = {"gateway-api", "gateway-broker"}
    subject = verify_claims(first, "customer-a", inbound_scopes, gateway_audiences)
    assert verify_claims(second, "customer-b", inbound_scopes, gateway_audiences) != subject

    scoped_records = exchange(first, "records-api", "records-audience data:read")
    assert verify_claims(
        scoped_records, "customer-a", {"identity", "records-audience", "data:read"}, {"records-api"}
    ) == subject
    no_read_scope = exchange(first, "records-api", "records-audience")
    assert verify_claims(
        no_read_scope, "customer-a", {"identity", "records-audience"}, {"records-api"}
    ) == subject
    runtime_token = exchange(first, "runtime-api", "runtime-audience data:read")
    assert verify_claims(
        runtime_token, "customer-a", {"identity", "runtime-audience", "data:read"}, {"runtime-api"}
    ) == subject

    os.environ["PROOF_RECORDS_ACCESS_TOKEN"] = scoped_records
    compose("up", "-d", "--build", "records", "gateway", "runtime")
    wait_for(f"{GATEWAY}/ready")
    wait_for("http://127.0.0.1:18088/ready")

    assert read_records(RECORDS, scoped_records, wait=True) == ["record-a"]
    assert http("GET", RECORDS, token=first)[0] == 401, "target accepted the gateway audience"
    assert read_records(RECORDS, no_read_scope) == [], "target ignored the read scope"
    configure_route("records", "http://records:3000", "records-api",
                    "records-audience data:read", "/restricted", ("data:read",), ("GET",), "/records")
    through_gateway = f"{GATEWAY}/restricted"
    assert read_records(through_gateway, first, wait=True) == ["record-a"]
    assert read_records(through_gateway, second) == ["record-b"]
    assert read_records(through_gateway + "?id=eq.record-b", first) == []
    assert http("GET", through_gateway, token=limited)[0] == 403, "gateway accepted missing read scope"
    print("Keycloak exchange and PostgREST customer isolation passed", flush=True)

    configure_route("runtime", "http://runtime:8081", "runtime-api",
                    "runtime-audience data:read", "/agent", ("runtime:jobs", "data:read"),
                    ("GET", "POST"))
    base = f"{GATEWAY}/agent"
    # Wait for the gateway to install the route using a read-only readiness probe.
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status, _ = http("GET", f"{base}/jobs/not-a-job", token=first)
        if status == 400:
            break
        assert status == 404, f"runtime route did not authorize the caller ({status})"
        time.sleep(0.25)
    else:
        raise AssertionError("runtime route did not converge")

    status, _ = http("POST", f"{base}/jobs",
                     {"type": "records.read", "input": {"tool": "list"}}, token=limited)
    assert status == 403, "job admission accepted missing read scope"

    job_id = create_job(first, "records.read", {"tool": "list", "limit": 5}, base)
    result = wait_job(first, job_id, {"succeeded", "failed"}, base=base)
    assert result["state"] == "succeeded" and result["customer_id"] == "customer-a", result
    assert "1 items across 1 page(s)" in result["outcome"], result

    wrong_partition = create_job(second, "records.read", {"tool": "list", "limit": 5}, base)
    rejected = wait_job(second, wrong_partition, {"succeeded", "failed"}, base=base)
    assert rejected["state"] == "failed" and rejected["error"]["code"] == "connector_failed", rejected
    assert "outside the connector data partition" in rejected["error"]["message"], rejected
    print("Gateway → runtime → PostgREST reference job and partition guard passed", flush=True)


if __name__ == "__main__":
    try:
        prove()
    except Exception:
        compose("logs", "--tail=30", "gateway", "runtime", "records", "keycloak", check=False)
        raise
    finally:
        compose("down", "-v", check=False)
