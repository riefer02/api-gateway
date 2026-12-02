#!/usr/bin/env python3
"""Local chaos smoke for the API gateway + runtime stack.

It deliberately uses the root Compose file plus `deploy/chaos/compose.yml`, so
the services see the same DNS, ports, and container lifecycle a deployment
would. The script is intentionally assertion-first: a scenario passes only when
the job state, approval state, and upstream call history agree.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = [
    "docker",
    "compose",
    "-f",
    "compose.yml",
    "-f",
    "deploy/chaos/compose.yml",
]
RUNTIME = "http://127.0.0.1:8081"
GATEWAY = "http://127.0.0.1:8080"
IDP = "http://127.0.0.1:8099"
UPSTREAM = "http://127.0.0.1:18080"

# The host admin CLI constructs the same Config as the gateway container, so it
# needs the OAuth block to validate an upstream audience.
os.environ.update(
    {
        "OAUTH_ISSUER": "http://mock-idp:8099",
        "OAUTH_AUDIENCE": "http://gateway:8080/mcp",
        "OAUTH_JWKS_URI": "http://mock-idp:8099/jwks",
        "OAUTH_RESOURCE": "http://gateway:8080/mcp",
        "OAUTH_AUTHORIZATION_SERVERS": "http://mock-idp:8099",
        "OAUTH_SCOPES_SUPPORTED": "runtime:jobs data:read",
        "OAUTH_TOKEN_ENDPOINT": "http://mock-idp:8099/token",
        "OAUTH_CLIENT_ID": "mock-client",
        "OAUTH_CLIENT_SECRET": "mock-secret",
        "OAUTH_DEFAULT_TENANT": "acme",
    }
)


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        cwd=ROOT,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def compose(*args: str) -> subprocess.CompletedProcess:
    return run(*COMPOSE, *args)


def http(
    method: str,
    url: str,
    body: dict | None = None,
    token: str | None = None,
    form: dict | None = None,
) -> tuple[int, object]:
    data = None
    headers = {"accept": "application/json"}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["content-type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    if token:
        headers["authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            value = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            value = raw.decode(errors="replace")
        return error.code, value


def http_raw(url: str, token: str | None = None) -> tuple[int, str]:
    headers = {"accept": "*/*"}
    if token:
        headers["authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.read().decode(errors="replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")


def wait_for(url: str, timeout: float = 90) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, _ = http("GET", url)
            if 200 <= status < 500:
                return
        except OSError:
            pass
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {url}")


def token(user: str, audience: str) -> str:
    status, value = http(
        "POST",
        f"{IDP}/token",
        form={"grant_type": "password", "username": user, "audience": audience},
    )
    assert status == 200, value
    return value["access_token"]


def chaos(mode: str, **values) -> None:
    status, value = http("POST", f"{UPSTREAM}/__chaos", {"mode": mode, **values})
    assert status == 200, value


def reset() -> None:
    status, value = http("POST", f"{UPSTREAM}/__reset")
    assert status == 200, value


def stats() -> dict:
    status, value = http("GET", f"{UPSTREAM}/__stats")
    assert status == 200, value
    return value


def create_job(user_token: str, job_type: str, input_value: dict) -> str:
    status, value = http(
        "POST",
        f"{RUNTIME}/jobs",
        {
            "type": job_type,
            "input": input_value,
        },
        token=user_token,
    )
    assert status == 202, (status, value)
    return value["id"]


def get_job(user_token: str, job_id: str) -> dict:
    status, value = http("GET", f"{RUNTIME}/jobs/{job_id}", token=user_token)
    assert status == 200, (status, value)
    return value


def wait_job(
    user_token: str,
    job_id: str,
    states: set[str],
    timeout: float = 60,
) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = get_job(user_token, job_id)
        if last["state"] in states:
            return last
        time.sleep(0.5)
    raise AssertionError(f"job {job_id} stayed {last['state']}: {last}")


def wait_approval(approver_token: str, job_id: str) -> dict:
    deadline = time.time() + 30
    while time.time() < deadline:
        status, records = http(
            "GET", f"{RUNTIME}/jobs/{job_id}/approvals", token=approver_token
        )
        assert status == 200, records
        if records:
            return records[0]
        time.sleep(0.5)
    raise AssertionError(f"no approval for {job_id}")


def scenario(name, fn):
    print(f"\n=== {name} ===", flush=True)
    try:
        fn()
        print(f"PASS {name}", flush=True)
        return True
    except Exception as error:  # noqa: BLE001
        print(f"FAIL {name}: {error}", flush=True)
        return False


def main() -> int:
    compose(
        "up",
        "-d",
        "--build",
        "db",
        "runtime-db-init",
        "mock-idp",
        "chaos-upstream",
        "runtime",
        "gateway",
    )
    wait_for(f"{IDP}/jwks")
    wait_for(f"{UPSTREAM}/__stats")
    wait_for(f"{RUNTIME}/ready")
    wait_for(f"{GATEWAY}/ready", timeout=120)

    user = token("user-1", "runtime")
    approver = token("user-2", "runtime")
    results = []

    def pagination() -> None:
        reset()
        chaos("ok", pages=3, page_size=2)
        job_id = create_job(user, "report.generate", {"tool": "list", "limit": 2})
        job = wait_job(user, job_id, {"succeeded", "failed"})
        assert job["state"] == "succeeded", job
        assert "6 items" in (job.get("outcome") or ""), job
        call = stats()
        assert call["stats"]["pages"] == [None, "1", "2"], call
        assert all(call["stats"]["idempotency_keys"]), call

    def transient_retry() -> None:
        reset()
        chaos("status", status=503)
        job_id = create_job(user, "report.generate", {"tool": "list", "limit": 2})
        job = wait_job(user, job_id, {"succeeded", "failed"}, timeout=45)
        assert job["state"] == "failed", job
        assert job["error"]["code"] == "max_attempts", job
        assert stats()["stats"]["requests"] == 3, stats()

    def permanent_failure() -> None:
        reset()
        chaos("status", status=400)
        job_id = create_job(user, "report.generate", {"tool": "list", "limit": 2})
        job = wait_job(user, job_id, {"succeeded", "failed"})
        assert job["state"] == "failed", job
        assert job["error"]["code"] == "connector_failed", job

    def oversized_response() -> None:
        reset()
        chaos("oversized")
        job_id = create_job(user, "report.generate", {"tool": "list", "limit": 2})
        job = wait_job(user, job_id, {"succeeded", "failed"})
        assert job["state"] == "failed", job
        assert job["error"]["code"] == "connector_failed", job

    def self_approval_rejected() -> None:
        reset()
        chaotic_subject = token("user-1", "runtime")
        job_id = create_job(
            chaotic_subject,
            "invoice.update",
            {"tool": "get", "id": "invoice-1"},
        )
        job = wait_job(chaotic_subject, job_id, {"awaiting_approval"})
        assert job["state"] == "awaiting_approval", job
        record = wait_approval(approver, job_id)
        status, value = http(
            "POST",
            f"{RUNTIME}/approvals/{record['request']['id']}/decision",
            {"decision": "allow"},
            token=chaotic_subject,
        )
        assert status == 403, (status, value)
        assert "requester" in str(value), value

    def gateway_proxy() -> None:
        run(
            "cargo",
            "run",
            "--quiet",
            "--",
            "admin",
            "upstream",
            "put",
            "runtime",
            "--base-url",
            "http://runtime:8081",
            "--audience",
            "runtime",
        )
        run(
            "cargo",
            "run",
            "--quiet",
            "--",
            "admin",
            "route",
            "put",
            "runtime-smoke",
            "--prefix",
            "/agent",
            "--upstream",
            "runtime",
            "--method",
            "POST",
            "--method",
            "GET",
            "--method",
            "DELETE",
            "--scope",
            "runtime:jobs",
        )
        time.sleep(3)
        gateway_token = token("user-1", "http://gateway:8080/mcp")
        status, body = http_raw(f"{GATEWAY}/agent/dashboard", gateway_token)
        assert status == 200 and "Runtime approvals" in body, (status, body[:200])
        status, value = http(
            "GET", f"{GATEWAY}/agent/approvals?limit=1", token=gateway_token
        )
        assert status == 200 and isinstance(value, list), (status, value)

    def checkpoint_resume_after_restart() -> None:
        reset()
        chaos("slow", pages=3, page_size=2, delay_ms=3000)
        job_id = create_job(user, "report.generate", {"tool": "list", "limit": 2})
        deadline = time.time() + 30
        while time.time() < deadline:
            pages = stats()["stats"]["pages"]
            if pages:
                break
            time.sleep(0.25)
        assert stats()["stats"]["pages"], "no page was requested before restart"
        time.sleep(0.5)  # let the checkpoint commit before killing the worker
        before = list(stats()["stats"]["pages"])
        compose("up", "-d", "--force-recreate", "runtime")
        wait_for(f"{RUNTIME}/ready", timeout=60)
        job = wait_job(user, job_id, {"succeeded", "failed"}, timeout=90)
        after = stats()["stats"]["pages"]
        assert job["state"] == "succeeded", job
        assert after[: len(before)] == before, (before, after)
        assert None not in after[len(before) :], (before, after)
        assert job.get("outcome") and "6 items" in job["outcome"], job

    def revocation() -> None:
        reset()
        job_id = create_job(
            user,
            "invoice.update",
            {"tool": "get", "id": "invoice-2"},
        )
        wait_job(user, job_id, {"awaiting_approval"})
        record = wait_approval(approver, job_id)
        status, value = http(
            "POST",
            f"{RUNTIME}/approvals/{record['request']['id']}/revoke",
            {"reason": "chaos revoke"},
            token=approver,
        )
        assert status == 202, (status, value)
        job = wait_job(user, job_id, {"failed"})
        assert job["error"]["code"] == "approval_revoked", job

    results.append(scenario("pagination and idempotency keys", pagination))
    results.append(scenario("transient retry budget", transient_retry))
    results.append(scenario("permanent 4xx failure", permanent_failure))
    results.append(scenario("oversized response", oversized_response))
    results.append(scenario("self-approval rejected", self_approval_rejected))
    results.append(scenario("gateway proxy dashboard", gateway_proxy))
    results.append(scenario("checkpoint resumes after restart", checkpoint_resume_after_restart))
    results.append(scenario("revocation fails the job", revocation))

    if not all(results):
        print("\n--- runtime logs ---")
        print(compose("logs", "--tail=80", "runtime").stdout)
        print("\n--- gateway logs ---")
        print(compose("logs", "--tail=80", "gateway").stdout)
        return 1
    print("\nchaos smoke: all scenarios passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
