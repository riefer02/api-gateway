#!/usr/bin/env python3
"""Local chaos smoke for the API gateway + runtime stack.

It deliberately uses the root Compose file plus `deploy/chaos/compose.yml`, so
the services see the same DNS, ports, and container lifecycle a deployment
would. The script is intentionally assertion-first: a scenario passes only when
the job state, approval state, and upstream call history agree.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import math
import statistics
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from reconcile_services import ADMISSIONS_SQL, JOBS_SQL, reconcile

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = [
    "docker",
    "compose",
    "-p",
    os.getenv("CHAOS_PROJECT_NAME", "api-gateway-chaos"),
    "-f",
    "compose.yml",
    "-f",
    "deploy/chaos/compose.yml",
]
RUNTIME = "http://127.0.0.1:8081"
RUNTIME_OPS = "http://127.0.0.1:8082"
RUNTIME_EXPIRY = "http://127.0.0.1:18083"
GATEWAY = "http://127.0.0.1:8080"
IDP = "http://127.0.0.1:8099"
UPSTREAM = "http://127.0.0.1:18080"
PROMETHEUS = "http://127.0.0.1:19090"



def run(*args: str, check: bool = True, input: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        cwd=ROOT,
        check=check,
        text=True,
        input=input,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def compose(*args: str, input: str | None = None) -> subprocess.CompletedProcess:
    return run(*COMPOSE, *args, input=input)


def http(
    method: str,
    url: str,
    body: dict | None = None,
    token: str | None = None,
    form: dict | None = None,
    *,
    request_id: str | None = None,
    idempotency_key: str | None = None,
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
    if request_id:
        headers["x-request-id"] = request_id
    if idempotency_key:
        headers["idempotency-key"] = idempotency_key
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
            status, _ = http_raw(url)
            if status == 200:
                return
        except OSError:
            pass
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {url}")


def token(user: str, audience: str, *, parent_request_id: str | None = None) -> str:
    form = {"grant_type": "password", "username": user, "audience": audience}
    if parent_request_id:
        form["parent_request_id"] = parent_request_id
    status, value = http(
        "POST",
        f"{IDP}/token",
        form=form,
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


def db_exec(sql: str) -> None:
    compose(
        "exec",
        "-T",
        "-e",
        f"SQL={sql}",
        "db",
        "sh",
        "-c",
        'psql -U "$POSTGRES_USER" -d api_runtime -c "$SQL"',
    )


def create_job(
    user_token: str,
    job_type: str,
    input_value: dict,
    base: str = RUNTIME,
) -> str:
    status, value = http(
        "POST",
        f"{base}/jobs",
        {
            "type": job_type,
            "input": input_value,
        },
        token=user_token,
    )
    assert status == 202, (status, value)
    return value["id"]


def get_job(user_token: str, job_id: str, base: str = RUNTIME) -> dict:
    status, value = http("GET", f"{base}/jobs/{job_id}", token=user_token)
    assert status == 200, (status, value)
    return value


def wait_job(
    user_token: str,
    job_id: str,
    states: set[str],
    timeout: float = 60,
    base: str = RUNTIME,
) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = get_job(user_token, job_id, base)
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


def start_stack(mode: str) -> None:
    services = ["db", "runtime-db-init", "mock-idp", "chaos-upstream", "runtime"]
    if mode == "queue":
        compose("stop", "runtime-expiry")
    if mode in {"queue", "full"}:
        services.append("runtime-b")
    if mode in {"release", "full"}:
        services.append("gateway")
    if mode == "full":
        services.extend(("runtime-expiry", "prometheus"))
    compose("up", "-d", "--build", *services)
    wait_for(f"{IDP}/jwks")
    wait_for(f"{UPSTREAM}/__stats")
    wait_for(f"{RUNTIME_OPS}/ready")
    if mode in {"queue", "full"}:
        wait_for("http://127.0.0.1:18084/ready")
    if mode in {"release", "full"}:
        wait_for(f"{GATEWAY}/ready", timeout=120)
    if mode == "full":
        wait_for(f"{PROMETHEUS}/-/ready", timeout=60)


def configure_gateway_route() -> str:
    compose(
        "exec", "-T", "gateway", "/usr/local/bin/api-gateway", "admin",
        "upstream", "put", "runtime", "--base-url", "http://runtime:8081",
        "--audience", "runtime",
    )
    compose(
        "exec", "-T", "gateway", "/usr/local/bin/api-gateway", "admin",
        "route", "put", "runtime-smoke", "--prefix", "/agent", "--upstream", "runtime",
        "--method", "POST", "--method", "GET", "--method", "DELETE",
        "--scope", "runtime:jobs",
    )
    audience = "http://gateway:8080/mcp"
    probe = token("user-2", audience)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status, _ = http("GET", f"{GATEWAY}/agent/approvals?limit=1", token=probe)
        if status == 200:
            return audience
        assert status == 404, f"gateway route did not authorize a valid caller ({status})"
        time.sleep(0.25)
    raise AssertionError("gateway route did not converge")


def approval_events(bearer: str, job_id: str) -> list[dict]:
    events = []
    cursor = None
    while True:
        params = {"limit": "100"}
        if cursor is not None:
            params["after"] = cursor
        status, page = http(
            "GET", f"{GATEWAY}/agent/approvals/events?{urllib.parse.urlencode(params)}",
            token=bearer,
        )
        assert status == 200 and isinstance(page, list), f"approval feed failed ({status})"
        events.extend(event for event in page if event["job_id"] == job_id)
        if len(page) < 100:
            return events
        next_cursor = page[-1]["cursor"]
        assert cursor != next_cursor, "approval feed did not advance"
        cursor = next_cursor


def release_smoke() -> None:
    audience = configure_gateway_route()
    request_id = str(uuid.uuid4())
    owner = token("user-1", audience)
    approver = token("user-2", audience)
    base = f"{GATEWAY}/agent"
    reset()
    chaos("ok", pages=1, page_size=2)
    compose(
        "exec", "-T", "gateway", "/usr/local/bin/api-gateway", "admin",
        "route", "put", "runtime-admissions", "--prefix", "/submit", "--upstream", "runtime",
        "--method", "POST", "--rewrite", "/jobs", "--scope", "runtime:jobs",
    )
    deadline = time.monotonic() + 20
    while True:
        status, _ = http("GET", f"{GATEWAY}/submit", token=owner)
        if status == 405:
            break
        assert status == 404 and time.monotonic() < deadline, "job admission route did not converge"
        time.sleep(0.25)
    body = {"type": "invoice.update", "input": {"tool": "list", "limit": 2}}
    status, job = http("POST", f"{GATEWAY}/submit", body, token=owner,
                       request_id=request_id, idempotency_key=request_id)
    assert status == 202, (status, job)
    assert job.get("parent_request_id") != request_id, "fixture unexpectedly supplied the matching parent claim"
    job_id = job["id"]
    replay_status, replay = http("POST", f"{GATEWAY}/submit", body, token=owner,
                                 request_id=str(uuid.uuid4()), idempotency_key=request_id)
    assert replay_status == 202 and replay["id"] == job_id, "replay created another job"
    wait_job(owner, job_id, {"awaiting_approval"}, base=base)
    assert stats()["stats"]["requests"] == 0, "approval-gated job dispatched early"

    status, records = http("GET", f"{base}/jobs/{job_id}/approvals", token=approver)
    assert status == 200 and len(records) == 1, f"approval history failed ({status})"
    approval_id = records[0]["request"]["id"]
    status, _ = http(
        "POST", f"{base}/approvals/{approval_id}/decision",
        {"decision": "allow"}, token=approver,
    )
    assert status == 202, f"approval decision failed ({status})"
    result = wait_job(owner, job_id, {"succeeded", "failed"}, base=base)
    assert result["state"] == "succeeded" and "2 items across 1 page(s)" in result["outcome"], result
    assert stats()["stats"]["requests"] == 1, "expected exactly one upstream read"

    expected = ["requested", "decided", "consumed", "outcome_succeeded"]
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        events = approval_events(approver, job_id)
        if [event["kind"] for event in events] == expected:
            assert len({event["event_id"] for event in events}) == len(expected)
            assert events[-1]["detail"]["action_id"] == events[-2]["detail"]["action_id"]
            reconcile_cancelled_job(base, token("user-1", audience), approver)
            reconcile_admission(job_id)
            return
        time.sleep(0.25)
    raise AssertionError("approval feed did not contain the complete lifecycle")


def reconcile_admission(job_id: str) -> None:
    now = datetime.now(timezone.utc)
    start, end = now - timedelta(hours=1), now + timedelta(hours=1)

    def rows(database: str, query: str) -> list[dict]:
        output = compose(
            "exec", "-T", "db", "sh", "-c",
            'exec psql -X -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" '
            '-d "${1:-$POSTGRES_DB}" -v lower="$2" -v upper="$3" -v route=runtime-admissions',
            "psql", database, start.isoformat(), end.isoformat(),
            input="BEGIN READ ONLY;\n" + query + "\nCOMMIT;",
        ).stdout
        return [row for line in output.splitlines()
                if (row := json.loads(line)).get("job_id", row.get("runtime_job_id")) == job_id]

    jobs = rows("api_runtime", JOBS_SQL)
    assert len(jobs) == 1 and jobs[0]["job_id"] == job_id, "missing runtime lifecycle row"
    deadline = time.monotonic() + 10
    while True:
        admissions = rows("", ADMISSIONS_SQL)
        if len(admissions) == 2:
            break
        assert time.monotonic() < deadline, "gateway audit did not flush the job admission"
        time.sleep(0.25)
    report = reconcile(admissions, jobs, start, end, start, start, {})
    assert report["matched_job_states"] == {"succeeded": 1}, report
    assert report["counts"]["unexplained"] == 0, report
    assert report["counts"]["idempotent_replay"] == 1, report
    print("Gateway audit matched the committed job and classified its replay", flush=True)


def reconcile_cancelled_job(base: str, owner: str, approver: str) -> None:
    reset()
    chaos("slow", delay_ms=5000)
    record_id = "cancellation-fixture"
    job_id = create_job(owner, "invoice.update", {"tool": "get", "id": record_id}, base)
    status, records = http("GET", f"{base}/jobs/{job_id}/approvals", token=approver)
    assert status == 200 and len(records) == 1, f"approval history failed ({status})"
    approval_id = records[0]["request"]["id"]
    status, _ = http("POST", f"{base}/approvals/{approval_id}/decision",
                     {"decision": "allow"}, token=approver)
    assert status == 202, f"approval decision failed ({status})"
    deadline = time.monotonic() + 15
    while not (effects := stats()["stats"]["effects"]):
        assert time.monotonic() < deadline, "the cancellable action did not dispatch"
        time.sleep(0.05)

    status, job = http("DELETE", f"{base}/jobs/{job_id}", token=owner)
    assert status == 202 and job["state"] == "cancelled", "job was not cancelled during dispatch"
    queue = f"{base}/approvals/reconciliation?job_id={job_id}"
    status, attempts = http("GET", queue, token=approver)
    assert status == 200 and len(attempts) == 1, "cancelled attempt missing from reconciliation queue"
    attempt = attempts[0]
    action_id = attempt["action_id"]
    assert effects == {f"{action_id}:get:{record_id}": record_id}, (
        "target evidence does not match the consumed action"
    )
    path = f"{base}/approvals/{approval_id}/items/{urllib.parse.quote(action_id, safe='')}/reconcile"
    verification = {"attempt": attempt["attempt"], "outcome": "executed", "reason": "Target fixture observed"}
    assert http("POST", path, verification, token=owner)[0] == 403
    status, receipt = http("POST", path, verification, token=approver)
    assert status == 200 and receipt["kind"] == "reconciled_executed", "missing verification receipt"
    assert isinstance(receipt["happened_at"], str), "receipt timestamp is not a date-time string"
    assert http("POST", path, verification, token=approver)[0] == 409
    assert http("GET", queue, token=approver) == (200, [])
    assert get_job(owner, job_id, base)["state"] == "cancelled"
    assert stats()["stats"]["requests"] == 1, "reconciling an action redispatched it"


def queue_measurement() -> None:
    from concurrent.futures import ThreadPoolExecutor

    small = token("queue-probe", "runtime")
    busy = token("user-1", "runtime")
    probe_tenant = os.environ["CHAOS_PROBE_TENANT"]
    submitted = []

    def time_to_start(job_name: str, budget: float) -> tuple[float, str]:
        started = time.monotonic()
        job_id = create_job(small, "report.generate", {"tool": "get", "id": job_name})
        deadline = started + budget
        while time.monotonic() < deadline:
            job = get_job(small, job_id)
            assert job["tenant_id"] == probe_tenant, "queue probe used the busy tenant"
            if job["state"] in {"running", "succeeded"}:
                return time.monotonic() - started, job_id
            assert job["state"] == "queued", f"queue probe ended in {job['state']}"
            time.sleep(0.05)
        raise AssertionError(f"queue probe did not start within {budget} seconds")

    def sample(pool: ThreadPoolExecutor, label: str) -> None:
        observations = list(pool.map(
            lambda i: time_to_start(f"{label}-{i}", 25), range(8)
        ))
        values = sorted(seconds for seconds, _ in observations)
        p95 = values[math.ceil(0.95 * len(values)) - 1]
        print(f"{label}: p50={statistics.median(values):.3f}s p95={p95:.3f}s (n={len(values)})", flush=True)
        for _, job_id in observations:
            job = wait_job(small, job_id, {"succeeded", "failed"}, timeout=10)
            assert job["state"] == "succeeded", job

    reset()
    chaos("slow", delay_ms=900)
    with ThreadPoolExecutor(max_workers=8) as pool:
        sample(pool, "quiet")
        chaos("slow", delay_ms=9000)

        def submit(index):
            return http(
                "POST", f"{RUNTIME}/jobs",
                {"type": "report.generate", "input": {"tool": "get", "id": f"busy-{index}"}},
                token=busy,
            )

        def cancel(job_id):
            status, _ = http("DELETE", f"{RUNTIME}/jobs/{job_id}", token=busy)
            assert status == 202, status

        try:
            rejected = 0
            for status, job in pool.map(submit, range(1024)):
                if status == 429:
                    assert job["code"] == "tenant_job_limit", job
                    rejected += 1
                else:
                    assert status == 202, (status, job)
                    submitted.append(job["id"])
            assert len(submitted) >= 1000 and rejected, (len(submitted), rejected)
            print(f"Busy tenant: {len(submitted)} admissions, {rejected} capacity rejections", flush=True)
            with ThreadPoolExecutor(max_workers=2) as probes:
                loaded = list(probes.map(lambda i: time_to_start(f"loaded-{i}", 5), range(2)))
            for elapsed, job_id in loaded:
                print(f"Loaded tenant probe started in {elapsed:.3f}s (limit 5s)", flush=True)
                assert wait_job(small, job_id, {"succeeded", "failed"}, timeout=20)["state"] == "succeeded"
        finally:
            list(pool.map(cancel, submitted))


def full_smoke() -> int:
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

    def long_job_renews_lease() -> None:
        reset()
        chaos("slow", delay_ms=10000)
        job_id = create_job(user, "report.generate", {"tool": "get", "id": "long-1"})
        job = wait_job(user, job_id, {"succeeded", "failed"}, timeout=40)
        after = stats()["stats"]
        assert job["state"] == "succeeded", job
        assert len(after["effects"]) == 1, after
        assert after["idempotency_replays"] == 0, after

    def write_side_effect_idempotency() -> None:
        reset()
        chaos("slow", delay_ms=12000)
        job_id = create_job(user, "report.generate", {"tool": "get", "id": "box-1"})
        deadline = time.time() + 20
        while time.time() < deadline:
            if stats()["stats"]["effects"]:
                break
            time.sleep(0.25)
        effects = stats()["stats"]["effects"]
        assert len(effects) == 1, effects
        compose("kill", "runtime", "runtime-b", "runtime-expiry")
        compose("start", "runtime", "runtime-b", "runtime-expiry")
        wait_for(f"{RUNTIME_OPS}/ready", timeout=60)
        job = wait_job(user, job_id, {"succeeded", "failed"}, timeout=90)
        after = stats()["stats"]
        assert job["state"] == "succeeded", job
        assert len(after["effects"]) == 1, after
        assert after["idempotency_replays"] >= 1, after

    def multi_replica_no_duplicate_work() -> None:
        reset()
        chaos("slow", pages=1, page_size=1, delay_ms=200)
        ids = [
            create_job(user, "report.generate", {"tool": "get", "id": f"box-{index}"})
            for index in range(8)
        ]
        for job_id in ids:
            job = wait_job(user, job_id, {"succeeded", "failed"}, timeout=60)
            assert job["state"] == "succeeded", job
        after = stats()["stats"]
        assert len(after["effects"]) == 8, after
        assert after["idempotency_replays"] == 0, after

    def approval_expiry() -> None:
        reset()
        job_id = create_job(
            user,
            "invoice.update",
            {"tool": "get", "id": "expire-1"},
            base=RUNTIME_EXPIRY,
        )
        wait_job(user, job_id, {"awaiting_approval"}, base=RUNTIME_EXPIRY)
        time.sleep(2)
        job = wait_job(
            user,
            job_id,
            {"failed"},
            timeout=45,
            base=RUNTIME_EXPIRY,
        )
        assert job["error"]["code"] == "approval_expired", job

    def retention_prunes_old_jobs() -> None:
        reset()
        chaos("ok", pages=1, page_size=1)
        job_id = create_job(user, "report.generate", {"tool": "list", "limit": 1})
        wait_job(user, job_id, {"succeeded", "failed"})
        db_exec(
            f"UPDATE jobs SET updated_at = now() - interval '2 days' WHERE id = '{job_id}'"
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            status, _ = http("GET", f"{RUNTIME}/jobs/{job_id}", token=user)
            if status == 404:
                return
            time.sleep(0.5)
        raise AssertionError(f"job {job_id} was not pruned")

    def prometheus_scrape_and_rules() -> None:
        time.sleep(3)
        status, value = http(
            "GET",
            f"{PROMETHEUS}/api/v1/query?query=runtime_jobs_succeeded_total",
        )
        assert status == 200, value
        assert value.get("status") == "success", value
        assert value["data"]["result"], value
        status, value = http("GET", f"{PROMETHEUS}/api/v1/rules")
        assert status == 200, value
        names = [group.get("name") for group in value["data"]["groups"]]
        assert "runtime-approvals" in names, names

    def gateway_proxy() -> None:
        gateway_token = token("user-1", configure_gateway_route())
        # Operational endpoints stay off the job API's prefix.
        for path in ("/agent/dashboard", "/agent/metrics", "/agent/health", "/agent/ready"):
            status, body = http_raw(f"{GATEWAY}{path}", gateway_token)
            assert status == 404, (path, status, body[:200])
        status, body = http_raw(f"{RUNTIME_OPS}/dashboard", None)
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
        wait_for(f"{RUNTIME_OPS}/ready", timeout=60)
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
    results.append(scenario("long job renews its lease", long_job_renews_lease))
    results.append(scenario("write-side idempotency after restart", write_side_effect_idempotency))
    results.append(scenario("multi-replica duplicate work", multi_replica_no_duplicate_work))
    results.append(scenario("approval expiry", approval_expiry))
    results.append(scenario("job retention", retention_prunes_old_jobs))
    results.append(scenario("prometheus scrape and rules", prometheus_scrape_and_rules))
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("release", "queue", "full"), default="full")
    mode = parser.parse_args().mode
    # Isolate the chaos Postgres host port from the normal dev stack.
    os.environ["DB_HOST_PORT"] = "15433"
    if mode == "queue":
        os.environ["CHAOS_TENANT_JOB_LIMIT"] = "1000"
        fixture = uuid.uuid4().hex
        os.environ["CHAOS_LOAD_TENANT"] = f"queue-load-{fixture}"
        os.environ["CHAOS_PROBE_TENANT"] = f"queue-probe-{fixture}"
    try:
        start_stack(mode)
    except subprocess.CalledProcessError as error:
        print(error.stdout, file=sys.stderr)
        return 1

    if mode == "full":
        return full_smoke()
    if mode == "release":
        return 0 if scenario("gateway job and approval evidence", release_smoke) else 1
    return 0 if scenario("mixed-tenant queue measurement", queue_measurement) else 1


if __name__ == "__main__":
    sys.exit(main())
