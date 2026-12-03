#!/usr/bin/env python3
"""Rehearse migration 0020 with two runtime versions and a disposable queue."""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from uuid import uuid4

from chaos_smoke import ROOT, IDP, RUNTIME, RUNTIME_OPS, UPSTREAM
from chaos_smoke import chaos, create_job, get_job, http, stats, token, wait_for, wait_job

CURRENT = "http://127.0.0.1:18087"
CURRENT_OPS = "http://127.0.0.1:18084"
PREVIOUS_REF = "1f33d0cb041829a522bb3d8633cf5e3019791ad0"
STATUS_SQL = ROOT / "scripts/runtime-rollout-status.sql"


def approve(base: str, approver: str, job_id: str) -> None:
    status, approvals = http("GET", f"{base}/jobs/{job_id}/approvals", token=approver)
    assert status == 200 and len(approvals) == 1, "expected one approval request"
    approval_id = approvals[0]["request"]["id"]
    status, _ = http(
        "POST", f"{base}/approvals/{approval_id}/decision", {"decision": "allow"}, token=approver
    )
    assert status == 202, f"could not approve fixture job ({status})"


def rehearse(directory: Path, previous_ref: str) -> None:
    project = f"railgate-rollout-{uuid4().hex[:8]}"
    baseline_image = f"{project}-previous:local"
    shutil.copyfile(ROOT / "compose.yml", directory / "compose.yml")
    shutil.copyfile(ROOT / ".env.example", directory / ".env")
    for source in ("runtime", "deploy"):
        (directory / source).symlink_to(ROOT / source, target_is_directory=True)
    (directory / "rollout.json").write_text(json.dumps({"services": {
        "runtime": {"image": baseline_image},
        "runtime-b": {"ports": ["127.0.0.1:18087:8082", "127.0.0.1:18084:8092"]},
    }}))
    env = {
        **os.environ,
        "APP_ENV": "development",
        "POSTGRES_DB": "rollout",
        "POSTGRES_USER": "rollout",
        "POSTGRES_PASSWORD": "local-rollout-fixture",
        "DB_HOST_PORT": "15433",
        "RUNTIME_PORT": "8081",
        "RUNTIME_OPS_PORT": "8082",
    }
    command = [
        "docker", "compose", "-p", project,
        "-f", "compose.yml", "-f", "deploy/chaos/compose.yml", "-f", "rollout.json",
    ]

    def compose(*args: str, **options) -> subprocess.CompletedProcess:
        check = options.pop("check", True)
        return subprocess.run([*command, *args], cwd=directory, env=env, check=check, **options)

    def active_legacy() -> dict[tuple[str, str], int]:
        with STATUS_SQL.open() as source:
            output = compose(
                "exec", "-T", "db", "psql", "-X", "-q", "--csv", "-v", "ON_ERROR_STOP=1",
                "-U", "rollout", "-d", "api_runtime", stdin=source, stdout=subprocess.PIPE, text=True,
            ).stdout
        return {
            (row["state"], row["job_type"]): int(row["legacy_jobs"])
            for row in csv.DictReader(output.splitlines())
        }

    archive = directory / "previous.tar"
    subprocess.run(
        ["git", "archive", "--format=tar", "-o", str(archive), f"{previous_ref}:runtime"],
        cwd=ROOT, check=True,
    )
    try:
        with archive.open("rb") as source:
            subprocess.run(["docker", "build", "-t", baseline_image, "-"], stdin=source, check=True)
        compose("build", "runtime-b", "mock-idp", "chaos-upstream")
        compose("up", "-d", "--no-build", "runtime")
        wait_for(f"{IDP}/jwks")
        wait_for(f"{UPSTREAM}/__stats")
        wait_for(f"{RUNTIME_OPS}/ready")

        owner = token("user-1", "runtime")
        approver = token("user-2", "runtime")
        pending_input = {"tool": "get", "id": "approval-fixture"}
        pending = create_job(owner, "invoice.update", pending_input)
        assert active_legacy() == {("awaiting_approval", "invoice.update"): 1}
        print("Before migration, the status command identifies the held legacy job", flush=True)

        chaos("slow", delay_ms=14000)
        running = create_job(owner, "report.generate", {"tool": "get", "id": "drain-fixture"})
        deadline = time.monotonic() + 15
        while not stats()["stats"]["effects"]:
            assert time.monotonic() < deadline, "previous worker did not dispatch its job"
            time.sleep(0.05)

        compose("up", "-d", "--no-build", "runtime-b")
        wait_for(f"{CURRENT_OPS}/ready")
        late = create_job(owner, "invoice.update", {"tool": "get", "id": "overlap-fixture"})
        assert get_job(owner, running, CURRENT)["state"] == "running", "drain fixture finished early"
        assert active_legacy() == {("awaiting_approval", "invoice.update"): 2, ("running", "report.generate"): 1}
        compose("stop", "runtime")
        result = wait_job(owner, running, {"succeeded", "failed"}, base=CURRENT)
        assert result["state"] == "succeeded", result
        assert stats()["stats"]["requests"] == 1, "the in-flight job dispatched again"
        status, cancelled = http("DELETE", f"{CURRENT}/jobs/{late}", token=owner)
        assert status == 202 and cancelled["state"] == "cancelled", "could not cancel the overlap fixture"
        assert active_legacy() == {("awaiting_approval", "invoice.update"): 1}
        print("The previous worker drained and its overlapping admission was still detected as legacy", flush=True)

        chaos("ok")
        approve(CURRENT, approver, pending)
        rejected = wait_job(owner, pending, {"succeeded", "failed"}, base=CURRENT)
        assert rejected["state"] == "failed" and rejected["error"]["code"] == "approval_scope_changed"
        assert stats()["stats"]["requests"] == 1, "legacy scoped job reached the target"

        fresh = create_job(owner, "invoice.update", pending_input, base=CURRENT)
        assert active_legacy() == {}, "newly admitted work was counted as legacy"
        approve(CURRENT, approver, fresh)
        result = wait_job(owner, fresh, {"succeeded", "failed"}, base=CURRENT)
        assert result["state"] == "succeeded", result
        assert stats()["stats"]["requests"] == 2, "fresh admission did not dispatch exactly once"
        print("The held scoped job failed safely and fresh admission completed once", flush=True)

        restart = compose(
            "run", "--rm", "--no-deps", "runtime", check=False,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30,
        )
        assert restart.returncode != 0 and "VersionMissing(20)" in restart.stdout, restart.stdout
        print("Restarting the previous image against the migrated schema was rejected", flush=True)
    except Exception:
        compose("logs", "--tail=30", "runtime", "runtime-b", "db", check=False)
        raise
    finally:
        compose("down", "-v", check=False)
        subprocess.run(["docker", "image", "rm", baseline_image], check=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "previous_ref", nargs="?", default=PREVIOUS_REF,
        help="local git ref to the runtime version before migration 0020",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="railgate-rollout-") as temp:
        rehearse(Path(temp), args.previous_ref)
