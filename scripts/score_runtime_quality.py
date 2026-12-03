#!/usr/bin/env python3
"""Score yesterday's runtime-linked artifacts without exporting their contents to disk."""

import argparse
from datetime import date, datetime, timedelta, timezone
import json
import os
import subprocess

from reconcile_services import load_rows


def observations(artifacts, jobs):
    # Runtime and gateway are separate stores. Require the actual successful
    # job in the same tenant rather than guessing how to score a missing row.
    traces = {(job["tenant_id"], job["job_id"]): job for job in jobs}
    for artifact in artifacts:
        job = traces.get((artifact["tenant_id"], artifact["job_id"]))
        if not job:
            raise ValueError("a runtime output is unavailable")
        yield {
            "artifact_id": artifact["artifact_id"],
            "output": {"summary": job["outcome"]},
            "evidence_refs": artifact["evidence_refs"],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--day", type=date.fromisoformat,
                        default=datetime.now(timezone.utc).date() - timedelta(days=1))
    parser.add_argument("--gateway-bin", default="api-gateway")
    args = parser.parse_args()
    try:
        gateway = os.environ["DATABASE_URL"]
        runtime = os.environ["RUNTIME_DATABASE_URL"]
        artifacts = load_rows(gateway, """
            SELECT jsonb_build_object('artifact_id', a.id, 'tenant_id', a.tenant_id,
                   'job_id', a.runtime_job_id, 'evidence_refs', coalesce((
                       SELECT jsonb_agg(t.ledger_id::text ORDER BY t.ledger_id)
                       FROM artifact_attempts t WHERE t.artifact_id = a.id AND t.decision = 'allow'
                   ), '[]'::jsonb))
            FROM artifacts a
            WHERE a.tenant_id = :'tenant' AND a.status = 'produced'
              AND a.produced_at >= (:'day'::date::timestamp AT TIME ZONE 'UTC')
              AND a.produced_at < ((:'day'::date + 1)::timestamp AT TIME ZONE 'UTC')
            ORDER BY a.id;
        """, {"tenant": args.tenant, "day": args.day.isoformat()})
        if any(artifact["job_id"] is None for artifact in artifacts):
            raise ValueError("use the observation adapter for outputs without runtime job IDs")
        ids = sorted({artifact["job_id"] for artifact in artifacts})
        jobs = []
        for offset in range(0, len(ids), 500):
            jobs.extend(load_rows(runtime, """
                SELECT jsonb_build_object('tenant_id', tenant_id, 'job_id', id, 'outcome', outcome)
                FROM jobs JOIN jsonb_array_elements_text(:'ids'::jsonb) requested(value)
                    ON jobs.id = requested.value::uuid
                WHERE tenant_id = :'tenant' AND state = 'succeeded';
            """, {"tenant": args.tenant, "ids": json.dumps(ids[offset:offset + 500])}))
        observed = list(observations(artifacts, jobs))
        return subprocess.run(
            [args.gateway_bin, "admin", "quality", "score", "--tenant", args.tenant,
             "--day", args.day.isoformat()],
            input=json.dumps(observed), text=True, timeout=90,
        ).returncode
    except (KeyError, ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"runtime quality collection failed ({type(error).__name__})\n")


if __name__ == "__main__":
    raise SystemExit(main())
