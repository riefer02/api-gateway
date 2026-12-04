#!/usr/bin/env python3
"""Report differences between gateway job submissions and runtime job history."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
from urllib.parse import parse_qsl, unquote, urlsplit


ADMISSIONS_SQL = """
    SELECT jsonb_build_object('admission_id', id, 'tenant_id', tenant_id,
        'request_id', request_id, 'timestamp', occurred_at,
        'runtime_job_id', detail->>'runtime_job_id', 'created', detail->'runtime_job_created')
    FROM data_audit_events
    WHERE route_id = :'route' AND decision = 'allow' AND status = 202
      AND occurred_at >= :'lower' AND occurred_at < :'upper'
    ORDER BY occurred_at, id;
"""

JOBS_SQL = """
    SELECT jsonb_build_object('job_id', id, 'tenant_id', tenant_id, 'state', state,
        'request_id', parent_request_id, 'timestamp', created_at)
    FROM jobs
    WHERE created_at >= :'lower' AND created_at < :'upper'
    ORDER BY created_at, id;
"""


def timestamp(value):
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("report timestamps need an explicit offset")
    return result.astimezone(timezone.utc)


def postgres_environment(database):
    url = urlsplit(database)
    if url.scheme not in ("postgres", "postgresql") or url.fragment:
        raise ValueError("expected a PostgreSQL URL")
    config = {
        "host": url.hostname,
        "port": str(url.port) if url.port else None,
        "user": url.username,
        "password": url.password,
        "dbname": url.path.removeprefix("/") or None,
    }
    names = {
        "host": "PGHOST", "port": "PGPORT", "user": "PGUSER", "password": "PGPASSWORD",
        "dbname": "PGDATABASE", "sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT",
        "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY", "sslpassword": "PGSSLPASSWORD",
        "connect_timeout": "PGCONNECT_TIMEOUT", "application_name": "PGAPPNAME",
        "options": "PGOPTIONS", "channel_binding": "PGCHANNELBINDING",
        "target_session_attrs": "PGTARGETSESSIONATTRS", "gssencmode": "PGGSSENCMODE",
    }
    config = {key: unquote(value) for key, value in config.items() if value is not None}
    for key, value in parse_qsl(url.query, keep_blank_values=True, strict_parsing=True):
        if key not in names:
            raise ValueError("unsupported PostgreSQL connection option")
        config[key] = value
    return {names[key]: value for key, value in config.items()}


def load_rows(database, statement, parameters):
    # Pass libpq settings through the child environment, away from its argv.
    flags = [flag for key, value in parameters.items() for flag in ("-v", f"{key}={value}")]
    result = subprocess.run(
        ["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", *flags],
        input="BEGIN READ ONLY; SET LOCAL statement_timeout = '15s';\n" + statement + "\nCOMMIT;",
        env={**os.environ, **postgres_environment(database)},
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode:
        raise RuntimeError("could not read the reconciliation snapshot")
    return [json.loads(line) for line in result.stdout.splitlines()]


def reconcile(admissions, jobs, start, end, gateway_retained, runtime_retained, dispositions):
    created = [row for row in admissions if row.get("created") is not False]
    direct = {(row["tenant_id"], row["runtime_job_id"]) for row in created if row.get("runtime_job_id")}

    def key(row):
        tenant = row["tenant_id"]
        if row.get("runtime_job_id"):
            return (tenant, "job", row["runtime_job_id"])
        if row.get("job_id") and (tenant, row["job_id"]) in direct:
            return (tenant, "job", row["job_id"])
        if row["request_id"]:
            return (tenant, "request", row["request_id"])
        return None

    def group(rows):
        groups = defaultdict(list)
        for row in rows:
            if join_key := key(row):
                groups[join_key].append(row)
        return groups

    by_job = group(jobs)
    by_admission = group(created)
    missing_jobs, missing_admissions = [], []
    matched = set()
    counts = Counter({"unexplained": 0})
    replays = sum(1 for row in admissions if row.get("created") is False
                  and start <= timestamp(row["timestamp"]) < end)
    if replays:
        counts["idempotent_replay"] = replays

    def report(rows, opposite, retained, target):
        for row in rows:
            at = timestamp(row["timestamp"])
            if not start <= at < end:
                continue
            join_key = key(row)
            disposition = (row["tenant_id"], row["request_id"])
            counterparts = opposite.get(join_key, [])
            if len(counterparts) == 1 and len(by_job.get(join_key, [])) == len(by_admission.get(join_key, [])):
                other_at = timestamp(counterparts[0]["timestamp"])
                if start <= other_at < end:
                    matched.add(join_key)
                    continue
                reason = "different_billing_window"
            elif counterparts:
                reason = "unexplained"  # correlation IDs are not unique business identifiers
            elif row["request_id"] and disposition in dispositions:
                reason = dispositions[disposition]
            elif (join_key or row.get("job_id")) and at < retained:
                reason = "aged_out"
            else:
                reason = "unexplained"
            counts[reason] += 1
            target.append({**row, "category": reason})

    report(created, by_job, runtime_retained, missing_jobs)
    report(jobs, by_admission, gateway_retained, missing_admissions)
    return {
        "matched": len(matched), "counts": dict(counts),
        "matched_job_states": dict(sorted(Counter(by_job[key][0].get("state", "unknown") for key in matched).items())),
        "admissions_without_job_in_window": missing_jobs,
        "jobs_without_admission_in_window": missing_admissions,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", required=True, help="gateway route dedicated to POST job creation")
    parser.add_argument("--start", required=True, type=timestamp)
    parser.add_argument("--end", required=True, type=timestamp)
    parser.add_argument("--gateway-retained-since", required=True, type=timestamp)
    parser.add_argument("--runtime-retained-since", required=True, type=timestamp)
    parser.add_argument("--dispositions", type=argparse.FileType("r"),
                        help="approved accounting classifications as a JSON array")
    parser.add_argument("--alarm", action="store_true", help="fail only on unexplained differences")
    args = parser.parse_args()
    if not timedelta(0) < args.end - args.start <= timedelta(days=31):
        parser.error("use a positive reporting window of at most 31 days")
    parameters = {
        "lower": (args.start - timedelta(days=1)).isoformat(),
        "upper": (args.end + timedelta(days=1)).isoformat(), "route": args.route,
    }
    try:
        dispositions = {}
        if args.dispositions:
            for item in json.load(args.dispositions):
                if item["category"] not in ("refunded", "not_billable") or not item["request_id"]:
                    raise ValueError("invalid accounting disposition")
                key = (item["tenant_id"], item["request_id"])
                if key in dispositions:
                    raise ValueError("duplicate accounting disposition")
                dispositions[key] = item["category"]
        admissions = load_rows(os.environ["DATABASE_URL"], ADMISSIONS_SQL, parameters)
        jobs = load_rows(os.environ["RUNTIME_DATABASE_URL"], JOBS_SQL, parameters)
        report = reconcile(admissions, jobs, args.start, args.end, args.gateway_retained_since,
                           args.runtime_retained_since, dispositions)
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"service reconciliation failed ({type(error).__name__})\n")
    print(json.dumps(report))
    return int(args.alarm and report["counts"]["unexplained"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
