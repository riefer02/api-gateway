#!/usr/bin/env python3
"""Read one page of committed runtime lifecycle evidence as JSON lines."""

import argparse
import json
import os
import subprocess

from reconcile_services import load_rows


PAGE_SQL = """
    SELECT jsonb_build_object('cursor', writer_xid::text || ':' || id, 'event_id', event_id,
        'tenant_id', tenant_id, 'job_id', job_id, 'kind', kind,
        'occurred_at', occurred_at, 'detail', detail)
    FROM job_lifecycle_evidence
    WHERE tenant_id = :'tenant'
      AND (writer_xid, id) > (:'xid'::xid8, :'id'::bigint)
      AND writer_xid < pg_snapshot_xmin(pg_current_snapshot())
    ORDER BY writer_xid, id LIMIT :'limit'::integer;
"""


def cursor(value):
    xid, separator, event = value.partition(":")
    if not separator or not xid.isascii() or not event.isascii() or not xid.isdigit() or not event.isdigit():
        raise argparse.ArgumentTypeError("cursor must be the exported xid:id pair")
    if len(xid) > 20 or len(event) > 19 or int(xid) >= 2**64 or int(event) >= 2**63:
        raise argparse.ArgumentTypeError("cursor components are out of range")
    return xid, event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--after", type=cursor, default="0:0")
    parser.add_argument("--limit", type=int, default=500)
    args = parser.parse_args()
    if not 1 <= args.limit <= 500:
        parser.error("use a page size between 1 and 500")
    xid, event = args.after
    try:
        rows = load_rows(os.environ["RUNTIME_DATABASE_URL"], PAGE_SQL, {
            "tenant": args.tenant, "xid": xid, "id": event, "limit": args.limit,
        })
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"job evidence export failed ({type(error).__name__})\n")
    for row in rows:
        print(json.dumps(row))


if __name__ == "__main__":
    main()
