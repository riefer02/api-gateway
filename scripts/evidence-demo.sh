#!/usr/bin/env bash
#
# Prints the joined admission -> runtime job timeline from the canonical
# example. This is deliberately a read of the same JSONL the contract tests
# validate, not a second implementation of the envelope.

set -euo pipefail

cd "$(dirname "$0")/.."

python3 - <<'PY'
import json
from pathlib import Path

path = Path("schemas/evidence-event.v1.example.jsonl")
events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

for event in events:
    detail = event.get("detail", {})
    extra = []
    if "parent_request_id" in detail:
        extra.append(f"parent_request={detail['parent_request_id']}")
    if "parent_trace_id" in detail:
        extra.append(f"parent_trace={detail['parent_trace_id']}")
    if event.get("job_id"):
        extra.append(f"job={event['job_id']}")
    if event.get("run_id"):
        extra.append(f"run={event['run_id']}")
    print(
        f"{event['occurred_at']}  {event['service']['name']:<16} "
        f"{event['event_type']:<24} {' '.join(extra)}"
    )

admission = next(event for event in events if event["event_type"] == "gateway.admission")
accepted = next(event for event in events if event["event_type"] == "runtime.job.accepted")
terminal = next(event for event in events if event["event_type"] == "runtime.job.terminal")

assert admission["event_id"] and admission["request_id"]
assert accepted["detail"]["parent_request_id"] == admission["request_id"]
assert accepted["detail"]["parent_trace_id"] == admission["trace_id"]
assert accepted["job_id"] == terminal["job_id"]
assert terminal["outcome"] == "succeeded"

print()
print(
    f"join: request {admission['request_id']} -> job {accepted['job_id']} "
    f"(run {admission['run_id']}, outcome {terminal['outcome']})"
)
PY

cat <<'EOF'

Live gateway export (needs DATABASE_URL and a running database):
  cargo run --quiet -- admin audit data --format evidence --tenant tenant-local
EOF
