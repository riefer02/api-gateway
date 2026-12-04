#!/usr/bin/env bash
# Prove that a logical restore to a fresh PostgreSQL cluster can replay the
# approval feed and recover unresolved attempts.
set -euo pipefail
cd "$(dirname "$0")/.."

source_db=
restored_db=
cleanup() {
    for container in "$source_db" "$restored_db"; do
        if [ -n "$container" ]; then
            docker rm -fv "$container" >/dev/null 2>&1 || true
        fi
    done
}
trap cleanup EXIT

start_db() {
    docker run -d --rm -e POSTGRES_PASSWORD=restore-drill -e POSTGRES_DB=runtime postgres:18
}

wait_db() {
    for ((retry=0; retry<60; retry++)); do
        if docker exec "$1" pg_isready -h 127.0.0.1 -U postgres -d runtime -q; then
            return
        fi
        sleep 1
    done
    docker logs "$1" >&2
    return 1
}

psql_db() {
    local container=$1
    shift
    docker exec -i "$container" psql -X -q -U postgres -d runtime -v ON_ERROR_STOP=1 "$@"
}

source_db=$(start_db)
restored_db=$(start_db)
wait_db "$source_db"
wait_db "$restored_db"

for migration in runtime/migrations/*.up.sql; do
    if [[ "$migration" == */0018_* ]]; then
        psql_db "$source_db" -v fixture_rows=64 < scripts/fixtures/runtime-before-approval-feed.sql
        # Model a source whose transaction IDs are well ahead of a fresh cluster.
        psql_db "$source_db" >/dev/null <<'SQL'
SELECT 'SELECT pg_current_xact_id();' FROM generate_series(1, 512)
\gexec
SQL
    fi
    psql_db "$source_db" -1 < "$migration"
done

psql_db "$source_db" <<'SQL'
INSERT INTO jobs (id, tenant_id, job_type, state, input)
VALUES ('30000000-0000-4000-8000-000000000001', 'restore-job', 'read', 'queued', '{}');
UPDATE jobs SET state = 'cancelled' WHERE tenant_id = 'restore-job';
SQL

docker exec "$source_db" pg_dump -U postgres -d runtime --no-owner --no-privileges |
    psql_db "$restored_db" -1

visible="SELECT count(*) FROM runtime_evidence WHERE writer_xid < pg_snapshot_xmin(pg_current_snapshot())"
if [[ "$(psql_db "$restored_db" -tA -c "$visible")" != 0 ]]; then
    echo "restore drill: source transaction IDs were unexpectedly visible on the destination" >&2
    exit 1
fi
psql_db "$restored_db" < scripts/rebase-runtime-approval-feed.sql

history="SELECT id, event_id, approval_id, job_id, kind, occurred_at, detail
         FROM runtime_evidence WHERE writer_xid < pg_snapshot_xmin(pg_current_snapshot()) ORDER BY id"
if [[ "$(psql_db "$restored_db" -tA -c "$visible")" != 130 ]] ||
   [[ "$(psql_db "$restored_db" -tA -c "$history")" != "$(psql_db "$source_db" -tA -c "$history")" ]] ||
   [[ "$(psql_db "$restored_db" -tA -c "SELECT count(*) FROM unresolved_approval_consumptions")" != 16 ]]; then
    echo "restore drill: restored approval history or unresolved attempts differ" >&2
    exit 1
fi

if [[ "$(psql_db "$restored_db" -tA -c "SELECT string_agg(kind, ',' ORDER BY id) FROM job_lifecycle_evidence WHERE tenant_id = 'restore-job'")" != job_admitted,job_cancelled ]]; then
    echo 'restore drill: committed job lifecycle could not be replayed'
    exit 1
fi

# An independently exported event can account for a commit newer than the
# recovery point. Keep the archive comparison ahead of any restored writes.
psql_db "$source_db" <<'SQL'
INSERT INTO jobs (id, tenant_id, job_type, state, input)
VALUES ('30000000-0000-4000-8000-000000000002', 'after-backup', 'read', 'queued', '{}');
SQL
archive_id=$(psql_db "$source_db" -tA -c "SELECT event_id FROM job_lifecycle_evidence WHERE tenant_id = 'after-backup'")
ids="SELECT event_id FROM runtime_evidence"
missing=$(LC_ALL=C comm -23 <(psql_db "$source_db" -tA -c "$ids" | LC_ALL=C sort) \
                   <(psql_db "$restored_db" -tA -c "$ids" | LC_ALL=C sort))
if [[ -z "$archive_id" || "$missing" != "$archive_id" ]]; then
    echo 'restore drill: the independent archive did not identify the missing commit'
    exit 1
fi

psql_db "$restored_db" -tA <<'SQL'
SELECT writer_xid AS last_xid, id AS last_id
FROM approval_feed ORDER BY writer_xid DESC, id DESC LIMIT 1 \gset
INSERT INTO approval_events (id, approval_id, action_id, kind, actor_sub, reason,
                             attempt, happened_at, event_hash)
SELECT gen_random_uuid(), approval_id, action_id, 'reconciled_not_executed',
       'operator', 'Verified in target fixture', attempt, now(), decode(repeat('00', 32), 'hex')
FROM unresolved_approval_consumptions LIMIT 1;
SELECT count(*) = 1 AND bool_and(kind = 'reconciled_not_executed') AS advanced
FROM approval_feed
WHERE (writer_xid, id) > (:'last_xid'::xid8, :last_id)
  AND writer_xid < pg_snapshot_xmin(pg_current_snapshot()) \gset
\if :advanced
\else
  \echo 'restore drill: the restored cursor did not advance to the new receipt'
  SELECT 1 / 0;
\endif
SQL

echo "restore drill ok: 130 replayable events, 16 preserved unresolved attempts, a working resume cursor, and one identified post-backup commit"
