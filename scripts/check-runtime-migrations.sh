#!/usr/bin/env bash
#
# Prove the runtime migrations can go down as well as up.
#
# The SQL is applied to a throwaway schema in the configured database, so the
# normal runtime schema (and its data) is untouched. The first pass upgrades
# retained approval records, then every down and up runs on the test schema.

set -euo pipefail

cd "$(dirname "$0")/.."

: "${RUNTIME_DATABASE_URL:?RUNTIME_DATABASE_URL is not set: point it at the runtime database}"

# PID suffix: two concurrent checks on one database must not drop each other's
# schema.
schema="runtime_migration_check_$$"
migrations=(runtime/migrations/*.up.sql)
downs=(runtime/migrations/*.down.sql)

if [ "${#migrations[@]}" -ne "${#downs[@]}" ]; then
    echo "migration check: every up file needs a down file" >&2
    exit 1
fi

for up in "${migrations[@]}"; do
    down="${up%.up.sql}.down.sql"
    if [ ! -f "$down" ]; then
        echo "migration check: missing $down" >&2
        exit 1
    fi
done

psql_run() {
    PGOPTIONS="-c search_path=$schema -c statement_timeout=300000 -c lock_timeout=5000" \
        psql -X -q -v ON_ERROR_STOP=1 "$RUNTIME_DATABASE_URL" "$@"
}

cleanup() {
    psql -X -q -v ON_ERROR_STOP=1 "$RUNTIME_DATABASE_URL" \
        -c "DROP SCHEMA IF EXISTS $schema CASCADE" >/dev/null 2>&1 || true
}
trap cleanup EXIT

psql -X -q -v ON_ERROR_STOP=1 "$RUNTIME_DATABASE_URL" \
    -c "DROP SCHEMA IF EXISTS $schema CASCADE; CREATE SCHEMA $schema"

for file in "${migrations[@]}"; do
    if [[ "$file" == */0018_* ]]; then
        psql_run -v fixture_rows=512 -f scripts/fixtures/runtime-before-approval-feed.sql
    fi
    psql_run -1 -f "$file" >/dev/null
done

counts=$(psql_run -tA -c "
    SELECT (SELECT count(*) FROM jobs WHERE admitted_scopes IS NULL),
           (SELECT count(*) FROM approval_feed
             WHERE writer_xid < pg_snapshot_xmin(pg_current_snapshot())),
           (SELECT count(*) FROM unresolved_approval_consumptions);")
if [[ "$counts" != "512|1024|128" ]]; then
    echo "migration check: unexpected upgraded job, feed, and unresolved counts ($counts)" >&2
    exit 1
fi

# Version 0011 introduced a state that the earlier constraint cannot represent.
psql_run -c "DELETE FROM jobs WHERE state = 'awaiting_approval'"
while IFS= read -r file; do
    psql_run -1 -f "$file" >/dev/null
done < <(printf '%s\n' "${downs[@]}" | sort -r)

remaining=$(
    psql -X -q -tA "$RUNTIME_DATABASE_URL" \
        -c "SELECT count(*) FROM information_schema.tables WHERE table_schema = '$schema'"
)
remaining="${remaining//[[:space:]]/}"

if [ "$remaining" != "0" ]; then
    echo "migration check: $remaining table(s) remain after every down migration" >&2
    exit 1
fi

for file in "${migrations[@]}"; do
    psql_run -1 -f "$file" >/dev/null
done

echo "migrations ok: 512 retained jobs upgraded, ${#migrations[@]} up, ${#downs[@]} down, clean re-apply"
