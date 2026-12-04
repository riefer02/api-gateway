#!/usr/bin/env bash
# Apply, reverse, and reapply migrations in a disposable schema.

set -euo pipefail
cd "$(dirname "$0")/.."

suite=${1:-}
schema="${suite}_migration_check_$$"
pgoptions="-c search_path=$schema"

case "$suite" in
    gateway)
        database_url=${DATABASE_URL:?DATABASE_URL is not set: point it at the gateway database}
        migration_dir=migrations
        migration_args=(-f)
        ;;
    runtime)
        database_url=${RUNTIME_DATABASE_URL:?RUNTIME_DATABASE_URL is not set: point it at the runtime database}
        migration_dir=runtime/migrations
        migration_args=(-1 -f)
        pgoptions+=" -c statement_timeout=300000 -c lock_timeout=5000"
        ;;
    *)
        echo "usage: check-migrations.sh gateway|runtime" >&2
        exit 2
        ;;
esac

migrations=("$migration_dir"/*.up.sql)
downs=("$migration_dir"/*.down.sql)
if [[ ! -f "${migrations[0]}" || "${#migrations[@]}" -ne "${#downs[@]}" ]]; then
    echo "migration check: every up file needs a down file" >&2
    exit 1
fi
for up in "${migrations[@]}"; do
    down="${up%.up.sql}.down.sql"
    if [[ ! -f "$down" ]]; then
        echo "migration check: missing $down" >&2
        exit 1
    fi
done

psql_run() {
    PGOPTIONS="$pgoptions" psql -X -q -v ON_ERROR_STOP=1 "$database_url" "$@"
}

apply_migration() {
    psql_run "${migration_args[@]}" "$1" >/dev/null
}

cleanup() {
    psql_run -c "DROP SCHEMA IF EXISTS $schema CASCADE" >/dev/null 2>&1 || true
}
trap cleanup EXIT

psql_run -c "DROP SCHEMA IF EXISTS $schema CASCADE; CREATE SCHEMA $schema"

for file in "${migrations[@]}"; do
    if [[ "$suite" == runtime && "$file" == */0018_* ]]; then
        psql_run -v fixture_rows=512 -f scripts/fixtures/runtime-before-approval-feed.sql
    fi
    apply_migration "$file"
done

if [[ "$suite" == runtime ]]; then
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
fi

for ((i = ${#migrations[@]} - 1; i >= 0; i--)); do
    apply_migration "${migrations[i]%.up.sql}.down.sql"
done

remaining=$(psql_run -tA -c "SELECT count(*) FROM information_schema.tables WHERE table_schema = '$schema'")
if [[ "${remaining//[[:space:]]/}" != 0 ]]; then
    echo "migration check: $remaining table(s) remain after every down migration" >&2
    exit 1
fi

for file in "${migrations[@]}"; do
    apply_migration "$file"
done

retained=""
if [[ "$suite" == runtime ]]; then
    retained="512 retained jobs upgraded, "
fi
echo "migrations ok: ${retained}${#migrations[@]} up, ${#downs[@]} down, clean re-apply"
