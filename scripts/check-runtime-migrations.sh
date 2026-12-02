#!/usr/bin/env bash
#
# Prove the runtime migrations can go down as well as up.
#
# The SQL is applied to a throwaway schema in the configured database, so the
# normal runtime schema (and its data) is untouched. Every up file runs in
# order, every down file runs in reverse order, and the schema must end empty;
# then the ups run again to prove the down files left a clean starting point.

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
    PGOPTIONS="-c search_path=$schema" \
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
    psql_run -f "$file" >/dev/null
done

while IFS= read -r file; do
    psql_run -f "$file" >/dev/null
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
    psql_run -f "$file" >/dev/null
done

echo "migrations ok: ${#migrations[@]} up, ${#downs[@]} down, clean re-apply"
