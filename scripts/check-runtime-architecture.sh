#!/usr/bin/env bash
#
# Runtime module boundaries. The gateway script greps `src/`; this one greps the
# runtime's independent workspace. A violation is a line in the diff.

set -euo pipefail

cd "$(dirname "$0")/.."

failed=0

check() {
    local description="$1"
    local pattern="$2"
    shift 2

    local matches
    if matches=$(grep -REn -- "$pattern" "$@" 2>/dev/null); then
        echo "runtime architecture: $description" >&2
        echo "$matches" >&2
        failed=1
    fi
}

# `domain` is pure: no adapters, no database, no HTTP, no sqlx.
check "domain must not import an adapter, sqlx, or axum" \
    "crate::(store|api|engine|evidence|worker)|sqlx::|axum::" \
    runtime/src/domain

# SQL belongs to the store. The API/worker/domain/contract depend on the port.
check "SQL belongs to runtime/src/store" \
    "sqlx::query" \
    runtime/src/api.rs runtime/src/worker.rs runtime/src/domain \
    runtime/src/contract.rs runtime/src/engine.rs runtime/src/evidence.rs \
    runtime/src/auth.rs

# The API must not import the database driver directly.
check "the API must use the JobStore port" \
    "sqlx::" \
    runtime/src/api.rs

exit "$failed"
