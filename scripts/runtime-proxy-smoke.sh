#!/usr/bin/env bash
# Exercise the gateway -> runtime route and dashboard with the mock IdP.
# This is a local smoke test, not a production deployment. It uses host
# processes and the local Postgres from `.env`.
set -euo pipefail

cd "$(dirname "$0")/.."
if [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    . ./.env
    set +a
fi

: "${DATABASE_URL:?DATABASE_URL is required; run 'just db-up' and set .env}"
export RUNTIME_DATABASE_URL="${RUNTIME_DATABASE_URL:-${DATABASE_URL%/*}/api_runtime}"
export APP_ENV=development
export HOST=127.0.0.1
export PORT=8080
export ADMIN_BIND=127.0.0.1:9090
export TRUSTED_PROXIES=
# Local runtime and mock IdP are loopback; this is a smoke test only.
export UPSTREAM_EGRESS=allow-all

export MOCK_IDP_SCOPE=runtime:jobs
export MOCK_IDP_ROLES=approver
export RUNTIME_AUDIENCE=runtime
export RUNTIME_ISSUER=http://127.0.0.1:8099
export RUNTIME_JWKS_URL=http://127.0.0.1:8099/jwks

export OAUTH_ISSUER=http://127.0.0.1:8099
export OAUTH_AUDIENCE=http://127.0.0.1:8080/mcp
export OAUTH_JWKS_URI=http://127.0.0.1:8099/jwks
export OAUTH_RESOURCE=http://127.0.0.1:8080/mcp
export OAUTH_AUTHORIZATION_SERVERS=http://127.0.0.1:8099
export OAUTH_SCOPES_SUPPORTED=runtime:jobs
export OAUTH_TOKEN_ENDPOINT=http://127.0.0.1:8099/token
export OAUTH_CLIENT_ID=mock-client
export OAUTH_CLIENT_SECRET=mock-secret
export OAUTH_DEFAULT_TENANT=acme

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        pkill -P "$pid" 2>/dev/null || true
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    cargo run --quiet -- admin route rm runtime-smoke >/dev/null 2>&1 || true
    cargo run --quiet -- admin upstream rm runtime >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for() {
    local url=$1
    local tries=${2:-60}
    for _ in $(seq 1 "$tries"); do
        if curl -fsS "$url" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "timed out waiting for $url" >&2
    return 1
}

(cd runtime && cargo run --features mock-idp --bin mock-idp > /tmp/runtime-proxy-mock-idp.log 2>&1) &
PIDS+=("$!")
wait_for http://127.0.0.1:8099/jwks 30

(cd runtime && RUNTIME_OPS_BIND=127.0.0.1:8082 cargo run --bin api-runtime > /tmp/runtime-proxy-runtime.log 2>&1) &
PIDS+=("$!")
wait_for http://127.0.0.1:8082/ready 60

cargo run --quiet -- serve > /tmp/runtime-proxy-gateway.log 2>&1 &
PIDS+=("$!")
wait_for http://127.0.0.1:8080/ready 90

cargo run --quiet -- admin upstream put runtime \
    --base-url http://127.0.0.1:8081 --audience runtime >/dev/null
cargo run --quiet -- admin route put runtime-smoke \
    --prefix /agent --upstream runtime \
    --method POST --method GET --method DELETE \
    --scope runtime:jobs >/dev/null
# The gateway refreshes its route table asynchronously.
sleep 3

TOKEN=$(curl -fsS -X POST http://127.0.0.1:8099/token \
    -d grant_type=password -d username=user-1 \
    -d audience=http://127.0.0.1:8080/mcp |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -fsS -H "authorization: Bearer $TOKEN" \
    http://127.0.0.1:8080/agent/dashboard | grep -q "Runtime approvals"
curl -fsS -H "authorization: Bearer $TOKEN" \
    "http://127.0.0.1:8080/agent/approvals?limit=1" >/dev/null

echo "runtime proxy smoke: ok"
