#!/usr/bin/env python3
"""Run an authenticated, read-only reference job through a configured runtime."""

from __future__ import annotations

import argparse
import json
import math
import os
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID, uuid4


class CanaryError(Exception):
    pass


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run_canary(
    base: str, token: str, expected_outcome: str, *,
    limit: int = 5, timeout: float = 45,
) -> dict:
    try:
        url = urlsplit(base)
        secure = url.scheme == "https" or (
            url.scheme == "http" and url.hostname in {"127.0.0.1", "::1", "localhost"}
        )
        valid_url = (
            secure and url.hostname and url.username is None and url.password is None
            and not url.query and not url.fragment
        )
    except ValueError:
        valid_url = False
    if not valid_url:
        raise CanaryError("use an HTTPS runtime URL or loopback HTTP without credentials, query, or fragment")
    if not token or not token.isascii() or any(char.isspace() for char in token):
        raise CanaryError("RUNTIME_CANARY_TOKEN must contain a bearer token")
    if not expected_outcome or not math.isfinite(timeout) or timeout <= 0:
        raise CanaryError("an expected outcome and a positive timeout are required")
    if not 1 <= limit <= 100:
        raise CanaryError("list limit must be between 1 and 100")

    base = base.rstrip("/")
    deadline = time.monotonic() + timeout
    opener = build_opener(NoRedirects())

    def request(path: str, expected_status: int, body: dict | None = None) -> dict:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CanaryError("canary timed out")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = f"runtime-canary-{uuid4()}"
        try:
            req = Request(base + path, json.dumps(body).encode() if body is not None else None, headers)
            with opener.open(req, timeout=min(remaining, 10)) as response:
                if response.status != expected_status:
                    raise CanaryError(f"unexpected HTTP status {response.status}")
                contents = response.read(1_048_577)
            if len(contents) > 1_048_576:
                raise CanaryError("oversized runtime response")
            value = json.loads(contents)
        except HTTPError as error:
            raise CanaryError(f"runtime returned HTTP {error.code}") from None
        except (OSError, ValueError) as error:
            raise CanaryError(f"runtime request failed ({type(error).__name__})") from None
        if not isinstance(value, dict):
            raise CanaryError("invalid runtime response")
        return value

    accepted = request("/jobs", 202, {"type": "records.read", "input": {"tool": "list", "limit": limit}})
    try:
        job_id = str(UUID(accepted["id"]))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise CanaryError("runtime did not return a job ID") from None

    while True:
        job = request(f"/jobs/{job_id}", 200)
        state = job.get("state")
        if job.get("id") != job_id:
            raise CanaryError("runtime returned a different job ID")
        if state == "succeeded":
            if job.get("outcome") != expected_outcome:
                raise CanaryError("job outcome did not match the configured target fixture")
            return job
        if state in ("failed", "cancelled", "expired", "awaiting_approval"):
            raise CanaryError(f"canary job entered {state}")
        if state not in ("queued", "running"):
            raise CanaryError("runtime returned an unknown job state")
        time.sleep(min(0.25, max(0, deadline - time.monotonic())))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True, help="runtime URL or gateway URL including /agent")
    parser.add_argument("--expected-outcome", required=True, help="exact outcome for a known fixture")
    parser.add_argument("--limit", default=5, type=int, help="page size for list")
    parser.add_argument("--timeout", default=45, type=float, help="canary deadline in seconds")
    args = parser.parse_args()
    try:
        result = run_canary(
            args.base_url, os.environ.get("RUNTIME_CANARY_TOKEN", ""), args.expected_outcome,
            limit=args.limit, timeout=args.timeout,
        )
    except CanaryError as error:
        parser.exit(1, f"runtime canary: {error}\n")
    print(f"Runtime canary passed for job {result['id']}")


if __name__ == "__main__":
    main()
