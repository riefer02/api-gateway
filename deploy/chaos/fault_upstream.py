#!/usr/bin/env python3
"""A tiny fault-injecting JSON upstream for the runtime connector.

Control plane:
  POST /__chaos  {"mode": "...", ...}
  GET  /__stats
  POST /__reset
Data plane:
  GET /records
"""

from __future__ import annotations

import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs, urlparse

TOKEN = os.environ.get("CHAOS_TOKEN", "read-only-chaos")
LOCK = Lock()
STATE = {
    "mode": "ok",
    "status": 500,
    "delay_ms": 0,
    "pages": 3,
    "page_size": 2,
    "cursor_size": 0,
}
STATS = {
    "requests": 0,
    "pages": [],
    "auth_failures": 0,
    "idempotency_keys": [],
    "effects": {},
    "idempotency_replays": 0,
}


def reset() -> None:
    with LOCK:
        STATE.update(
            mode="ok",
            status=500,
            delay_ms=0,
            pages=3,
            page_size=2,
            cursor_size=0,
        )
        STATS.update(
            requests=0,
            pages=[],
            auth_failures=0,
            idempotency_keys=[],
            effects={},
            idempotency_replays=0,
        )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        print(json.dumps({"event": "upstream", "message": fmt % args}), flush=True)

    def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, value) -> None:
        self._send(status, json.dumps(value).encode())

    def _control(self) -> bool:
        parsed = urlparse(self.path)
        if parsed.path == "/__stats":
            with LOCK:
                self._json(200, {"state": STATE, "stats": STATS})
            return True
        if parsed.path == "/__reset":
            reset()
            self._json(200, {"ok": True})
            return True
        if parsed.path == "/__chaos":
            length = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(length)
            try:
                patch = json.loads(body or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON"})
                return True
            with LOCK:
                for key in STATE:
                    if key in patch:
                        STATE[key] = patch[key]
            self._json(200, {"state": STATE})
            return True
        return False

    def do_GET(self) -> None:  # noqa: N802
        if self._control():
            return
        parsed = urlparse(self.path)
        if parsed.path.startswith("/records/"):
            record_id = parsed.path.rsplit("/", 1)[-1]
            if self.headers.get("authorization") != f"Bearer {TOKEN}":
                with LOCK:
                    STATS["auth_failures"] += 1
                self._json(401, {"error": "unauthorized"})
                return
            key = self.headers.get("idempotency-key")
            with LOCK:
                STATS["requests"] += 1
                STATS["idempotency_keys"].append(key)
                state = dict(STATE)
            if state["mode"] == "status":
                self._json(state["status"], {"error": "injected", "status": state["status"]})
                return
            if state["mode"] == "redirect":
                self.send_response(302)
                self.send_header("location", f"/records/{record_id}")
                self.send_header("content-length", "0")
                self.end_headers()
                return
            if state["mode"] == "bad_json":
                self._send(200, b"<html>not json</html>", "text/html")
                return
            with LOCK:
                if key in STATS["effects"]:
                    STATS["idempotency_replays"] += 1
                else:
                    STATS["effects"][key] = record_id
            if state["mode"] == "slow":
                time.sleep(state["delay_ms"] / 1000)
            self._json(200, {"id": record_id})
            return
        if parsed.path != "/records":
            self._json(404, {"error": "not found"})
            return
        if self.headers.get("authorization") != f"Bearer {TOKEN}":
            with LOCK:
                STATS["auth_failures"] += 1
            self._json(401, {"error": "unauthorized"})
            return

        query = parse_qs(parsed.query)
        cursor = query.get("cursor", [None])[0]
        with LOCK:
            STATS["requests"] += 1
            STATS["pages"].append(cursor)
            STATS["idempotency_keys"].append(self.headers.get("idempotency-key"))
            state = dict(STATE)

        mode = state["mode"]
        if mode == "status":
            self._json(state["status"], {"error": "injected", "status": state["status"]})
            return
        if mode == "slow":
            time.sleep(state["delay_ms"] / 1000)
        if mode == "redirect":
            self.send_response(302)
            self.send_header("location", "/records")
            self.send_header("content-length", "0")
            self.end_headers()
            return
        if mode == "bad_json":
            self._send(200, b"<html>not json</html>", "text/html")
            return
        if mode == "repeat_cursor":
            self._json(200, {"items": [{"id": 1}], "next_cursor": cursor or "same"})
            return
        if mode == "huge_cursor":
            self._json(200, {"items": [], "next_cursor": "x" * 2048})
            return
        if mode == "missing_items":
            self._json(200, {"next_cursor": None})
            return
        if mode == "oversized":
            self._json(200, {"items": ["x" * 2_000_000], "next_cursor": None})
            return

        page = 0 if cursor is None else int(cursor)
        pages = int(state["pages"])
        page_size = int(state["page_size"])
        if page >= pages:
            self._json(200, {"items": [], "next_cursor": None})
            return
        items = [{"id": page * page_size + index} for index in range(page_size)]
        next_cursor = str(page + 1) if page + 1 < pages else None
        if state["cursor_size"]:
            next_cursor = "c" * int(state["cursor_size"]) if next_cursor else None
        self._json(200, {"items": items, "next_cursor": next_cursor})

    def do_POST(self) -> None:  # noqa: N802
        if not self._control():
            self._json(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(json.dumps({"event": "upstream", "listening": port}), flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
