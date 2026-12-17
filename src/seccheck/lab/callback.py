"""Callback server for blind checks (C5.4 SSRF, blind XSS/XXE/injection).

A check puts a URL with a fresh random token into a payload, e.g.
``http://callback:8000/cb/<token>``. If the target ever fetches it, the hit is
recorded. The check then asks ``GET /api/hits/<token>`` whether anything came.

Tokens are created by the agent (``new_token``), not by the server, so the
server is stateless apart from the hits it has seen. A hit records only the
method, path, query, source address, a few headers and up to 4 KiB of body:
enough to prove the fetch happened, not a store of the target's data.

Standard library only, so the same file runs inside the lab's container
(``python callback.py --host 0.0.0.0``) and in-process in tests.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
MAX_BODY = 4096
MAX_HITS_PER_TOKEN = 50
MAX_TOKENS = 10_000
KEPT_HEADERS = ("host", "user-agent", "referer", "content-type", "x-forwarded-for")


def new_token() -> str:
    return secrets.token_urlsafe(18)


class HitStore:
    def __init__(self) -> None:
        self._hits: dict[str, list[dict]] = {}
        self._lock = threading.Lock()

    def add(self, token: str, hit: dict) -> None:
        with self._lock:
            if token not in self._hits and len(self._hits) >= MAX_TOKENS:
                self._hits.pop(next(iter(self._hits)))  # forget the oldest token
            hits = self._hits.setdefault(token, [])
            if len(hits) < MAX_HITS_PER_TOKEN:
                hits.append(hit)

    def get(self, token: str) -> list[dict]:
        with self._lock:
            return list(self._hits.get(token, []))


class _Handler(BaseHTTPRequestHandler):
    server: CallbackHTTPServer
    server_version = "seccheck-callback"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:  # quiet; hits are the log
        pass

    def _send(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _handle(self) -> None:
        parts = urlsplit(self.path)
        segs = [s for s in parts.path.split("/") if s]
        if self.command == "GET" and len(segs) == 3 and segs[:2] == ["api", "hits"] and TOKEN_RE.match(segs[2]):
            return self._send(200, {"token": segs[2], "hits": self.server.store.get(segs[2])})
        if self.command == "GET" and segs == ["health"]:
            return self._send(200, {"ok": True})

        # Any other path that carries a token, e.g. /cb/<token>/anything or /x?t=<token>.
        token = next((s for s in segs if TOKEN_RE.match(s)), None)
        if token is None:
            for m in re.finditer(r"[A-Za-z0-9_-]{16,64}", parts.query):
                token = m.group(0)
                break
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, MAX_BODY)) if length > 0 else b""
        if token:
            self.server.store.add(token, {
                "at": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "method": self.command,
                "path": parts.path[:512],
                "query": parts.query[:512],
                "source": self.client_address[0],
                "headers": {h: self.headers[h][:256] for h in KEPT_HEADERS if self.headers.get(h)},
                "body": body.decode("utf-8", "replace"),
            })  # fmt: skip
        self._send(200, {"ok": True})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


class CallbackHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        super().__init__((host, port), _Handler)
        self.store = HitStore()

    @property
    def port(self) -> int:
        return self.server_address[1]


class CallbackServer:
    """In-process server for tests: ``with CallbackServer() as cb: cb.url_for(token)``."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.httpd = CallbackHTTPServer(host, port)
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    def url_for(self, token: str) -> str:
        return f"{self.base_url}/cb/{token}"

    def hits(self, token: str) -> list[dict]:
        return self.httpd.store.get(token)

    def __enter__(self) -> CallbackServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def main() -> None:
    ap = argparse.ArgumentParser(description="SecurityCheck callback server (lab / blind checks)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    httpd = CallbackHTTPServer(args.host, args.port)
    print(f"callback server on {args.host}:{httpd.port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
