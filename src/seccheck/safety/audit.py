"""Audit log (R6): every request the agent sends, every refusal, every stop.

SQLite, append-only (UPDATE and DELETE are refused by triggers). A request is
written *before* it goes out and its result is a second row pointing back to it,
so a crash mid-request still leaves a record that the request was sent.

Only metadata is stored here (method, redacted URL, status, sizes, timing).
Headers and bodies belong to the evidence store (B5), which redacts at capture.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from seccheck.models.scope import Scope

_SENSITIVE_PARAM_PARTS = (
    "token", "key", "secret", "pass", "pwd", "auth", "session", "sid", "sig",
    "code", "otp", "jwt", "bearer", "cookie", "credential", "nonce",
)  # fmt: skip

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id            TEXT PRIMARY KEY,
    started_at        TEXT NOT NULL,
    target            TEXT NOT NULL,
    environment       TEXT NOT NULL,
    authorization_ref TEXT NOT NULL,
    scope_sha256      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT NOT NULL REFERENCES runs(run_id),
    ts          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    tool        TEXT,
    check_id    TEXT,
    method      TEXT,
    target      TEXT,
    ref_id      INTEGER REFERENCES events(id),
    status      INTEGER,
    duration_ms REAL,
    bytes       INTEGER,
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS events_run ON events(run_id, id);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS runs_no_update BEFORE UPDATE ON runs
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS runs_no_delete BEFORE DELETE ON runs
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def redact_url(url: str) -> str:
    """Drop userinfo and blank out query values whose names look secret."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparseable url>"
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode(
            [(k, "REDACTED" if any(s in k.lower() for s in _SENSITIVE_PARAM_PARTS) else v) for k, v in pairs],
            safe="/:@",
        )
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        self._lock = threading.Lock()

    def close(self) -> None:
        self._db.close()

    def start_run(self, run_id: str, scope: Scope) -> None:
        digest = hashlib.sha256(scope.model_dump_json().encode()).hexdigest()
        with self._lock:
            self._db.execute(
                "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, _now(), scope.target, scope.environment.value, scope.authorization.reference, digest),
            )
        self.event(run_id, "run_start", detail={"scope_sha256": digest})

    def event(
        self,
        run_id: str,
        kind: str,
        *,
        tool: str | None = None,
        check_id: str | None = None,
        method: str | None = None,
        target: str | None = None,
        ref_id: int | None = None,
        status: int | None = None,
        duration_ms: float | None = None,
        nbytes: int | None = None,
        detail: dict[str, Any] | str | None = None,
    ) -> int:
        if isinstance(detail, dict):
            detail = json.dumps(detail, default=str)
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO events (run_id, ts, kind, tool, check_id, method, target, ref_id, status,"
                " duration_ms, bytes, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, _now(), kind, tool, check_id, method, target, ref_id, status, duration_ms, nbytes, detail),
            )
            return int(cur.lastrowid)

    def events(self, run_id: str, kind: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM events WHERE run_id = ?"
        args: list[Any] = [run_id]
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        with self._lock:
            cur = self._db.execute(sql + " ORDER BY id", args)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]
