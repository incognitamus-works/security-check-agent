"""Audit log (R6): every request the agent sends, every refusal, every stop.

SQLite, append-only (UPDATE and DELETE are refused by triggers). A request is
written *before* it goes out and its result is a second row pointing back to it,
so a crash mid-request still leaves a record that the request was sent.

Only metadata is stored here (method, redacted URL, status, sizes, timing).
Headers and bodies belong to the evidence store (B5), which redacts at capture.

Hash chain (B9): each event row carries ``hash = sha256(previous hash + the
row's fields)``; the first event of a run chains from a hash of its ``runs``
row. ``verify_audit_chain`` recomputes it, so an edited, deleted or inserted
row shows up even if someone with file access dropped the triggers. Cutting
rows off the *end*, or rewriting the whole chain, can only be caught against a
head hash kept elsewhere: results.json records one (``AuditHead``) and the
report prints it for the owner to keep.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from seccheck.language import plain_name, translate, with_english
from seccheck.models.scope import Scope

_SENSITIVE_PARAM_PARTS = (
    "token", "key", "secret", "pass", "pwd", "auth", "session", "sid", "sig",
    "code", "otp", "jwt", "bearer", "cookie", "credential", "nonce",
)  # fmt: skip
# Names a password-change form sent with GET uses for the passwords (Juice Shop: current, new, repeat).
_SENSITIVE_PARAMS = frozenset({"new", "current", "old", "repeat", "confirm", "conf", "verify", "pin", "state"})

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
    detail      TEXT,
    hash        TEXT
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


# In a path, the part after one of these words is often a one-time token: /reset/<token>, /invite/<token>.
_TOKEN_WORDS = re.compile(r"(?i)reset|token|verif|confirm|invit|activat|magic|recover|unsubscribe")
_JWT_RE = re.compile(r"eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*")


def _redact_path(path: str) -> str:
    out: list[str] = []
    for seg in path.split("/"):
        looks_random = len(seg) >= 16 and re.search(r"\d|[a-z][A-Z]", seg) is not None
        after_word = bool(out) and _TOKEN_WORDS.search(with_english(out[-1])) is not None
        out.append("REDACTED" if _JWT_RE.fullmatch(seg) or (after_word and looks_random) else seg)
    return "/".join(out)


def _secret_param(name: str) -> bool:
    low = name.lower()
    english = plain_name(translate(name))
    return low in _SENSITIVE_PARAMS or english in _SENSITIVE_PARAMS or any(s in low or s in english for s in _SENSITIVE_PARAM_PARTS)


def redact_url(url: str) -> str:
    """Drop userinfo and blank out query values whose names look secret, and one-time tokens in the path."""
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
            [(k, "REDACTED" if _secret_param(k) else v) for k, v in pairs],
            safe="/:@",
        )
    return urlunsplit((parts.scheme, netloc, _redact_path(parts.path), query, ""))


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


_EVENT_FIELDS = ("run_id", "ts", "kind", "tool", "check_id", "method", "target", "ref_id", "status",
                 "duration_ms", "bytes", "detail")  # fmt: skip
_RUN_FIELDS = ("run_id", "started_at", "target", "environment", "authorization_ref", "scope_sha256")


def _chain_hash(prev: str, values: Sequence[Any]) -> str:
    blob = json.dumps([prev, *values], separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _genesis(run_row: Sequence[Any]) -> str:
    return _chain_hash("seccheck-audit-v1", run_row)


@dataclass(frozen=True)
class AuditHead:
    """The last event of a run's chain at some moment: kept outside the audit file to catch truncation."""

    event_id: int
    hash: str


@dataclass
class ChainCheck:
    run_id: str
    events: int
    head: AuditHead | None
    problems: list[str] = field(default_factory=list)
    unchained: bool = False  # an audit log written before B9: no hashes to check

    @property
    def ok(self) -> bool:
        return not self.problems and not self.unchained


def verify_audit_chain(path: str | Path, run_id: str, expected_head: AuditHead | None = None) -> ChainCheck:
    """Recompute a run's hash chain from a saved audit log (opened read-only)."""
    db = sqlite3.connect(f"file:{Path(path)}?mode=ro", uri=True)
    try:
        cols = {r[1] for r in db.execute("PRAGMA table_info(events)")}
        run_row = db.execute(f"SELECT {', '.join(_RUN_FIELDS)} FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if run_row is None:
            return ChainCheck(run_id, 0, None, [f"run {run_id} is not in the audit log"])
        if "hash" not in cols:
            n = db.execute("SELECT COUNT(*) FROM events WHERE run_id = ?", (run_id,)).fetchone()[0]
            return ChainCheck(run_id, n, None, unchained=True)
        rows = db.execute(
            f"SELECT id, {', '.join(_EVENT_FIELDS)}, hash FROM events WHERE run_id = ? ORDER BY id", (run_id,)
        ).fetchall()
    finally:
        db.close()

    check = ChainCheck(run_id, len(rows), None)
    prev = _genesis(run_row)
    seen: dict[int, str] = {}
    for row in rows:
        eid, values, stored = row[0], row[1:-1], row[-1]
        want = _chain_hash(prev, values)
        if stored != want:
            check.problems.append(f"event {eid} ({values[2]}): hash does not match; this row or one before it was changed, removed or inserted")
            if len(check.problems) >= 20:
                check.problems.append("... further mismatches not listed")
                break
        prev = stored or want  # carry on from what is stored, so one bad row doesn't flag every later row
        seen[eid] = stored
    if rows:
        check.head = AuditHead(rows[-1][0], rows[-1][-1])
    if expected_head is not None:
        if seen.get(expected_head.event_id) is None:
            check.problems.append(f"event {expected_head.event_id} recorded in results.json is missing: the log was cut short")
        elif seen[expected_head.event_id] != expected_head.hash:
            check.problems.append(f"event {expected_head.event_id} does not have the hash recorded in results.json")
    return check


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        self._chained = "hash" in {r[1] for r in self._db.execute("PRAGMA table_info(events)")}
        self._heads: dict[str, AuditHead] = {}
        self._lock = threading.Lock()

    def close(self) -> None:
        self._db.close()

    def start_run(self, run_id: str, scope: Scope) -> None:
        digest = hashlib.sha256(scope.model_dump_json().encode()).hexdigest()
        with self._lock:
            row = (run_id, _now(), scope.target, scope.environment.value, scope.authorization.reference, digest)
            self._db.execute(f"INSERT INTO runs ({', '.join(_RUN_FIELDS)}) VALUES (?, ?, ?, ?, ?, ?)", row)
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
        values = (run_id, _now(), kind, tool, check_id, method, target, ref_id, status, duration_ms, nbytes, detail)
        with self._lock:
            if not self._chained:  # a log made before B9, reopened: keep writing it the old way
                cur = self._db.execute(
                    f"INSERT INTO events ({', '.join(_EVENT_FIELDS)}) VALUES ({', '.join('?' * len(values))})", values
                )
                return int(cur.lastrowid)
            h = _chain_hash(self._prev_hash(run_id), values)
            cur = self._db.execute(
                f"INSERT INTO events ({', '.join(_EVENT_FIELDS)}, hash) VALUES ({', '.join('?' * (len(values) + 1))})",
                (*values, h),
            )
            eid = int(cur.lastrowid)
            self._heads[run_id] = AuditHead(eid, h)
            return eid

    def _prev_hash(self, run_id: str) -> str:
        """Caller holds the lock."""
        if run_id in self._heads:
            return self._heads[run_id].hash
        last = self._db.execute(
            "SELECT hash FROM events WHERE run_id = ? ORDER BY id DESC LIMIT 1", (run_id,)
        ).fetchone()
        if last is not None:
            return last[0]
        run_row = self._db.execute(f"SELECT {', '.join(_RUN_FIELDS)} FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if run_row is None:
            raise ValueError(f"run {run_id} was not started in this audit log")
        return _genesis(run_row)

    def head(self, run_id: str) -> AuditHead | None:
        """The run's newest event and its chain hash, or None for an unchained (pre-B9) log."""
        if not self._chained:
            return None
        with self._lock:
            if run_id not in self._heads:
                row = self._db.execute(
                    "SELECT id, hash FROM events WHERE run_id = ? ORDER BY id DESC LIMIT 1", (run_id,)
                ).fetchone()
                if row is None:
                    return None
                self._heads[run_id] = AuditHead(row[0], row[1])
            return self._heads[run_id]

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
