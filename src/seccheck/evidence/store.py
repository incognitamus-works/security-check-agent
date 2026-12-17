"""Evidence store (A5): request/response pairs, screenshots, timings and notes for findings.

One SQLite file per run (``runs/<run_id>/evidence.sqlite``) plus a folder for
screenshots. Like the audit log it is append-only (triggers refuse UPDATE and
DELETE).

Redaction happens here, at capture (R12): every ``record_*`` method passes its
input through the run's ``Redactor`` before anything is written, and there is
no method that writes raw data. Bodies are redacted whole and only then cut to
``max_body_chars``, so a secret can't survive by being split at the cut. Bodies
that aren't text (images, archives, ...) can't be scrubbed, so only their size
and SHA-256 are kept.

Screenshots are the one thing text redaction can't reach. Before a screenshot
is taken, the page's text and form values are read back into Python (secrets
never go into the page), every element whose text the redactor would change is
masked, along with password fields and iframes. Text drawn inside images or
canvases can't be detected; modules should screenshot only what a finding
needs.

Evidence ids are ``E<n>``; a ``Finding`` lists the ones that support it in
``evidence_ids``.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from seccheck.evidence.redact import MAX_REDACT_CHARS, Redactor, find_leaks
from seccheck.safety.net import EXT_AUDIT_ID
from seccheck.safety.proxy import REQ_ID_META as PROXY_REQ_META

DEFAULT_MAX_BODY_CHARS = 64 * 1024

_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id     TEXT NOT NULL,
    ts         TEXT NOT NULL,
    kind       TEXT NOT NULL,
    check_id   TEXT,
    label      TEXT,
    audit_ref  INTEGER,
    data       TEXT NOT NULL,
    file       TEXT,
    sha256     TEXT
);
CREATE INDEX IF NOT EXISTS evidence_check ON evidence(run_id, check_id);
CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence
    BEGIN SELECT RAISE(ABORT, 'evidence store is append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence
    BEGIN SELECT RAISE(ABORT, 'evidence store is append-only'); END;
"""

_TEXT_TYPES = ("json", "xml", "javascript", "ecmascript", "html", "x-www-form-urlencoded", "graphql", "csv", "yaml")

# Runs in the page: tag each element that has its own text or a form value, and return that text.
# Nothing from Python goes into the page; the decision to mask is made in Python.
_COLLECT_JS = """
() => {
  const out = [];
  let i = 0;
  for (const el of document.querySelectorAll('body, body *')) {
    if (i >= 20000) break;
    let text = '';
    for (const n of el.childNodes) if (n.nodeType === Node.TEXT_NODE) text += n.textContent;
    if ((el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') && el.value) text += ' ' + el.value;
    if (el.title) text += ' ' + el.title;
    text = text.trim();
    if (!text) continue;
    el.setAttribute('data-seccheck-i', String(i));
    out.push([i, text]);
    i++;
  }
  return out;
}
"""
_MARK_JS = """
(ids) => {
  const want = new Set(ids.map(String));
  for (const el of document.querySelectorAll('[data-seccheck-i]')) {
    if (want.has(el.getAttribute('data-seccheck-i'))) el.setAttribute('data-seccheck-mask', '');
  }
}
"""
_CLEAN_JS = """
() => {
  for (const el of document.querySelectorAll('[data-seccheck-i], [data-seccheck-mask]')) {
    el.removeAttribute('data-seccheck-i');
    el.removeAttribute('data-seccheck-mask');
  }
}
"""
_ALWAYS_MASK = "input[type=password], iframe, [data-seccheck-mask]"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _decode_headers(raw: Iterable[tuple[Any, Any]]) -> list[tuple[str, str]]:
    out = []
    for k, v in raw:
        out.append((
            k.decode("latin-1") if isinstance(k, bytes) else str(k),
            v.decode("latin-1") if isinstance(v, bytes) else str(v),
        ))  # fmt: skip
    return out


def _content_type(headers: list[tuple[str, str]]) -> str:
    for k, v in headers:
        if k.lower() == "content-type":
            return v
    return ""


@dataclass(frozen=True)
class EvidenceRecord:
    id: str
    kind: str
    check_id: str | None
    label: str | None
    ts: str
    audit_ref: int | None
    data: dict[str, Any]
    file: Path | None


class EvidenceStore:
    def __init__(
        self,
        path: str | Path,
        run_id: str,
        redactor: Redactor,
        *,
        files_dir: str | Path | None = None,
        max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
    ):
        self.path = Path(path)
        self.run_id = run_id
        self.redactor = redactor
        self.max_body_chars = max_body_chars
        self.files_dir = Path(files_dir) if files_dir else self.path.parent / "evidence"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._lock = threading.Lock()

    @classmethod
    def for_run(cls, ctx: Any, env: Mapping[str, str], **kw: Any) -> EvidenceStore:
        """The store for a SafetyContext's run, knowing the scope's test-account credentials."""
        return cls(ctx.run_dir / "evidence.sqlite", ctx.run_id, Redactor.for_scope(ctx.scope, env), **kw)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> EvidenceStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- writing --------------------------------------------------------------

    def _insert(
        self,
        kind: str,
        data: dict[str, Any],
        *,
        check_id: str | None,
        label: str | None,
        audit_ref: int | None = None,
        file: str | None = None,
        sha256: str | None = None,
    ) -> str:
        label = self.redactor.text(label) if label else label
        payload = json.dumps(data, ensure_ascii=False, default=str)
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO evidence (run_id, ts, kind, check_id, label, audit_ref, data, file, sha256)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (self.run_id, _now(), kind, check_id, label, audit_ref, payload, file, sha256),
            )
            return f"E{cur.lastrowid}"

    def _body(self, raw: bytes | None, content_type: str) -> dict[str, Any] | None:
        if raw is None:
            return None
        info: dict[str, Any] = {"bytes": len(raw)}
        if content_type:
            info["content_type"] = content_type
        if not raw:
            info["text"] = ""
            return info
        ct = content_type.lower()
        textual = ct.startswith("text/") or any(t in ct for t in _TEXT_TYPES)
        charset = "utf-8"
        if "charset=" in ct:
            charset = ct.split("charset=", 1)[1].split(";")[0].strip().strip('"') or "utf-8"
        try:
            text = raw.decode(charset, errors="replace" if textual else "strict")
        except (LookupError, UnicodeDecodeError):
            text = None
            if textual:
                text = raw.decode("utf-8", errors="replace")
        if text is None or (not textual and ("\x00" in text or ct.startswith(("image/", "audio/", "video/", "font/")))):
            info.update(omitted="binary body not stored (it can't be redacted)", sha256=hashlib.sha256(raw).hexdigest())
            return info
        if len(text) > MAX_REDACT_CHARS:
            info.update(omitted=f"body over {MAX_REDACT_CHARS} characters not stored")
            return info

        if "json" in ct or (not ct and text.lstrip()[:1] in "[{"):
            try:
                red = json.dumps(self.redactor.json_value(json.loads(text)), ensure_ascii=False, indent=1)
            except ValueError:
                red = self.redactor.text(text)
        elif "x-www-form-urlencoded" in ct:
            red = self.redactor.form(text)
        elif "multipart/" in ct:
            red = self.redactor.multipart(text)
        else:
            red = self.redactor.text(text)
        if len(red) > self.max_body_chars:
            info["truncated"] = True
            red = red[: self.max_body_chars]
            # A placeholder cut in half would no longer look like one; drop the fragment.
            cut = red.rfind("[REDACTED:")
            if cut != -1 and "]" not in red[cut:]:
                red = red[:cut]
        info["text"] = red
        return info

    def record_http(
        self,
        response: Any,
        *,
        check_id: str | None,
        label: str | None = None,
        include_redirects: bool = True,
    ) -> str:
        """Save an httpx exchange (request + response). The response body must already be read."""
        before = Counter(self.redactor.counts)
        data = self._httpx_pair(response)
        if include_redirects and getattr(response, "history", None):
            data["redirects"] = [self._httpx_pair(r) for r in response.history]
        data["redactions"] = dict(self.redactor.counts - before)
        return self._insert(
            "http", data, check_id=check_id, label=label, audit_ref=response.extensions.get(EXT_AUDIT_ID)
        )

    def _httpx_pair(self, response: Any) -> dict[str, Any]:
        request = response.request
        req_headers = _decode_headers(request.headers.raw)
        try:
            req_body: bytes | None = request.content
        except Exception:  # noqa: BLE001 - a streamed request body that was never read
            req_body = None
        resp_headers = _decode_headers(response.headers.raw)
        try:
            resp_body: bytes | None = response.content
        except Exception:  # noqa: BLE001 - httpx.ResponseNotRead
            resp_body = None
        try:
            elapsed = response.elapsed.total_seconds() * 1000
        except RuntimeError:
            elapsed = None
        return {
            "request": {
                "method": request.method,
                "url": self.redactor.url(str(request.url)),
                "headers": self.redactor.headers(req_headers),
                "body": self._body(req_body, _content_type(req_headers)),
            },
            "response": {
                "status": response.status_code,
                "reason": response.reason_phrase,
                "http_version": response.http_version,
                "headers": self.redactor.headers(resp_headers),
                "body": self._body(resp_body, _content_type(resp_headers))
                if resp_body is not None
                else {"omitted": "response body was not read"},
            },
            "duration_ms": elapsed,
        }

    def record_flow(self, flow: Any, *, check_id: str | None, label: str | None = None) -> str:
        """Save a mitmproxy HTTPFlow (traffic from the browser or a scanner via the scoping proxy)."""
        before = Counter(self.redactor.counts)
        req = flow.request
        req_headers = _decode_headers(req.headers.fields)
        data: dict[str, Any] = {
            "request": {
                "method": req.method,
                "url": self.redactor.url(req.pretty_url),
                "headers": self.redactor.headers(req_headers),
                "body": self._body(req.get_content(strict=False), _content_type(req_headers)),
            }
        }
        if flow.response is not None:
            resp = flow.response
            resp_headers = _decode_headers(resp.headers.fields)
            data["response"] = {
                "status": resp.status_code,
                "reason": resp.reason,
                "http_version": resp.http_version,
                "headers": self.redactor.headers(resp_headers),
                "body": self._body(resp.get_content(strict=False), _content_type(resp_headers)),
            }
            if resp.timestamp_end and req.timestamp_start:
                data["duration_ms"] = (resp.timestamp_end - req.timestamp_start) * 1000
        if flow.error is not None:
            data["error"] = self.redactor.text(str(flow.error))
        data["redactions"] = dict(self.redactor.counts - before)
        audit_ref = flow.metadata.get(PROXY_REQ_META)
        return self._insert("http", data, check_id=check_id, label=label, audit_ref=audit_ref)

    def record_timing(
        self,
        samples_ms: Mapping[str, Iterable[float]] | Iterable[float],
        *,
        check_id: str | None,
        label: str | None = None,
        note: str | None = None,
    ) -> str:
        """Timing measurements, e.g. login response times for existing vs. unknown users (C2)."""
        if isinstance(samples_ms, Mapping):
            series = {self.redactor.text(str(k)): [float(x) for x in v] for k, v in samples_ms.items()}
        else:
            series = {"samples": [float(x) for x in samples_ms]}
        stats = {}
        for name, xs in series.items():
            if xs:
                s = sorted(xs)
                stats[name] = {"n": len(s), "min": s[0], "median": s[len(s) // 2], "max": s[-1]}
        data = {"samples_ms": series, "stats": stats}
        if note:
            data["note"] = self.redactor.text(note)
        return self._insert("timing", data, check_id=check_id, label=label)

    def record_note(self, text: str, *, check_id: str | None, label: str | None = None, **fields: Any) -> str:
        """Free-form evidence (a TCP banner, a header value, a DNS answer). Scrubbed like any body."""
        data: dict[str, Any] = {"text": self.redactor.text(text)}
        if fields:
            data["fields"] = self.redactor.json_value(fields)
        return self._insert("note", data, check_id=check_id, label=label)

    async def record_screenshot(
        self, page: Any, *, check_id: str | None, label: str | None = None, full_page: bool = False
    ) -> str:
        """Screenshot a Playwright page with secrets and PII masked (see module docstring)."""
        items = await page.evaluate(_COLLECT_JS)
        masked = [i for i, text in items if find_leaks(text, self.redactor)]
        try:
            await page.evaluate(_MARK_JS, masked)
            png = await page.screenshot(
                full_page=full_page, mask=[page.locator(_ALWAYS_MASK)], mask_color="#000000", animations="disabled"
            )
        finally:
            await page.evaluate(_CLEAN_JS)
        self.files_dir.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(png).hexdigest()
        data = {"url": self.redactor.url(page.url), "masked_elements": len(masked), "full_page": full_page}
        with self._lock:  # reserve the id first so the file name matches it
            cur = self._db.execute(
                "INSERT INTO evidence (run_id, ts, kind, check_id, label, audit_ref, data, file, sha256)"
                " VALUES (?, ?, 'screenshot', ?, ?, NULL, ?, NULL, ?)",
                (self.run_id, _now(), check_id, self.redactor.text(label) if label else label, json.dumps(data), digest),
            )
            n = cur.lastrowid
        name = f"E{n}.png"
        (self.files_dir / name).write_bytes(png)
        return f"E{n}"

    # -- reading ----------------------------------------------------------------

    def _row(self, row: tuple[Any, ...]) -> EvidenceRecord:
        id_, _run, ts, kind, check_id, label, audit_ref, data, file, _sha = row
        path = self.files_dir / f"E{id_}.png" if kind == "screenshot" else None
        return EvidenceRecord(f"E{id_}", kind, check_id, label, ts, audit_ref, json.loads(data), path)

    def get(self, evidence_id: str) -> EvidenceRecord:
        n = int(evidence_id.removeprefix("E"))
        with self._lock:
            row = self._db.execute("SELECT * FROM evidence WHERE id = ?", (n,)).fetchone()
        if row is None:
            raise KeyError(evidence_id)
        return self._row(row)

    def all(self, check_id: str | None = None) -> list[EvidenceRecord]:
        sql, args = "SELECT * FROM evidence WHERE run_id = ?", [self.run_id]
        if check_id:
            sql += " AND check_id = ?"
            args.append(check_id)
        with self._lock:
            rows = self._db.execute(sql + " ORDER BY id", args).fetchall()
        return [self._row(r) for r in rows]


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def verify_evidence(path: str | Path, known_secrets: Iterable[str] = ()) -> list[str]:
    """Look for anything that should have been redacted in a saved evidence store.

    Runs a *fresh* redactor over every stored text and also searches the raw
    database file for each known secret. Returns problems; empty means clean.
    """
    path = Path(path)
    secrets_ = [s for s in known_secrets if s]
    checker = Redactor(secrets_)
    problems: list[str] = []
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        for id_, label, data in db.execute("SELECT id, label, data FROM evidence ORDER BY id"):
            kinds: set[str] = set()
            for text in [label or "", *_strings(json.loads(data))]:
                kinds.update(find_leaks(text, checker))
            problems += [f"E{id_}: unredacted {k}" for k in sorted(kinds)]
    finally:
        db.close()
    raw = b"".join(p.read_bytes() for p in path.parent.glob(path.name + "*"))  # the database plus its WAL
    for s in secrets_:
        if len(s) >= 4 and s.encode() in raw:
            problems.append(f"{path.name}: a known secret appears in the raw file")
    return problems
