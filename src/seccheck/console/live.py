"""How far a run is, read from its audit log. Read-only, so a run started elsewhere can be followed too."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from seccheck.checks.applicability import NOT_BUILT, NOT_IN_RETEST
from seccheck.checks.base import ORCHESTRATOR_CHECKS
from seccheck.models.checks import CATALOG
from seccheck.models.findings import OutcomeStatus

_KINDS = ("plan", "check_start", "check_end", "verify", "retest", "orchestrator_end", "run_end", "approval_requested", "approval_granted",
          "approval_declined", "approval_unanswered")  # fmt: skip


class Stage(StrEnum):
    EXPLORING = "Exploring the site"
    CHECKING = "Running the checks"
    VERIFYING = "Testing the findings a second time"
    FINISHING = "Finishing"
    ENDED = "Ended"


class Result(StrEnum):
    """What became of one check. Only NOTHING means that it looked everywhere it should and found nothing."""

    FOUND = "found something"
    NOTHING = "found nothing"
    UNKNOWN = "found nothing, but may not have judged everything"  # logs from before the engine said which
    NOT_JUDGED = "could not judge everything"
    SKIPPED = "skipped"
    FAILED = "failed or not reached"
    NOT_APPLICABLE = "not applicable"
    OFF = "turned off"
    NOT_IN_RETEST = "not part of this retest"
    BLOCKED = "not allowed here"
    NOT_BUILT = "not built"


@dataclass
class Progress:
    target: str
    environment: str
    started: datetime
    stage: Stage = Stage.EXPLORING
    current: str = ""  # check id
    planned: list[str] = field(default_factory=list)
    results: dict[str, Result] = field(default_factory=dict)  # finished checks, and those that won't run
    findings: int = 0
    verified: int = 0
    requests: int = 0
    stopped: str = ""
    retest: dict[str, int] | None = None  # how a retest came out: fixed, still_present, not_retested, new
    retest_of: str = ""
    has_results: bool = False
    waiting: bool = False  # for an answer, wherever the run was started

    @property
    def done(self) -> int:
        return sum(c in self.results for c in self.planned)

    def category(self, cat: str) -> tuple[int, int, Counter[Result]]:
        """(finished, planned, results)"""
        mine = [c for c in self.planned if CATALOG[c].category == cat]
        return sum(c in self.results for c in mine), len(mine), Counter(
            r for c, r in self.results.items() if CATALOG[c].category == cat)  # fmt: skip


def _not_run(status: str, reason: str | None) -> Result:
    if status == OutcomeStatus.DISABLED:
        return Result.NOT_IN_RETEST if reason == NOT_IN_RETEST else Result.OFF
    if status == OutcomeStatus.BLOCKED_BY_TIER:
        return Result.BLOCKED
    return Result.NOT_BUILT if reason == NOT_BUILT else Result.NOT_APPLICABLE


def _ended(d: dict) -> Result:
    status = d.get("status")
    if status == OutcomeStatus.RAN:
        if d.get("findings"):
            return Result.FOUND
        if "incomplete" not in d:
            return Result.UNKNOWN
        return Result.NOT_JUDGED if d["incomplete"] else Result.NOTHING
    return {OutcomeStatus.SKIPPED: Result.SKIPPED, OutcomeStatus.NOT_APPLICABLE: Result.NOT_APPLICABLE}.get(status, Result.FAILED)


def read_progress(folder: Path) -> Progress | None:
    """None if the audit log can't be read."""
    try:
        db = sqlite3.connect(f"{(folder / 'audit.sqlite').resolve().as_uri()}?mode=ro", uri=True, timeout=2)
        try:
            row = db.execute("SELECT run_id, target, environment, started_at FROM runs").fetchone()
            if row is None:
                return None
            requests = db.execute("SELECT COUNT(*) FROM events WHERE run_id = ? AND kind = 'request'", row[:1]).fetchone()[0]
            events = db.execute(
                f"SELECT kind, check_id, ref_id, detail FROM events WHERE run_id = ? AND kind IN ({','.join('?' * len(_KINDS))}) "
                "ORDER BY id", (row[0], *_KINDS)).fetchall()  # fmt: skip
        finally:
            db.close()
        p = Progress(row[1], row[2], datetime.fromisoformat(row[3]), requests=requests)
        asked: set[int] = set()
        for kind, cid, ref, detail in events:
            _apply(p, asked, kind, cid if cid in CATALOG else None, ref, detail)
    except (sqlite3.Error, ValueError, TypeError, AttributeError):
        return None
    p.has_results = (folder / "results.json").is_file()
    p.waiting = bool(asked) and p.stage is not Stage.ENDED
    return p


def _apply(p: Progress, asked: set[int], kind: str, cid: str | None, ref: int, detail: str | None) -> None:
    if kind == "approval_requested":
        asked.add(ref)
    elif kind.startswith("approval_"):
        asked.discard(ref)
    elif kind == "plan":
        d = json.loads(detail or "{}")
        p.stage = Stage.CHECKING
        p.planned = [c for c in d.get("to_run", []) if c in CATALOG]
        p.results = {c: _not_run(o["status"], o.get("reason")) for c, o in d.get("not_run", {}).items() if c in CATALOG}
    elif kind == "check_start" and cid:
        p.current = cid
    elif kind == "check_end" and cid:
        d = json.loads(detail or "{}")
        p.results[cid] = _ended(d)
        p.findings += len(d.get("findings") or [])
        p.current = ""
        if p.stage is Stage.CHECKING and all(c in p.results for c in p.planned if c not in ORCHESTRATOR_CHECKS):
            p.stage = Stage.VERIFYING
    elif kind == "verify":
        p.verified += 1
    elif kind == "retest":
        d = json.loads(detail or "{}")
        p.retest_of = str(d.get("of_run", ""))
        p.retest = {k: int(d.get(k, 0)) for k in ("fixed", "still_present", "not_retested", "new")}
    elif kind == "orchestrator_end":
        p.stage = Stage.FINISHING
        p.stopped = json.loads(detail or "{}").get("stopped") or ""
    elif kind == "run_end":
        p.stage = Stage.ENDED
        p.stopped = p.stopped or json.loads(detail or "{}").get("stopped") or ""
