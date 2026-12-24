"""What the dashboard shows, read from the run folders. Nothing is written and nothing is hidden.

A run folder that can't be read, or a run that never finished, is listed as such: a gap in the history must not
look like a clean result.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path

from seccheck.models.findings import Finding, Severity, VerificationStatus
from seccheck.models.retest import Retest, RetestStatus
from seccheck.models.run import RunResult
from seccheck.models.scope import ScopeError, load_scope
from seccheck.orchestrator.schedule import CHANGES, changes_since, load_run

RUN_ID = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")


class State(StrEnum):
    FINISHED = "finished"
    STOPPED = "stopped early"
    RUNNING = "running now"  # started from this console
    UNFINISHED = "running or interrupted"
    NO_RESULTS = "ended without results"  # `seccheck recon`, or a run that failed before the checks
    UNREADABLE = "can't be read"


@dataclass(frozen=True)
class Changes:
    of_run: str
    new: tuple[Finding, ...]
    gone: tuple[Finding, ...]
    not_judged: int


@dataclass
class Run:
    id: str
    folder: Path
    state: State
    target: str = ""
    environment: str = ""
    started: datetime | None = None
    result: RunResult | None = None
    problem: str = ""

    @property
    def is_retest(self) -> bool:
        return self.result is not None and self.result.retest is not None

    @property
    def is_full(self) -> bool:
        """A retest runs only some checks, so it can't say how the site as a whole is doing."""
        return self.result is not None and not self.is_retest

    @property
    def open(self) -> list[Finding]:
        order = list(Severity)
        found = [f for f in self.result.findings if f.status is not VerificationStatus.NOT_REPRODUCED] if self.result else []
        return sorted(found, key=lambda f: order.index(f.severity))

    @property
    def can_retest(self) -> bool:
        """It has open findings, or is a retest that could not judge some of the earlier ones."""
        rt = self.result.retest if self.result else None
        return bool(self.open or (rt and rt.by_status(RetestStatus.NOT_RETESTED)))

    @property
    def counts(self) -> Counter[Severity]:
        return Counter(f.severity for f in self.open)


@dataclass
class Site:
    id: str
    target: str
    runs: list[Run] = field(default_factory=list)  # newest first
    permission_ends: date | None = None  # from the scope file, if there is one

    @property
    def last(self) -> Run | None:
        return next((r for r in self.runs if r.is_full), None)

    @property
    def later(self) -> list[Run]:
        """Runs newer than the one the dashboard row is about."""
        return self.runs[: self.runs.index(self.last)] if self.last else self.runs


def site_id(target: str) -> str:
    return hashlib.sha256(target.rstrip("/").encode()).hexdigest()[:12]


def _from_audit(folder: Path) -> Run:
    """A run without results.json: the audit log still says what it was about and whether it ended."""
    run = Run(folder.name, folder, State.UNREADABLE)
    path = folder / "audit.sqlite"
    if not path.is_file():
        run.problem = "it has no results.json and no audit log"
        return run
    try:
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            row = db.execute("SELECT target, environment, started_at FROM runs").fetchone()
            ended = db.execute("SELECT 1 FROM events WHERE kind = 'run_end' LIMIT 1").fetchone()
        finally:
            db.close()
        if row is None:
            run.problem = "its audit log names no run"
            return run
        run.target, run.environment, run.started = row[0], row[1], datetime.fromisoformat(row[2])
    except (sqlite3.Error, ValueError, TypeError) as e:
        run.problem = f"its audit log can't be read ({type(e).__name__})"
        return run
    run.state = State.NO_RESULTS if ended else State.UNFINISHED
    return run


def _read(folder: Path) -> Run:
    path = folder / "results.json"
    if not path.exists():
        return _from_audit(folder)
    try:
        res = RunResult.load(path)
    except (OSError, ValueError) as e:
        run = _from_audit(folder)  # for the target, so the site still shows that something is wrong
        run.state, run.problem = State.UNREADABLE, f"its results.json can't be read ({type(e).__name__})"
        return run
    return Run(folder.name, folder, State.STOPPED if res.stopped else State.FINISHED, res.target, res.environment,
               res.started_at, res)  # fmt: skip


def _stamp(folder: Path) -> tuple[int, ...]:
    out = []
    for name in ("results.json", CHANGES):
        try:
            out.append((folder / name).stat().st_mtime_ns)
        except OSError:
            out.append(0)
    return tuple(out)


class History:
    """Reads the folders again on every request, but parses a finished run only once."""

    def __init__(self, runs_dir: Path, scopes_dir: Path, running: Callable[[], str] = lambda: ""):
        self._running = running  # the id of the run this console has going, if any
        self.runs_dir = runs_dir
        self.scopes_dir = scopes_dir
        self._runs: dict[str, tuple[tuple[int, ...], Run]] = {}
        self._changes: dict[tuple, Changes | None] = {}
        self._lock = threading.Lock()

    def runs(self) -> list[Run]:
        """Every run, newest first (run ids start with the time)."""
        with self._lock:
            if not self.runs_dir.is_dir():
                return []
            out = []
            for d in sorted((p for p in self.runs_dir.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True):
                if not (RUN_ID.match(d.name) or (d / "results.json").exists() or (d / "audit.sqlite").exists()):
                    continue
                stamp = _stamp(d)
                known = self._runs.get(d.name)
                if known is None or known[0] != stamp or known[1].result is None:
                    self._runs[d.name] = known = (stamp, _read(d))
                run = known[1]
                if run.state is State.UNFINISHED and run.id == self._running():
                    run.state = State.RUNNING
                out.append(run)
            return out

    def sites(self) -> tuple[list[Site], list[Run]]:
        """The sites, and the runs that can't even be tied to a site."""
        sites: dict[str, Site] = {}
        lost = []
        for r in self.runs():
            if not r.target:
                lost.append(r)
                continue
            sid = site_id(r.target)
            sites.setdefault(sid, Site(sid, r.target)).runs.append(r)
        ends = self._permissions()
        for s in sites.values():
            s.permission_ends = ends.get(s.id)
        return list(sites.values()), lost

    def _permissions(self) -> dict[str, date]:
        out: dict[str, date] = {}
        for p in sorted([*self.scopes_dir.glob("*.yaml"), *self.scopes_dir.glob("*.yml")]):
            try:
                scope = load_scope(p)
            except (ScopeError, OSError, UnicodeDecodeError):
                continue
            sid, end = site_id(scope.target), scope.authorization.valid_until
            out[sid] = max(end, out.get(sid, end))
        return out

    def changes(self, site: Site, run: Run) -> Changes | None:
        """What changed in a run since the full run before it. None: first run, or the two can't be compared."""
        if not run.is_full:
            return None
        before = next((r for r in site.runs[site.runs.index(run) + 1 :] if r.is_full), None)
        key = (run.id, _stamp(run.folder), before and (before.id, _stamp(before.folder)))
        with self._lock:
            if key not in self._changes:
                self._changes[key] = self._compare(run, before)
            return self._changes[key]

    @staticmethod
    def _compare(run: Run, before: Run | None) -> Changes | None:
        assert run.result is not None
        try:
            if (run.folder / CHANGES).exists():  # a scheduled run has already compared itself
                c = Retest.model_validate_json((run.folder / CHANGES).read_text(encoding="utf-8"))
            elif before is None:
                return None
            else:
                c = changes_since(load_run(before.folder, before.result), run.folder, run.result)
        except (OSError, ValueError):
            return None
        if c.of_run == run.result.run_id:  # the first scheduled run is compared with nothing
            return None
        return Changes(c.of_run, tuple(f for f in run.open if f.id in c.new_ids),
                       tuple(i.finding for i in c.by_status(RetestStatus.FIXED)),
                       len(c.by_status(RetestStatus.NOT_RETESTED)))  # fmt: skip
