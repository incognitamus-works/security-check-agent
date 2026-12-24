"""Scheduled runs (B18): what changed since the last one, one run at a time, and the command to set it up.

``seccheck scheduled`` is an ordinary unattended run, so every safety rule holds: the scope and the owner's
authorization are checked again each time, and doubtful actions are skipped unless scope.yaml approves them in
advance. Afterwards the findings are compared with the last scheduled run of the same site, with the same care
as a retest: "gone" only if the check really looked again. What could not be judged stays on the list until a
later run can judge it.

``seccheck schedule`` only prints the command that sets up the job. The owner of the machine runs it.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from seccheck.evidence.redact import Redactor
from seccheck.models.findings import VerificationStatus
from seccheck.models.retest import Retest, RetestStatus
from seccheck.models.run import RunResult
from seccheck.orchestrator.retest import Previous, Situation, Traffic, _bad, _start_status, judge, merge_maps
from seccheck.recon import SiteMap

CHANGES = "changes.json"


class AlreadyRunningError(Exception):
    pass


@contextmanager
def one_at_a_time(runs_dir: Path, target: str) -> Iterator[None]:
    """Refuse to start while another scheduled or console run of the same site is going. The system drops the lock if we crash."""
    runs_dir.mkdir(parents=True, exist_ok=True)
    name = hashlib.sha256(target.rstrip("/").encode()).hexdigest()[:12]
    with open(runs_dir / f".scheduled-{name}.lock", "a+b") as f:
        f.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise AlreadyRunningError(f"another run of {target} is still going") from None
        try:
            yield
        finally:
            if os.name == "nt":
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def load_run(run_dir: Path, result: RunResult | None = None) -> Previous:
    """An earlier run to compare with. If it was a scheduled one, what it could not judge is still open."""
    result = result or RunResult.load(run_dir / "results.json")
    findings = [(result.run_id, f) for f in result.findings if f.status is not VerificationStatus.NOT_REPRODUCED]
    if (run_dir / CHANGES).exists():
        changes = Retest.model_validate_json((run_dir / CHANGES).read_text(encoding="utf-8"))
        findings += [(i.from_run, i.finding) for i in changes.by_status(RetestStatus.NOT_RETESTED)]
    return Previous(run_dir, result, SiteMap.load(run_dir / "sitemap.json"), tuple(findings))


def last_scheduled(runs_dir: Path, target: str, *, before: str) -> Previous | None:
    """The newest earlier scheduled run of this site (run ids start with the time). Unreadable ones are passed over."""
    for d in sorted((p.parent for p in runs_dir.glob(f"*/{CHANGES}") if p.parent.name < before), reverse=True):
        try:
            prev = load_run(d)
        except (OSError, ValueError):
            continue
        if prev.result.target.rstrip("/") == target.rstrip("/"):
            return prev
    return None


def changes_since(previous: Previous, run_dir: Path, now: RunResult) -> Retest:
    """What became of ``previous``'s findings in a later full run. Only reads."""
    fresh = SiteMap.load(run_dir / "sitemap.json")
    _, gone = merge_maps(previous.sitemap, fresh)
    status = _start_status(fresh)
    down = "the site's start page did not answer properly this time" if _bad(
        status, _start_status(previous.sitemap)) else ""  # fmt: skip
    return judge(previous, Situation(
        now=now, then=previous.result, gone=gone, down=down,
        login_lost=previous.sitemap.logged_in and not fresh.logged_in,
        traffic=Traffic.read(run_dir, now.run_id),
        traffic_then=Traffic.read(previous.run_dir, previous.result.run_id),
    ))  # fmt: skip


def compare(run_dir: Path, previous: Previous | None) -> Retest:
    """Compare a finished run with the last one and save ``changes.json``. No earlier run: everything is new."""
    now = RunResult.load(run_dir / "results.json")
    if previous is None:
        current = [f.id for f in now.findings if f.status is not VerificationStatus.NOT_REPRODUCED]
        changes = Retest(of_run=now.run_id, of_finished_at=now.finished_at, items=[], new_ids=current)
    else:
        changes = changes_since(previous, run_dir, now)
    (run_dir / CHANGES).write_text(changes.model_dump_json(indent=2), encoding="utf-8")
    return changes


def changes_text(now: RunResult, changes: Retest, redactor: Redactor) -> str:
    """changes.md: what a person needs to read after a scheduled run."""
    first = changes.of_run == now.run_id
    by_id = {f.id: f for f in now.findings}

    def clean(s: str) -> str:
        return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", " ".join(redactor.text(s).split()))

    lines = [f"# Scheduled run: {clean(now.target)}", "",
             f"Run {now.run_id}, " + ("the first scheduled run, so every finding counts as new." if first
                                      else f"compared with run {changes.of_run}.")]  # fmt: skip
    if now.stopped:
        lines += ["", f"**This run stopped early:** {clean(now.stopped)}"]
    lines += ["", f"## New ({len(changes.new_ids)})", ""]
    lines += [f"- **{by_id[i].severity.value}** {clean(by_id[i].title)} ({by_id[i].check_id}, {i})" for i in changes.new_ids]
    for status, head in ((RetestStatus.FIXED, "Gone"), (RetestStatus.STILL_PRESENT, "Still there"),
                         (RetestStatus.NOT_RETESTED, "Could not be judged this time")):  # fmt: skip
        items = changes.by_status(status)
        if items:
            lines += ["", f"## {head} ({len(items)})", ""]
            lines += [f"- **{i.finding.severity.value}** {clean(i.finding.title)} ({i.finding.check_id})"
                      + ("" if status is RetestStatus.STILL_PRESENT else f": {clean(i.reason)}") for i in items]  # fmt: skip
    return "\n".join(lines) + "\n"


# -- setting it up ---------------------------------------------------------------------------------


def _ps(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def setup_command(
    exe: str, args: list[str], folder: Path, target: str, *, at: str, weekly: str | None, windows: bool
) -> str:
    """The command that sets up the job: Task Scheduler on Windows, a crontab line elsewhere."""
    hour, minute = map(int, at.split(":"))
    if windows:
        # Paths can't hold a double quote on Windows, so quoting every argument is enough.
        argument = " ".join(f'"{a}"' for a in args)
        trigger = f"-Weekly -DaysOfWeek {weekly}" if weekly else "-Daily"
        host = re.sub(r"[^\w.-]", "-", urlsplit(target).netloc)
        return (f"Register-ScheduledTask -TaskName {_ps('seccheck ' + host)} "
                f"-Action (New-ScheduledTaskAction -Execute {_ps(exe)} -Argument {_ps(argument)} "
                f"-WorkingDirectory {_ps(str(folder))}) "
                f"-Trigger (New-ScheduledTaskTrigger {trigger} -At {hour:02}:{minute:02})")  # fmt: skip
    import shlex

    day = str(["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"].index(weekly.lower())) \
        if weekly else "*"
    command = f"cd {shlex.quote(str(folder))} && {shlex.join([exe, *args])}"
    return f"{minute} {hour} * * {day} " + command.replace("%", r"\%")  # cron reads a bare % as a new line


__all__ = ["CHANGES", "AlreadyRunningError", "changes_since", "changes_text", "compare", "last_scheduled", "load_run", "one_at_a_time",
           "setup_command"]  # fmt: skip
