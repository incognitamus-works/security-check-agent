"""Benchmark (B17): how much of what is known to be wrong with a lab target does a run find, and how much of what it reports is wrong?

Each lab target has an **answer key** (``lab/benchmark/<target>.yaml``), written by hand:

* ``issues``: the target's published vulnerabilities, taken from the application's own list and
  not from what the tool happens to find. ``found_by`` says which finding would count as
  finding it. ``gap`` says why the tool is not expected to (no check, or left out on purpose);
  such an issue still counts against the total.
* ``also_true`` / ``false_alarms``: findings that are not on the published list, each looked at
  by a person and judged right or wrong. Anything not judged yet is "unreviewed": it is counted
  as neither, and shown, so a new false alarm can't hide.
* ``features``: what recon should and should not see on the site.

A recorded run (``lab/benchmark/history.json``) keeps what the run reported, not its score. Scores are
worked out again each time from the current answer key, so old and new versions are always
measured with the same ruler.

Findings that did not reproduce are not reported as problems, so they count neither as found nor
as false alarms. Attack chains (C8.3) are judged like any other finding.
"""

from __future__ import annotations

import re
import subprocess
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from seccheck import __version__
from seccheck.checks.applicability import Feature
from seccheck.lab.setup import require_loopback
from seccheck.models.checks import CATALOG, expand_check_ids
from seccheck.models.findings import OutcomeStatus, VerificationStatus
from seccheck.models.run import RunResult
from seccheck.models.scope import Scope


class BenchmarkError(Exception):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# -- answer key ---------------------------------------------------------------------------------------


class Matcher(_Strict):
    """Which findings are meant: the check, and optionally its URL path (whole), title and description (part), as regular expressions."""

    check: str
    path: str | None = None
    title: str | None = None
    detail: str | None = None  # for a finding whose title says too little, such as a list of technologies

    @field_validator("check")
    @classmethod
    def _known(cls, v: str) -> str:
        if v not in CATALOG:
            raise ValueError(f"unknown check id {v!r}")
        return v

    @field_validator("path", "title", "detail")
    @classmethod
    def _regex(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                re.compile(v)
            except re.error as e:
                raise ValueError(f"not a regular expression: {v!r} ({e})") from None
        return v

    def hits(self, f: RecordedFinding) -> bool:
        return (
            f.check == self.check
            and (self.path is None or re.fullmatch(self.path, f.path) is not None)
            and (self.title is None or re.search(self.title, f.title) is not None)
            and (self.detail is None or re.search(self.detail, f.detail) is not None)
        )


class Issue(_Strict):
    id: str
    title: str
    refs: list[str] = Field(min_length=1)  # names in the application's own list
    found_by: list[Matcher] = Field(default_factory=list)
    gap: str | None = None

    @model_validator(mode="after")
    def _findable_or_explained(self) -> Issue:
        if not self.found_by and not self.gap:
            raise ValueError(f"{self.id}: needs found_by, or a gap that says why nothing can find it")
        return self


class Judged(Matcher):
    why: str = Field(min_length=1)


class Features(_Strict):
    present: list[str] = Field(default_factory=list)
    absent: list[str] = Field(default_factory=list)

    @field_validator("present", "absent")
    @classmethod
    def _known(cls, v: list[str]) -> list[str]:
        if bad := [n for n in v if n not in Feature.__members__]:
            raise ValueError(f"unknown feature: {', '.join(bad)}")
        return v


class AnswerKey(_Strict):
    name: str
    app: str
    source: str
    scope: str  # scope file, relative to lab/
    pre_approved: list[str]  # doubtful actions the benchmark may take on this lab target
    disabled: dict[str, str] = Field(default_factory=dict)  # check or category -> why the benchmark leaves it out
    issues: list[Issue] = Field(min_length=1)
    not_issues: dict[str, str] = Field(default_factory=dict)  # name in the application's list -> why it isn't counted
    also_true: list[Judged] = Field(default_factory=list)
    false_alarms: list[Judged] = Field(default_factory=list)
    features: Features = Field(default_factory=Features)

    @property
    def disabled_checks(self) -> set[str]:
        return expand_check_ids(list(self.disabled))

    @model_validator(mode="after")
    def _consistent(self) -> AnswerKey:
        if both := self.disabled_checks & set(self.pre_approved):
            raise ValueError(f"both disabled and pre-approved: {', '.join(sorted(both))}")
        ids = [i.id for i in self.issues]
        if dupes := {i for i in ids if ids.count(i) > 1}:
            raise ValueError(f"issue id used twice: {', '.join(sorted(dupes))}")
        refs = [r for i in self.issues for r in i.refs]
        if both := set(refs) & set(self.not_issues):
            raise ValueError(f"listed both as an issue and as not one: {', '.join(sorted(both))}")
        if both := set(self.features.present) & set(self.features.absent):
            raise ValueError(f"feature both present and absent: {', '.join(sorted(both))}")
        return self


def load_key(path: str | Path) -> AnswerKey:
    path = Path(path)
    try:
        return AnswerKey.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        raise BenchmarkError(f"no answer key: {path}") from None
    except (yaml.YAMLError, ValidationError) as e:
        raise BenchmarkError(f"{path}: {e}") from None


def load_keys(folder: str | Path) -> dict[str, AnswerKey]:
    return {p.stem: load_key(p) for p in sorted(Path(folder).glob("*.yaml"))}


def benchmark_scope(scope: Scope, key: AnswerKey) -> Scope:
    """The lab scope with the key's approvals. Only for targets on this machine: nobody is asked during a benchmark."""
    require_loopback(scope.target)
    return Scope.model_validate({
        **scope.model_dump(),
        "checks": {"disable": sorted(key.disabled_checks)}, "config_review": "skip",
        "on_doubtful": "pre_approved" if key.pre_approved else "skip", "pre_approved_checks": key.pre_approved,
    })  # fmt: skip


# -- recorded runs --------------------------------------------------------------------------------------


class RecordedFinding(_Strict):
    check: str
    title: str
    path: str
    detail: str = ""  # start of the description
    severity: str
    status: VerificationStatus


class RecordedRun(_Strict):
    target: str
    version: str
    commit: str  # "+" at the end: there were uncommitted changes
    label: str = ""
    run_id: str
    date: datetime
    minutes: float
    requests: int
    logged_in: bool
    findings: list[RecordedFinding]
    not_run: dict[str, str]  # check -> why
    errors: dict[str, str] = Field(default_factory=dict)  # the ones of those that crashed: a bug in the tool
    features: list[str]


class History(_Strict):
    runs: list[RecordedRun] = Field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> History:
        path = Path(path)
        if not path.exists():
            return cls()
        try:
            return cls.model_validate_json(path.read_text(encoding="utf-8"))
        except ValidationError as e:
            raise BenchmarkError(f"{path}: {e}") from None

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.model_dump_json(indent=1) + "\n", encoding="utf-8", newline="\n")

    def last(self, target: str) -> RecordedRun | None:
        return next((r for r in reversed(self.runs) if r.target == target), None)

    def add(self, run: RecordedRun) -> None:
        """Add a run; recording the same run again replaces it."""
        self.runs = [r for r in self.runs if r.run_id != run.run_id] + [run]


def git_commit(folder: str | Path) -> str:
    """Short commit of the source tree, with "+" if files the tool is made of were changed since."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(folder), *args], capture_output=True, text=True, check=True).stdout.strip()

    try:
        return git("rev-parse", "--short=7", "HEAD") + ("+" if git("status", "--porcelain", "--", "src") else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _path(url: str | None) -> str:
    """The URL's path, with the route of a single-page app: /#/score-board."""
    parts = urlsplit(url or "")
    return (parts.path or "/") + (f"#{parts.fragment}" if parts.fragment.startswith("/") else "")


def record(target: str, result: RunResult, *, commit: str = "unknown", label: str = "") -> RecordedRun:
    return RecordedRun(
        target=target, version=__version__, commit=commit, label=label, run_id=result.run_id, date=result.started_at,
        minutes=round((result.finished_at - result.started_at).total_seconds() / 60, 1),
        requests=result.requests_sent, logged_in=result.recon.logged_in,
        findings=[
            RecordedFinding(check=f.check_id, title=f.title, path=_path(f.url), detail=f.description[:300],
                            severity=f.severity.value, status=f.status)
            for f in result.findings
        ],
        errors={o.check_id: (o.reason or "")[:200] for o in result.outcomes if o.status is OutcomeStatus.ERROR},
        not_run={o.check_id: (o.reason or "")[:200] for o in result.outcomes if o.status is not OutcomeStatus.RAN},
        features=sorted(result.recon.features),
    )  # fmt: skip


def unusable(result: RunResult) -> str | None:
    """Why a run says nothing about the tool's quality (the lab was broken, not the checks), or None."""
    if result.stopped:
        return f"the run stopped early ({result.stopped})"
    if result.recon.mode != "browser":
        return "recon did not use the browser, so it saw less of the site than a normal run"
    if not result.recon.logged_in:
        return "recon could not log in as the test account (is the lab set up? seccheck lab setup)"
    return None


# -- scoring --------------------------------------------------------------------------------------------


class IssueStatus(StrEnum):
    FOUND = "found"
    MISSED = "missed"  # a check that should have found it ran
    NOT_RUN = "not run"  # the check that should find it did not run
    GAP = "gap"  # known: no check, or left out on purpose


class IssueResult(_Strict):
    issue: Issue
    status: IssueStatus
    note: str = ""


class Score(_Strict):
    issues: list[IssueResult]
    true: list[RecordedFinding]
    false: list[tuple[RecordedFinding, str]]
    unreviewed: list[RecordedFinding]
    not_reproduced: int
    crashed: dict[str, str]  # check -> error
    features_missed: list[str]  # there, but recon did not see it: checks are skipped that should run
    features_wrong: list[str]  # not there, but recon thinks so

    def count(self, status: IssueStatus) -> int:
        return sum(i.status is status for i in self.issues)

    @property
    def found_share(self) -> float:
        """Of everything on the application's list."""
        return self.count(IssueStatus.FOUND) / len(self.issues)

    @property
    def covered_share(self) -> float | None:
        """Of what the tool claims to find (gaps left out)."""
        n = len(self.issues) - self.count(IssueStatus.GAP)
        return self.count(IssueStatus.FOUND) / n if n else None

    @property
    def false_share(self) -> float | None:
        """Of the findings somebody has judged."""
        n = len(self.true) + len(self.false)
        return len(self.false) / n if n else None


def score(run: RecordedRun, key: AnswerKey) -> Score:
    reported = [f for f in run.findings if f.status is not VerificationStatus.NOT_REPRODUCED]
    issues = []
    for i in key.issues:
        checks = sorted({m.check for m in i.found_by})
        if any(m.hits(f) for m in i.found_by for f in reported):
            issues.append(IssueResult(issue=i, status=IssueStatus.FOUND))
        elif i.gap:
            issues.append(IssueResult(issue=i, status=IssueStatus.GAP, note=i.gap))
        elif all(c in run.not_run for c in checks):
            issues.append(IssueResult(issue=i, status=IssueStatus.NOT_RUN, note="; ".join(f"{c}: {run.not_run[c]}" for c in checks)))
        else:
            flaky = any(m.hits(f) for m in i.found_by for f in run.findings)
            issues.append(IssueResult(issue=i, status=IssueStatus.MISSED, note="seen once, but it did not reproduce" if flaky else ""))

    true, false, unreviewed = [], [], []
    for f in reported:
        right = any(m.hits(f) for i in key.issues for m in i.found_by) or any(m.hits(f) for m in key.also_true)
        wrong = next((m.why for m in key.false_alarms if m.hits(f)), None)
        if right and wrong:
            raise BenchmarkError(f"the {key.name} answer key calls this finding both right and wrong: {f.check} {f.title} ({f.path})")
        if wrong:
            false.append((f, wrong))
        else:
            (true if right else unreviewed).append(f)
    return Score(
        issues=issues, true=true, false=false, unreviewed=unreviewed, not_reproduced=len(run.findings) - len(reported),
        crashed=run.errors,
        features_missed=[n for n in key.features.present if n not in run.features],
        features_wrong=[n for n in key.features.absent if n in run.features],
    )  # fmt: skip


class Change(_Strict):
    better: list[str] = Field(default_factory=list)
    worse: list[str] = Field(default_factory=list)


def compare(before: Score, now: Score) -> Change:
    c = Change()
    was = {i.issue.id: i.status for i in before.issues}
    for i in now.issues:
        if i.status is IssueStatus.FOUND and was[i.issue.id] is not IssueStatus.FOUND:
            c.better.append(f"now found: {i.issue.title}")
        elif i.status is not IssueStatus.FOUND and was[i.issue.id] is IssueStatus.FOUND:
            c.worse.append(f"no longer found: {i.issue.title}" + (f" ({i.note})" if i.note else ""))

    def names(s: Score) -> set[str]:
        return {f"{f.check} {f.title} ({f.path})" for f, _ in s.false}

    c.worse += [f"new false alarm: {n}" for n in sorted(names(now) - names(before))]
    c.better += [f"false alarm gone: {n}" for n in sorted(names(before) - names(now))]
    c.worse += [f"now crashes: {n} ({now.crashed[n]})" for n in now.crashed if n not in before.crashed]
    c.better += [f"no longer crashes: {n}" for n in before.crashed if n not in now.crashed]
    for attr, text in (("features_missed", "recon misses"), ("features_wrong", "recon wrongly sees")):
        a, b = set(getattr(before, attr)), set(getattr(now, attr))
        c.worse += [f"{text}: {n}" for n in sorted(b - a)]
        c.better += [f"{text} no longer: {n}" for n in sorted(a - b)]
    return c


# -- scorecard ------------------------------------------------------------------------------------------


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.0%}"


def _md(text: str) -> str:
    """Finding titles can hold text from the site: keep it from becoming markup."""
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", " ".join(text.split()))


def _by_text(findings: list[tuple[RecordedFinding, str]]) -> list[str]:
    return [f"- {f.check} {_md(f.title)} (`{f.path.replace('`', '')}`)" + (f": {_md(why)}" if why else "") for f, why in findings]


def render_scorecard(keys: dict[str, AnswerKey], history: History) -> str:
    out = [
        "# Benchmark scorecard",
        "",
        "Written by `seccheck benchmark`; don't edit by hand. How to read and update it: [README](../README.md#benchmark).",
        "",
        "- **Found**: of all issues on the application's own list, including those no check exists for.",
        "- **Of covered**: the same, without the known gaps.",
        "- **False alarms**: of the reported findings that somebody has judged. Unreviewed ones are not in it.",
        "",
        "All rows are scored with the current answer key.",
    ]
    for name, key in keys.items():
        runs = [(r, score(r, key)) for r in history.runs if r.target == name]
        out += ["", f"## {key.app}", "", f"Issues from: {key.source}", ""]
        if not runs:
            out.append("No run recorded yet.")
            continue
        out += ["| Date | Version | Found | Of covered | Missed | Not run | Gaps | False alarms | Unreviewed | Requests | Minutes |",
                "|---|---|---|---|---|---|---|---|---|---|---|"]  # fmt: skip
        for r, s in runs:
            n = {st: s.count(st) for st in IssueStatus}
            judged = len(s.true) + len(s.false)
            what = f"{r.version} `{r.commit}`" + (f" {_md(r.label)}" if r.label else "")
            out.append(
                f"| {r.date:%Y-%m-%d} | {what} | {n[IssueStatus.FOUND]}/{len(s.issues)} ({pct(s.found_share)}) | {pct(s.covered_share)} "
                f"| {n[IssueStatus.MISSED]} | {n[IssueStatus.NOT_RUN]} | {n[IssueStatus.GAP]} | {len(s.false)}/{judged} ({pct(s.false_share)}) "
                f"| {len(s.unreviewed)} | {r.requests} | {r.minutes:g} |")  # fmt: skip
        r, s = runs[-1]
        if len(runs) > 1:
            c = compare(runs[-2][1], s)
            out += ["", "Since the run before: " + ("no change." if not (c.better or c.worse) else "")]
            out += [f"- worse: {_md(t)}" for t in c.worse] + [f"- better: {_md(t)}" for t in c.better]
        out += ["", "### Latest run, issue by issue", "", "| Issue | Check | Result | Why |", "|---|---|---|---|"]
        for i in s.issues:
            checks = ", ".join(sorted({m.check for m in i.issue.found_by})) or "none"
            out.append(f"| {_md(i.issue.title)} | {checks} | {i.status.value} | {_md(i.note)} |")
        out += ["", f"### False alarms ({len(s.false)})", "", *(_by_text(s.false) or ["None."])]
        if s.unreviewed:
            out += ["", f"### Unreviewed ({len(s.unreviewed)})", "", *_by_text([(f, "") for f in s.unreviewed])]
        if s.crashed:
            out += ["", f"### Checks that crashed ({len(s.crashed)})", "", *(f"- {c}: {_md(why)}" for c, why in s.crashed.items())]
        out += ["", "### Recon", "",
                f"- Features missed: {', '.join(s.features_missed) or 'none'}",
                f"- Features wrongly seen: {', '.join(s.features_wrong) or 'none'}"]  # fmt: skip
    return "\n".join(out) + "\n"
