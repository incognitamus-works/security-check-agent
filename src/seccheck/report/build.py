"""Basic reporter (A6), build step B9: one run folder -> a ``Report`` (saved as report.json, rendered as report.md).

Inputs are what the run left behind: ``results.json`` (B7), ``evidence.sqlite``
(B5) and ``audit.sqlite`` (B1). The reporter sends nothing over the network and
changes none of them; the two databases are opened read-only.

Everything in a report is treated as untrusted text: titles, URLs and notes can
carry site content (a ``Server`` header, a page title). It is run through a
redactor once more (evidence was already redacted at capture, R12; this also
covers text that modules wrote into findings) and the Markdown renderer
escapes it, so site content can't add links, images or HTML to the report.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from seccheck import __version__
from seccheck.evidence.redact import Redactor
from seccheck.models.checks import CATALOG, CATEGORIES
from seccheck.models.config_review import ConfigReview, Rating
from seccheck.models.findings import Finding, OutcomeStatus, Severity, VerificationStatus
from seccheck.models.run import PurchaseRow, ReconSummary, RunResult
from seccheck.safety.audit import AuditHead, verify_audit_chain

SCHEMA_VERSION = "1"

SEVERITY_ORDER: tuple[Severity, ...] = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
_STATUS_ORDER = {VerificationStatus.CONFIRMED: 0, VerificationStatus.UNVERIFIED: 1, VerificationStatus.NOT_REPRODUCED: 2}


class ReportError(Exception):
    """The run folder can't be reported on (no results.json, or it doesn't parse)."""


class EvidenceRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: str | None = None  # None: not found in the evidence store
    summary: str
    file: str | None = None  # screenshots: path relative to the run folder


class ReportFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    check_id: str
    check_title: str
    category: str
    title: str
    severity: Severity
    status: VerificationStatus
    source: str
    url: str | None
    description: str
    business_impact: str
    reproduction: list[str]
    recommendation: str
    verification_note: str | None
    evidence: list[EvidenceRef]
    chained_from: list[str]
    tags: list[str]
    found_at: datetime


class CoverageRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str
    title: str
    status: OutcomeStatus
    reason: str | None
    finding_ids: list[str]


class CoverageCategory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: str
    name: str
    checks: list[CoverageRow]


class ReportSkip(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str
    what: str
    request: str
    level: str
    risk_reasons: list[str]
    why_skipped: str
    audit_event_id: int


class AuditSummary(BaseModel):
    """Whether the audit log's hash chain still holds (R6)."""

    model_config = ConfigDict(extra="forbid")

    present: bool
    events: int = 0
    head_event_id: int | None = None
    head_hash: str | None = None
    chain_ok: bool = False
    unchained: bool = False  # log written before B9 had hashes
    matches_results: bool | None = None  # results.json's recorded head is still in the log with the same hash
    problems: list[str] = Field(default_factory=list)


class Summary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: str
    by_severity: dict[str, dict[str, int]]  # severity -> {"confirmed": n, "unverified": n}
    not_reproduced: int
    outcomes: dict[str, int]
    highest: Severity | None


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: datetime
    generator: str
    run_id: str
    target: str
    environment: str
    authorization: str
    started_at: datetime
    finished_at: datetime
    stopped: str | None
    requests_sent: int
    summary: Summary
    findings: list[ReportFinding]  # confirmed and unverified, most severe first
    not_reproduced: list[ReportFinding]  # likely false positives, kept for transparency
    skipped_actions: list[ReportSkip]
    purchases: list[PurchaseRow] = Field(default_factory=list)  # R7.5 reconciliation, one row per order
    config_review: ConfigReview | None = None  # section 7, owner-reported
    coverage: list[CoverageCategory]
    recon: ReconSummary
    notes: list[str]
    audit: AuditSummary

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        return path


# -- evidence ---------------------------------------------------------------------------------


def _evidence_summary(kind: str, label: str | None, data: dict[str, Any]) -> str:
    if kind == "http":
        req, resp = data.get("request") or {}, data.get("response") or {}
        line = f"{req.get('method', '?')} {req.get('url', '?')}"
        if resp:
            line += f" -> {resp.get('status', '?')}"
        elif data.get("error"):
            line += f" -> error: {data['error']}"
        return f"{label}: {line}" if label else line
    if kind == "timing":
        parts = [f"{name} median {s['median']:.0f} ms (n={s['n']})" for name, s in (data.get("stats") or {}).items()]
        return f"{label or 'timing'}: {', '.join(parts) or 'no samples'}"
    if kind == "note":
        text = " ".join(str(data.get("text", "")).split())
        if len(text) > 160:
            text = text[:157] + "..."
        return f"{label}: {text}" if label else text
    if kind == "screenshot":
        return label or "screenshot"
    return label or kind


def _load_evidence(run_dir: Path) -> dict[str, EvidenceRef]:
    db_path = run_dir / "evidence.sqlite"
    if not db_path.exists():
        return {}
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = db.execute("SELECT id, kind, label, data FROM evidence ORDER BY id").fetchall()
    finally:
        db.close()
    out: dict[str, EvidenceRef] = {}
    for id_, kind, label, data in rows:
        eid = f"E{id_}"
        try:
            parsed = json.loads(data)
        except ValueError:
            parsed = {}
        out[eid] = EvidenceRef(
            id=eid, kind=kind, summary=_evidence_summary(kind, label, parsed if isinstance(parsed, dict) else {}),
            file=f"evidence/{eid}.png" if kind == "screenshot" else None,
        )  # fmt: skip
    return out


# -- audit ------------------------------------------------------------------------------------


def _audit_summary(run_dir: Path, result: RunResult) -> AuditSummary:
    path = run_dir / "audit.sqlite"
    if not path.exists():
        return AuditSummary(present=False, problems=["audit.sqlite is missing from the run folder"])
    expected = AuditHead(result.audit_head.event_id, result.audit_head.hash) if result.audit_head else None
    try:
        check = verify_audit_chain(path, result.run_id, expected)
    except sqlite3.DatabaseError as e:
        return AuditSummary(present=True, problems=[f"audit.sqlite can't be read: {e}"])
    matches = None
    if expected is not None and not check.unchained:
        matches = not any("results.json" in p or "cut short" in p for p in check.problems)
    return AuditSummary(
        present=True, events=check.events, head_event_id=check.head.event_id if check.head else None,
        head_hash=check.head.hash if check.head else None, chain_ok=check.ok, unchained=check.unchained,
        matches_results=matches, problems=check.problems,
    )  # fmt: skip


# -- building -----------------------------------------------------------------------------------


def _finding(f: Finding, red: Redactor, evidence: dict[str, EvidenceRef]) -> ReportFinding:
    meta = CATALOG[f.check_id]
    refs = [
        evidence.get(e) or EvidenceRef(id=e, summary="not found in the evidence store")
        for e in f.evidence_ids
    ]  # fmt: skip
    return ReportFinding(
        id=f.id, check_id=f.check_id, check_title=meta.title, category=CATEGORIES[meta.category],
        title=red.text(f.title), severity=f.severity, status=f.status, source=f.source.value,
        url=red.url(f.url) if f.url else None, description=red.text(f.description),
        business_impact=red.text(f.business_impact), reproduction=[red.text(s) for s in f.reproduction],
        recommendation=red.text(f.recommendation),
        verification_note=red.text(f.verification_note) if f.verification_note else None,
        evidence=[r.model_copy(update={"summary": red.text(r.summary)}) for r in refs],
        chained_from=list(f.chained_from), tags=list(f.tags), found_at=f.found_at,
    )  # fmt: skip


def _sort_key(f: ReportFinding) -> tuple[int, int, int]:
    num = int(f.id[1:]) if f.id[1:].isdigit() else 0
    return SEVERITY_ORDER.index(f.severity), _STATUS_ORDER[f.status], num


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _verdict(findings: list[ReportFinding], not_reproduced: int, result: RunResult) -> str:
    confirmed = [f for f in findings if f.status is VerificationStatus.CONFIRMED]
    unverified = len(findings) - len(confirmed)
    if not findings:
        text = "No findings."
        ran = len(result.by_status(OutcomeStatus.RAN))
        text += f" {_plural(ran, 'check')} ran; see the coverage table for what was not tested and why."
    else:
        counts = Counter(f.severity for f in findings)
        sev = ", ".join(f"{counts[s]} {s.value}" for s in SEVERITY_ORDER if counts[s])
        text = f"{_plural(len(findings), 'finding')} ({sev})"
        detail = [f"{len(confirmed)} confirmed by a second request"] if confirmed else []
        if unverified:
            detail.append(f"{unverified} not yet verified")
        text += ": " + ", ".join(detail) + "."
    if not_reproduced:
        one = not_reproduced == 1
        text += (f" {_plural(not_reproduced, 'more result')} did not reproduce and {'is' if one else 'are'} listed"
                 f" separately as {'a likely false positive' if one else 'likely false positives'}.")  # fmt: skip
    if result.stopped:
        text += f" The run stopped early ({result.stopped}), so some checks did not run."
    owner = [p for p in result.purchases if p.needs_owner]
    if owner:
        text += f" {_plural(len(owner), 'order')} could not be refunded in full: see Purchases and refunds."
    gaps = result.config_review.by_rating(Rating.GAP) if result.config_review else []
    if gaps:
        text += f" Separately, the owner's own answers show {_plural(len(gaps), 'gap')}: see Config review."
    return text


def _config_review(cr: ConfigReview, red: Redactor) -> ConfigReview:
    return cr.model_copy(update={"answered_by": red.text(cr.answered_by), "items": [
        i.model_copy(update={"note": red.text(i.note), "looked_at": red.text(i.looked_at)}) for i in cr.items]})


def build_report(run_dir: str | Path, *, redactor: Redactor | None = None) -> Report:
    """Read a run folder and assemble its report. ``redactor`` defaults to pattern rules only;
    pass ``Redactor.for_scope(scope, env)`` to also scrub the scope's test-account credentials."""
    run_dir = Path(run_dir)
    results = run_dir / "results.json"
    if not results.exists():
        raise ReportError(f"no results.json in {run_dir}; reports are made from a finished `seccheck run`")
    try:
        result = RunResult.load(results)
    except (OSError, ValueError) as e:
        raise ReportError(f"cannot read {results}: {e}") from e

    red = redactor or Redactor()
    evidence = _load_evidence(run_dir)
    all_findings = sorted((_finding(f, red, evidence) for f in result.findings), key=_sort_key)
    findings = [f for f in all_findings if f.status is not VerificationStatus.NOT_REPRODUCED]
    not_reproduced = [f for f in all_findings if f.status is VerificationStatus.NOT_REPRODUCED]

    by_sev: dict[str, dict[str, int]] = {}
    for s in SEVERITY_ORDER:
        of = [f for f in findings if f.severity is s]
        by_sev[s.value] = {
            "confirmed": sum(f.status is VerificationStatus.CONFIRMED for f in of),
            "unverified": sum(f.status is VerificationStatus.UNVERIFIED for f in of),
        }

    coverage = []
    for cat, name in CATEGORIES.items():
        rows = [
            CoverageRow(check_id=o.check_id, title=CATALOG[o.check_id].title, status=o.status,
                        reason=red.text(o.reason) if o.reason else None, finding_ids=list(o.finding_ids))
            for o in result.outcomes if CATALOG[o.check_id].category == cat
        ]  # fmt: skip
        coverage.append(CoverageCategory(category=cat, name=name, checks=rows))

    skips = [
        ReportSkip(check_id=s.check_id, what=red.text(s.what), request=red.text(s.request), level=s.level,
                   risk_reasons=[red.text(r) for r in s.risk_reasons], why_skipped=red.text(s.why_skipped),
                   audit_event_id=s.gate_event_id)
        for s in result.skipped_actions
    ]  # fmt: skip

    recon = result.recon.model_copy(update={"notes": [red.text(n) for n in result.recon.notes]})
    return Report(
        generated_at=datetime.now(UTC), generator=f"seccheck {__version__}",
        run_id=result.run_id, target=result.target, environment=result.environment,
        authorization=red.text(result.authorization), started_at=result.started_at, finished_at=result.finished_at,
        stopped=red.text(result.stopped) if result.stopped else None, requests_sent=result.requests_sent,
        summary=Summary(
            verdict=_verdict(findings, len(not_reproduced), result), by_severity=by_sev,
            not_reproduced=len(not_reproduced),
            outcomes={s.value: len(result.by_status(s)) for s in OutcomeStatus},
            highest=findings[0].severity if findings else None,
        ),
        findings=findings, not_reproduced=not_reproduced, skipped_actions=skips, coverage=coverage, recon=recon,
        config_review=_config_review(result.config_review, red) if result.config_review else None,
        purchases=[p.model_copy(update={"what": red.text(p.what), "site_ref": red.text(p.site_ref) if p.site_ref else None,
                                        "problems": [red.text(x) for x in p.problems], "note": red.text(p.note)})
                   for p in result.purchases],
        notes=[red.text(n) for n in result.notes], audit=_audit_summary(run_dir, result),
    )  # fmt: skip
