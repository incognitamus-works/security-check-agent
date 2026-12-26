"""Render a ``Report`` as Markdown (report.md).

Every value that came from the run is passed through ``_t`` (text) or ``_code``
(URLs, requests, hashes) before it goes into the document: site content is
data, never markup (R11), so it can't add links, images, HTML or table cells.
"""

from __future__ import annotations

import re
from datetime import datetime

from seccheck.models.config_review import ConfigReview, Rating
from seccheck.models.findings import FindingSource, OutcomeStatus, VerificationStatus
from seccheck.models.retest import RetestStatus
from seccheck.report.build import SEVERITY_ORDER, Report, ReportFinding

# Enough to stop emphasis, code, links/images (no "["), raw HTML (no "<") and table cells (no "|").
# A bare URL in text may still be auto-linked by some viewers, but only to the address it shows.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|~])")

STATUS_LABEL = {
    OutcomeStatus.RAN: "ran",
    OutcomeStatus.NOT_APPLICABLE: "not applicable",
    OutcomeStatus.DISABLED: "disabled",
    OutcomeStatus.BLOCKED_BY_TIER: "blocked by tier",
    OutcomeStatus.SKIPPED: "skipped",
    OutcomeStatus.ERROR: "error",
}
VERIFY_LABEL = {
    VerificationStatus.CONFIRMED: "confirmed (reproduced by a second request)",
    VerificationStatus.UNVERIFIED: "not yet verified",
    VerificationStatus.NOT_REPRODUCED: "did not reproduce",
}


RETEST_LABEL = {
    RetestStatus.FIXED: "fixed",
    RetestStatus.STILL_PRESENT: "still present",
    RetestStatus.NOT_RETESTED: "could not be retested",
}


def _t(s: str | None) -> str:
    """Untrusted text on one line, with Markdown and HTML neutralised."""
    if not s:
        return ""
    s = " ".join(s.split())
    s = _MD_SPECIAL.sub(r"\\\1", s.replace("&", "&amp;"))
    return "\\" + s if s[:1] in ("#", "+", "-", "=") else s  # in case it lands at the start of a line


def _code(s: str | None) -> str:
    """Untrusted text as an inline code span, long enough fences that it can't break out."""
    if not s:
        return ""
    s = " ".join(s.split())
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") or longest else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def time_text(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def duration(start: datetime, end: datetime) -> str:
    secs = int((end - start).total_seconds())
    m, s = divmod(max(secs, 0), 60)
    h, m = divmod(m, 60)
    return f"{h}h {m}m {s}s" if h else f"{m}m {s}s"


def _finding(f: ReportFinding, out: list[str], *, brief: bool = False) -> None:
    out.append(f"### {f.id} · {f.severity.value.upper()} · {_t(f.title)}")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append(f"| Check | {f.check_id} {_t(f.check_title)} ({_t(f.category)}) |")
    status = VERIFY_LABEL[f.status]
    if f.verification_note:
        status += f": {_t(f.verification_note)}"
    if f.score is not None:
        why = f" ({', '.join(f.score.reasons)})" if f.score.reasons else ""
        out.append(f"| Score | {f.score.value:.1f} of 10{why} |")
    out.append(f"| Status | {status} |")
    if f.url:
        out.append(f"| Where | {_code(f.url)} |")
    if f.source != "probed":
        out.append(f"| Source | {f.source.replace('_', ' ')} |")
    if f.chained_from:
        out.append(f"| Combines | {', '.join(f.chained_from)} |")
    out.append("")
    out.append(f"**What was found.** {_t(f.description)}")
    out.append("")
    if brief:
        return
    out.append(f"**Why it matters.** {_t(f.business_impact)}")
    out.append("")
    if f.reproduction:
        out.append("**How to reproduce.**")
        out.append("")
        out += [f"{i}. {_t(step)}" for i, step in enumerate(f.reproduction, 1)]
        out.append("")
    out.append(f"**How to fix.** {_t(f.recommendation)}")
    out.append("")
    if f.evidence:
        out.append("**Evidence.**")
        out.append("")
        for e in f.evidence:
            line = f"- {e.id}: {_code(e.summary)}"
            if e.file:
                line += f" (screenshot: {_code(e.file)})"
            if e.kind is None:
                line = f"- {e.id}: missing from the evidence store"
            out.append(line)
        out.append("")


def _config_review(cr: ConfigReview | None, out: list[str]) -> None:
    out.append("## Config review (owner-reported)")
    out.append("")
    missing = cr.by_rating(Rating.NOT_ASSESSED) if cr else []
    if cr is None or len(missing) == len(cr.items):
        why = "It was turned off for this run." if cr and cr.mode == "skip" else "Nobody answered the questions."
        out.append(f"**Not assessed.** {why} Password storage, backups, logging, alerts, secrets, updates and the "
                   "incident plan can't be judged from outside, so this report says nothing about them, good or bad.")  # fmt: skip
        out.append("")
        return
    who = f"Answered by {_t(cr.answered_by)} on {cr.answered_on}. "
    out.append(who + "These are the owner's own answers, not test results: the agent did not check them.")
    out.append("")
    out.append("| | Question | Result | Answer | Source |")
    out.append("|---|---|---|---|---|")
    for i in cr.items:
        result = {Rating.GOOD: "good", Rating.UNKNOWN: "unknown", Rating.NOT_ASSESSED: "not assessed"}.get(i.rating)
        result = result or f"**gap** ({i.severity.value if i.severity else '-'})"
        answer = _t(i.answer) + (f". {_t(i.note)}" if i.note else "")
        source = "-"
        if i.rating is not Rating.NOT_ASSESSED:
            seen = i.source is FindingSource.VERIFIED_VIA_ACCESS
            source = f"verified via access: {_t(i.looked_at)}" if seen else "owner-reported"
        out.append(f"| {i.id} | {_t(i.title)} | {result} | {answer or '-'} | {source} |")
    out.append("")
    todo = [i for i in cr.items if i.recommendation]
    if todo:
        out.append("**What to do.**")
        out.append("")
        for i in todo:
            first = "Find out first. " if i.rating is Rating.UNKNOWN else ""
            out.append(f"- **{i.id} {_t(i.title)}:** {first}{_t(i.recommendation)}")
        out.append("")


def _retest(r: Report, out: list[str]) -> None:
    rt = r.retest
    if rt is None:
        return
    out += ["## Retest", "", _t(rt.intro), "", "| Result | Was | Severity then | Finding | Why |", "|---|---|---|---|---|"]
    for i in rt.items:
        why = _t(i.reason) + (f" (see {_t(i.now_id)})" if i.now_id else "")
        out.append(f"| **{RETEST_LABEL[i.status]}** | {_t(i.id)} | {i.severity.value} | {i.check_id} {_t(i.title)} | {why} |")
    out.append("")
    if rt.new_ids:
        out += [f"New in this run, found by the same checks: {_t(', '.join(rt.new_ids))}.", ""]


def render_markdown(r: Report) -> str:
    out: list[str] = []
    out.append(f"# Security {'retest' if r.retest else 'check'} report: {_t(r.target)}")
    out.append("")
    out.append("> Authorized test. This report describes a security check that the site owner authorized in writing; "
               "it is meant to help them fix what it found. Handle it as confidential.")  # fmt: skip
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append(f"| Target | {_code(r.target)} ({_t(r.environment)}) |")
    out.append(f"| Authorization | {_t(r.authorization)} |")
    out.append(f"| Run | {_code(r.run_id)} |")
    out.append(f"| When | {time_text(r.started_at)} to {time_text(r.finished_at)} ({duration(r.started_at, r.finished_at)}) |")
    out.append(f"| Requests sent | {r.requests_sent} |")
    if r.stopped:
        out.append(f"| Stopped early | {_t(r.stopped)} |")
    out.append(f"| Generated | {time_text(r.generated_at)} by {_t(r.generator)} |")
    out.append("")

    # -- summary
    out.append("## Summary")
    out.append("")
    out.append(_t(r.summary.verdict))
    out.append("")
    if r.findings:
        out.append("| Severity | Confirmed | Not yet verified |")
        out.append("|---|---:|---:|")
        for s in SEVERITY_ORDER:
            c = r.summary.by_severity[s.value]
            if c["confirmed"] or c["unverified"]:
                out.append(f"| {s.value} | {c['confirmed']} | {c['unverified']} |")
        out.append("")
        out.append("| ID | Severity | Score | Status | Check | Finding |")
        out.append("|---|---|---:|---|---|---|")
        for f in r.findings:
            out.append(f"| {f.id} | {f.severity.value} | {f'{f.score.value:.1f}' if f.score else '-'} | {f.status.value.replace('_', ' ')} | {f.check_id} | {_t(f.title)} |")
        out.append("")
        out.append("Fix from the top down. The score orders findings within a severity; it is this tool's own ranking, not a CVSS "
                   "score.")  # fmt: skip
        out.append("")
    counts = ", ".join(f"{n} {STATUS_LABEL[OutcomeStatus(s)]}" for s, n in r.summary.outcomes.items() if n)
    out.append(f"Checks: {counts}. Every check in the catalog is listed under [Check coverage](#check-coverage) with the reason it did or didn't run.")
    out.append("")
    if not r.audit.chain_ok:
        out.append("**Warning: the audit log failed its integrity check.** See [Audit log](#audit-log).")
        out.append("")

    _retest(r, out)

    # -- findings
    out.append("## Findings")
    out.append("")
    if not r.findings:
        out.append("None.")
        out.append("")
    for f in r.findings:
        _finding(f, out)

    if r.not_reproduced:
        out.append("## Did not reproduce")
        out.append("")
        out.append("Each of these was seen once but not again when re-tested with a second request, so it is probably "
                   "a false positive. It is listed so nothing is hidden.")  # fmt: skip
        out.append("")
        for f in r.not_reproduced:
            _finding(f, out, brief=True)

    _config_review(r.config_review, out)

    # -- skipped actions
    out.append("## Actions not taken to avoid harm")
    out.append("")
    if not r.skipped_actions:
        out.append("None: nothing the checks wanted to send needed approval and was refused.")
        out.append("")
    else:
        out.append("These requests could have affected the site, its data or real users. They were not sent because "
                   "approval was declined or nobody was available to give it (P2). What they would have tested is untested.")  # fmt: skip
        out.append("")
        for s in r.skipped_actions:
            out.append(f"- **{s.check_id}** ({_t(s.level)}): {_t(s.what)}")
            out.append(f"  - Request: {_code(s.request)}")
            if s.risk_reasons:
                out.append(f"  - Risk: {_t('; '.join(s.risk_reasons))}")
            out.append(f"  - Why skipped: {_t(s.why_skipped)} (audit event {s.audit_event_id})")
        out.append("")

    # -- purchases (R7.5)
    if r.purchases:
        out.append("## Purchases and refunds")
        out.append("")
        owner = [p for p in r.purchases if p.needs_owner]
        out.append("Every order the run placed or tried to place, and what happened to it at the end of the run. "
                   + (f"**{len(owner)} order(s) need you to check or refund them by hand.**" if owner
                      else "Every placed order was refunded."))  # fmt: skip
        out.append("")
        out.append("| Order | Check | Site ref | Reserved | Charged | Refunded | Status | Needs you |")
        out.append("|---|---|---|---|---|---|---|---|")
        for p in r.purchases:
            out.append(f"| {_t(p.id)} | {_t(p.check_id)} | {_code(p.site_ref) if p.site_ref else '-'} | "
                       f"{_t(p.reserved)} {_t(p.currency)} | {_t(p.charged) if p.charged else '-'} | {_t(p.refunded)} | "
                       f"{_t(p.status)} | {'**yes**' if p.needs_owner else 'no'} |")  # fmt: skip
        problems = [(p.id, x) for p in r.purchases for x in p.problems]
        if problems:
            out.append("")
            for oid, x in problems:
                out.append(f"- {_t(oid)}: {_t(x)}")
        out.append("")

    # -- coverage
    out.append("## Check coverage")
    out.append("")
    out.append("A check that didn't run is not a pass: it means the site had nothing for it to test, it was turned off, "
               "the environment doesn't allow it, or it isn't built yet. The reason says which.")  # fmt: skip
    out.append("")
    if r.recon.language_note:
        out.append(f"**{_t(r.recon.language_note)}**")
        out.append("")
    for cat in r.coverage:
        if not cat.checks:
            continue
        out.append(f"### {cat.category} {_t(cat.name)}")
        out.append("")
        out.append("| Check | | Result | Reason / findings |")
        out.append("|---|---|---|---|")
        for row in cat.checks:
            detail = _t(row.reason)
            if row.finding_ids:
                detail = ", ".join(row.finding_ids) + (f"; {detail}" if detail else "")
            out.append(f"| {row.check_id} | {_t(row.title)} | {STATUS_LABEL[row.status]}{', incomplete' if row.incomplete else ''} | {detail} |")
        out.append("")

    # -- recon
    rc = r.recon
    out.append("## What was crawled")
    out.append("")
    out.append(f"Recon ({_t(rc.mode)}): {rc.pages} pages, {rc.endpoints} endpoints ({rc.api_endpoints} API).")
    out.append("")
    if rc.logged_in:
        out.append(f"- Also crawled signed in as a user test account: {rc.login_only_pages} page(s) only seen after login")
    out.append(f"- Features: {_t(', '.join(rc.features)) or 'none found'}")
    out.append(f"- Flows: {_t(', '.join(rc.flows)) or 'none found'}")
    out.append(f"- Technology: {_t(', '.join(rc.tech)) or 'not identified'}")
    out += [f"- Note: {_t(n)}" for n in rc.notes]
    out.append("")
    if r.notes:
        out.append("## Run notes")
        out.append("")
        out += [f"- {_t(n)}" for n in r.notes]
        out.append("")

    # -- audit
    a = r.audit
    out.append("## Audit log")
    out.append("")
    if not a.present:
        out.append("**No audit log found.** " + _t("; ".join(a.problems)))
    elif a.unchained:
        out.append(f"{a.events} events. This log was written before hash chaining was added, so its integrity can't be checked.")
    else:
        state = "intact" if a.chain_ok else "**FAILED**"
        out.append(f"Every request the agent sent or refused is in `audit.sqlite` ({a.events} events). Hash chain: {state}.")
        if a.matches_results is True:
            out.append("The head recorded in results.json is still in the log.")
        out.append("")
        if a.head_hash:
            out.append(f"Head: event {a.head_event_id}, {_code(a.head_hash)}")
            out.append("")
            out.append("Keep a copy of this hash somewhere other than this machine. Anyone who can edit the files could "
                       "rewrite the whole log and its hashes; a copy kept elsewhere is what shows it was changed.")  # fmt: skip
    if a.problems and a.present:
        out.append("")
        out += [f"- {_t(p)}" for p in a.problems]
    out.append("")
    return "\n".join(out)
