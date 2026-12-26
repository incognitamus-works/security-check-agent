"""Render a ``Report`` as one self-contained HTML file (report.html, B16).

It opens from disk, prints, and can be mailed as it is: styles are inline, and
evidence (redacted requests, responses and screenshots) is inside the file.

Everything from the run is untrusted (R11), so the page is safe twice over:
every value goes through ``_e`` (escaping, quotes included), and a
Content-Security-Policy forbids scripts, forms and any outside request. There
is no JavaScript, and site URLs are shown as text, never as links.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from html import escape

from seccheck.models.config_review import Rating
from seccheck.models.findings import FindingSource, OutcomeStatus
from seccheck.models.retest import RetestStatus
from seccheck.report.build import EvidenceBody, Report, ReportFinding
from seccheck.report.markdown import RETEST_LABEL, STATUS_LABEL, VERIFY_LABEL, duration, time_text

_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

_CSS = """
:root { color-scheme: light dark; --bg:#fff; --fg:#1c2024; --dim:#5b6470; --line:#d9dee4; --soft:#f4f6f8;
  --critical:#8f1d1d; --high:#b3400f; --medium:#7a5b00; --low:#1f5f8b; --info:#55606b; --good:#1e6b3a; }
@media (prefers-color-scheme: dark) { :root { --bg:#15181b; --fg:#e6e9ec; --dim:#a0a9b3; --line:#343b42; --soft:#1e2327;
  --critical:#ff9a9a; --high:#ffb085; --medium:#ecc94b; --low:#8cc8f0; --info:#b4bec8; --good:#7fd6a0; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:16px/1.55 system-ui, "Segoe UI", sans-serif; }
main { max-width: 62rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; overflow-x: clip; }
h1 { font-size:1.7rem; line-height:1.25; margin:0 0 .5rem; overflow-wrap:anywhere; }
h2 { font-size:1.3rem; margin:2.75rem 0 .75rem; padding-top:1rem; border-top:1px solid var(--line); }
h3 { font-size:1.08rem; margin:0 0 .5rem; overflow-wrap:anywhere; }
h4 { font-size:.95rem; margin:1rem 0 .2rem; }
p { margin:.4rem 0 .8rem; overflow-wrap:anywhere; }
a { color:inherit; }
.dim { color:var(--dim); }
.verdict { font-size:1.1rem; }
.wrap { overflow-x:auto; }
table { border-collapse:collapse; width:100%; font-size:.93rem; }
th, td { text-align:left; vertical-align:top; padding:.45rem .6rem; border-bottom:1px solid var(--line); overflow-wrap:break-word; }
th { font-weight:600; }
td.n, th.n { text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }
dl { display:grid; grid-template-columns:max-content minmax(0, 1fr); gap:.25rem 1rem; margin:.5rem 0 1rem; font-size:.95rem; }
dt { color:var(--dim); } dd { margin:0; overflow-wrap:anywhere; }
code, pre { font-family:ui-monospace, Consolas, monospace; font-size:.86rem; }
code { overflow-wrap:anywhere; }
pre { background:var(--soft); padding:.75rem; margin:.4rem 0; white-space:pre-wrap; overflow-wrap:anywhere; max-height:30rem; overflow-y:auto; }
.finding { border:1px solid var(--line); border-radius:6px; padding:1rem 1.1rem; margin:0 0 1rem; break-inside:avoid-page; }
.sev { font-weight:700; white-space:nowrap; }
.critical { color:var(--critical); } .high { color:var(--high); } .medium { color:var(--medium); }
.low { color:var(--low); } .info { color:var(--info); } .good { color:var(--good); }
.warn { border:2px solid var(--critical); border-radius:6px; padding:.75rem 1rem; }
details { border-bottom:1px solid var(--line); padding:.45rem 0; }
summary { cursor:pointer; overflow-wrap:anywhere; }
img { max-width:100%; border:1px solid var(--line); }
@media (max-width: 40rem) { dl { grid-template-columns:minmax(0, 1fr); gap:0; } dd { margin-bottom:.5rem; } }
@media print { main { max-width:none; padding:0; } pre { max-height:none; } }
"""


def _e(s: object) -> str:
    return escape("" if s is None else str(s), quote=True)


def _sev(value: str) -> str:
    return f'<span class="sev {_e(value)}">{_e(value.capitalize())}</span>'


def _table(head: list[str], rows: list[list[str]], numeric: tuple[int, ...] = ()) -> str:
    """Cells are ready-made HTML: the caller has escaped them."""

    def cell(tag: str, i: int, c: str) -> str:
        return f'<{tag} class="n">{c}</{tag}>' if i in numeric else f"<{tag}>{c}</{tag}>"

    th = "".join(cell("th", i, h) for i, h in enumerate(head))
    body = "".join("<tr>" + "".join(cell("td", i, c) for i, c in enumerate(r)) + "</tr>" for r in rows)
    return f'<div class="wrap"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def _dl(rows: list[tuple[str, str]]) -> str:
    return "<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def _ul(items: list[str]) -> str:
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>" if items else ""


def _finding(f: ReportFinding, bodies: Mapping[str, EvidenceBody], *, brief: bool = False) -> str:
    status = VERIFY_LABEL[f.status] + (f": {f.verification_note}" if f.verification_note else "")
    rows = [("Severity", _sev(f.severity.value))]
    if f.score is not None:
        why = f" <span class=\"dim\">({_e(', '.join(f.score.reasons))})</span>" if f.score.reasons else ""
        rows.append(("Score", f"{f.score.value:.1f} of 10{why}"))
    rows.append(("Status", _e(status)))
    if f.url:
        rows.append(("Where", f"<code>{_e(f.url)}</code>"))
    rows.append(("Check", _e(f"{f.check_id} {f.check_title} ({f.category})")))
    if f.source != "probed":
        rows.append(("Source", _e(f.source.replace("_", " "))))
    if f.chained_from:
        rows.append(("Combines", ", ".join(f'<a href="#{_e(i)}">{_e(i)}</a>' for i in f.chained_from)))
    out = [f'<article class="finding" id="{_e(f.id)}"><h3>{_e(f.id)}: {_e(f.title)}</h3>', _dl(rows)]
    out.append(f"<h4>What was found</h4><p>{_e(f.description)}</p>")
    if not brief:
        out.append(f"<h4>Why it matters</h4><p>{_e(f.business_impact)}</p>")
        out.append(f"<h4>How to fix</h4><p>{_e(f.recommendation)}</p>")
        if f.reproduction:
            out.append("<h4>How to reproduce</h4><ol>" + "".join(f"<li>{_e(s)}</li>" for s in f.reproduction) + "</ol>")
    if f.evidence:
        items = []
        for ev in f.evidence:
            name = f'<a href="#{_e(ev.id)}">{_e(ev.id)}</a>' if ev.id in bodies else _e(ev.id)
            items.append(f"{name}: {_e(ev.summary)}")
        out.append("<h4>Evidence</h4>" + _ul(items))
    return "".join(out) + "</article>"


def _retest(r: Report) -> str:
    rt = r.retest
    if rt is None:
        return ""
    out = ['<h2 id="retest">Retest</h2>', f"<p>{_e(rt.intro)}</p>"]
    css = {RetestStatus.FIXED: "good", RetestStatus.STILL_PRESENT: "high", RetestStatus.NOT_RETESTED: "info"}
    rows = [[f'<span class="sev {css[i.status]}">{_e(RETEST_LABEL[i.status].capitalize())}</span>', _e(i.id), _sev(i.severity.value),
             _e(f"{i.check_id} {i.title}"), _e(i.reason[:1].upper() + i.reason[1:]) + "." + (f' See <a href="#{_e(i.now_id)}">{_e(i.now_id)}</a>.' if i.now_id else "")]
            for i in rt.items]  # fmt: skip
    out.append(_table(["Result", "Was", "Severity then", "Finding", "Why"], rows))
    if rt.new_ids:
        links = ", ".join(f'<a href="#{_e(i)}">{_e(i)}</a>' for i in rt.new_ids)
        out.append(f"<p>New in this run, found by the same checks: {links}.</p>")
    return "".join(out)


def _config_review(r: Report) -> str:
    cr = r.config_review
    out = ["<h2>Config review (owner-reported)</h2>"]
    if cr is None or len(cr.by_rating(Rating.NOT_ASSESSED)) == len(cr.items):
        why = "It was turned off for this run." if cr and cr.mode == "skip" else "Nobody answered the questions."
        out.append(f"<p><strong>Not assessed.</strong> {why} Password storage, backups, logging, alerts, secrets, updates "
                   "and the incident plan can't be judged from outside, so this report says nothing about them, good or bad.</p>")  # fmt: skip
        return "".join(out)
    out.append(f"<p>Answered by {_e(cr.answered_by)} on {_e(cr.answered_on)}. These are the owner's own answers, not test "
               "results: the agent did not check them.</p>")  # fmt: skip
    rows = []
    for i in cr.items:
        if i.rating is Rating.GAP:
            result = f'<strong>Gap</strong> ({_sev(i.severity.value) if i.severity else "-"})'
        else:
            result = {Rating.GOOD: '<span class="good">Good</span>', Rating.UNKNOWN: "Unknown"}.get(i.rating, "Not assessed")
        source = "-"
        if i.rating is not Rating.NOT_ASSESSED:
            seen = i.source is FindingSource.VERIFIED_VIA_ACCESS
            source = f"Verified via access: {_e(i.looked_at)}" if seen else "Owner-reported"
        answer = _e(i.answer) + (f". {_e(i.note)}" if i.note else "")
        rows.append([_e(f"{i.id} {i.title}"), result, answer or "-", source])
    out.append(_table(["Question", "Result", "Answer", "Source"], rows))
    todo = [f"<strong>{_e(i.id)} {_e(i.title)}:</strong> {'Find out first. ' if i.rating is Rating.UNKNOWN else ''}{_e(i.recommendation)}"
            for i in cr.items if i.recommendation]  # fmt: skip
    return "".join(out) + ("<h4>What to do</h4>" + _ul(todo) if todo else "")


def _evidence(bodies: Mapping[str, EvidenceBody]) -> str:
    if not bodies:
        return ""
    out = ['<h2 id="evidence">Evidence</h2><p>What the site was sent and what it answered, for the findings above. Passwords, '
           "tokens and personal data were removed when it was saved. Long texts are cut here; "
           "<code>evidence.sqlite</code> in the run folder has more.</p>"]  # fmt: skip
    for b in bodies.values():
        out.append(f'<details id="{_e(b.id)}"><summary><strong>{_e(b.id)}</strong> {_e(b.summary)}</summary>')
        out += [f"<h4>{_e(head)}</h4><pre>{_e(text)}</pre>" for head, text in b.parts]
        if b.png:
            out.append(f'<img alt="Screenshot {_e(b.id)}" src="data:image/png;base64,{base64.b64encode(b.png).decode()}">')
        if b.problem:
            out.append(f"<p><strong>{_e(b.problem)}</strong></p>")
        out.append("</details>")
    return "".join(out)


def _audit(r: Report) -> str:
    a = r.audit
    out = ['<h2 id="audit-log">Audit log</h2>']
    if not a.present:
        out.append(f"<p><strong>No audit log found.</strong> {_e('; '.join(a.problems))}</p>")
        return "".join(out)
    if a.unchained:
        out.append(f"<p>{a.events} events. This log was written before hash chaining was added, so its integrity can't be checked.</p>")
    else:
        state = "intact" if a.chain_ok else "<strong>FAILED</strong>"
        out.append(f"<p>Every request the agent sent or refused is in <code>audit.sqlite</code> ({a.events} events). Hash chain: {state}.</p>")
        if a.head_hash:
            out.append(f"<p>Head: event {a.head_event_id}, <code>{_e(a.head_hash)}</code></p><p>Keep a copy of this hash somewhere "
                       "other than this machine. Anyone who can edit the files could rewrite the whole log and its hashes; a copy "
                       "kept elsewhere is what shows it was changed.</p>")  # fmt: skip
    return "".join(out) + _ul([_e(p) for p in a.problems])


def render_html(r: Report, bodies: Mapping[str, EvidenceBody] | None = None) -> str:
    """``bodies``: evidence to include, from ``build.evidence_bodies``."""
    bodies = bodies or {}
    kind = "Security retest report" if r.retest else "Security check report"
    out: list[str] = [f"<h1>{kind}: {_e(r.target)}</h1>",
        '<p class="dim">Authorized test. The site owner authorized this security check in writing. Handle the report as confidential.</p>']  # fmt: skip
    out.append(f'<p class="verdict">{_e(r.summary.verdict)}</p>')
    if not r.audit.chain_ok and not r.audit.unchained:
        out.append('<p class="warn"><strong>The audit log failed its integrity check.</strong> See <a href="#audit-log">Audit log</a>.</p>')
    if r.findings:
        rows = [[f'<a href="#{_e(f.id)}">{_e(f.id)}</a>', _sev(f.severity.value), f"{f.score.value:.1f}" if f.score else "-",
                 _e(f.title), _e(f.status.value.replace("_", " ").capitalize())] for f in r.findings]  # fmt: skip
        out.append(_table(["ID", "Severity", "Score", "Finding", "Status"], rows, numeric=(2,)))
        out.append('<p class="dim">Fix from the top down. The score orders findings within a severity; it is this tool\'s own '
                   "ranking, not a CVSS score. Each finding shows what raised it.</p>")  # fmt: skip
    when = f"{time_text(r.started_at)} to {time_text(r.finished_at)} ({duration(r.started_at, r.finished_at)})"
    rows = [("Target", f"<code>{_e(r.target)}</code> ({_e(r.environment)})"), ("Authorization", _e(r.authorization)),
            ("Run", f"<code>{_e(r.run_id)}</code>"), ("When", _e(when)), ("Requests sent", str(r.requests_sent))]  # fmt: skip
    if r.stopped:
        rows.append(("Stopped early", _e(r.stopped)))
    rows.append(("Generated", _e(f"{time_text(r.generated_at)} by {r.generator}")))
    out.append(_dl(rows))

    out.append(_retest(r))
    out.append('<h2 id="findings">Findings</h2>')
    out += [_finding(f, bodies) for f in r.findings] or ["<p>None.</p>"]
    if r.not_reproduced:
        out.append("<h2>Did not reproduce</h2><p>Each of these was seen once but not again when re-tested with a second request, "
                   "so it is probably a false positive. It is listed so nothing is hidden.</p>")  # fmt: skip
        out += [_finding(f, bodies, brief=True) for f in r.not_reproduced]
    out.append(_config_review(r))

    out.append("<h2>Actions not taken to avoid harm</h2>")
    if r.skipped_actions:
        out.append("<p>These requests could have affected the site, its data or real users. They were not sent because approval was "
                   "declined or nobody was available to give it. What they would have tested is untested.</p>")  # fmt: skip
        out.append(_table(["Check", "Action", "Risk", "Why skipped"], [
            [_e(s.check_id), f"{_e(s.what)}<br><code>{_e(s.request)}</code>", _e("; ".join(s.risk_reasons) or s.level),
             _e(f"{s.why_skipped} (audit event {s.audit_event_id})")] for s in r.skipped_actions]))  # fmt: skip
    else:
        out.append("<p>None: nothing the checks wanted to send needed approval and was refused.</p>")

    if r.purchases:
        owner = sum(p.needs_owner for p in r.purchases)
        out.append("<h2>Purchases and refunds</h2><p>Every order the run placed or tried to place. " + (
            f"<strong>{owner} order(s) need you to check or refund them by hand.</strong>" if owner
            else "Every placed order was refunded.") + "</p>")  # fmt: skip
        out.append(_table(["Order", "Check", "Site ref", "Reserved", "Charged", "Refunded", "Status", "Needs you"], [
            [_e(p.id), _e(p.check_id), _e(p.site_ref or "-"), _e(f"{p.reserved} {p.currency}"), _e(p.charged or "-"),
             _e(p.refunded), _e(p.status), "<strong>Yes</strong>" if p.needs_owner else "No"] for p in r.purchases]))  # fmt: skip
        out.append(_ul([_e(f"{p.id}: {x}") for p in r.purchases for x in p.problems]))

    out.append('<h2 id="coverage">Check coverage</h2><p>A check that didn\'t run is not a pass: it means the site had nothing for '
               "it to test, it was turned off, the environment doesn't allow it, or it isn't built yet. The reason says which.</p>")  # fmt: skip
    if r.recon.language_note:
        out.append(f"<p><strong>{_e(r.recon.language_note)}</strong></p>")
    for cat in r.coverage:
        if not cat.checks:
            continue
        ran = sum(c.status is OutcomeStatus.RAN for c in cat.checks)
        rows = []
        for c in cat.checks:
            links = ", ".join(f'<a href="#{_e(i)}">{_e(i)}</a>' for i in c.finding_ids)
            detail = "; ".join(x for x in (links, _e(c.reason)) if x)
            label = STATUS_LABEL[c.status] + (", incomplete" if c.incomplete else "")
            rows.append([_e(f"{c.check_id} {c.title}"), _e(label.capitalize()), detail])
        out.append(f"<details><summary><strong>{_e(cat.category)} {_e(cat.name)}</strong>: {ran} of {len(cat.checks)} ran</summary>")
        out.append(_table(["Check", "Result", "Reason or findings"], rows) + "</details>")

    rc = r.recon
    out.append("<h2>What was crawled</h2>")
    crawl = [("Recon", _e(f"{rc.pages} pages, {rc.endpoints} endpoints ({rc.api_endpoints} API), {rc.mode}"))]
    if rc.logged_in:
        crawl.append(("Logged in", f"Yes, {rc.login_only_pages} page(s) only seen after login"))
    crawl += [("Features", _e(", ".join(rc.features) or "none found")), ("Flows", _e(", ".join(rc.flows) or "none found")),
              ("Technology", _e(", ".join(rc.tech) or "not identified"))]  # fmt: skip
    out.append(_dl(crawl) + _ul([_e(n) for n in [*rc.notes, *r.notes]]))
    out.append(_evidence(bodies))
    out.append(_audit(r))
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer">'
        f"<title>{kind}: {_e(r.target)}</title><style>{_CSS}</style></head><body><main>" + "\n".join(x for x in out if x)
        + "</main></body></html>\n"
    )  # fmt: skip
