"""The console's HTML. Every value goes through ``e``: titles and addresses can hold text from a tested site (R11)."""

from __future__ import annotations

import html
from collections import Counter
from datetime import date, datetime

from seccheck.console.history import RUN_ID, Changes, Run, Site, State
from seccheck.evidence.redact import Redactor
from seccheck.models.findings import Finding, Severity, VerificationStatus
from seccheck.models.retest import RetestStatus

CSS = """
:root { color-scheme: light dark; --bg:#fff; --fg:#1c2024; --dim:#5b6470; --line:#d9dee4; --soft:#f4f6f8; --link:#1f5f8b;
  --critical:#8f1d1d; --high:#b3400f; --medium:#7a5b00; --low:#1f5f8b; --info:#55606b; }
@media (prefers-color-scheme: dark) { :root { --bg:#15181b; --fg:#e6e9ec; --dim:#a0a9b3; --line:#343b42; --soft:#1e2327;
  --link:#8cc8f0; --critical:#ff9a9a; --high:#ffb085; --medium:#ecc94b; --low:#8cc8f0; --info:#b4bec8; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:16px/1.5 system-ui, "Segoe UI", sans-serif; }
header { display:flex; justify-content:space-between; align-items:center; gap:1rem; padding:.7rem 1.25rem; border-bottom:1px solid var(--line); }
header a { font-weight:600; color:inherit; text-decoration:none; }
main { max-width:70rem; margin:0 auto; padding:1.5rem 1.25rem 4rem; }
h1 { font-size:1.5rem; line-height:1.25; margin:0 0 .4rem; overflow-wrap:anywhere; }
h2 { font-size:1.15rem; margin:2.25rem 0 .5rem; }
p { margin:.3rem 0 .9rem; max-width:46rem; overflow-wrap:anywhere; }
a { color:var(--link); }
button { font:inherit; color:inherit; background:var(--soft); border:1px solid var(--line); border-radius:6px; padding:.35rem .8rem; cursor:pointer; }
a:focus-visible, button:focus-visible { outline:2px solid var(--link); outline-offset:2px; }
.dim { color:var(--dim); }
.wrap { overflow-x:auto; }
table { border-collapse:collapse; width:100%; font-size:.95rem; }
th, td { text-align:left; vertical-align:top; padding:.6rem .75rem .6rem 0; border-bottom:1px solid var(--line); }
th { font-weight:600; color:var(--dim); font-size:.87rem; white-space:nowrap; }
td.name { overflow-wrap:anywhere; min-width:12rem; }
td small { display:block; color:var(--dim); font-size:.87rem; }
.sev { white-space:nowrap; margin-right:.7rem; font-variant-numeric:tabular-nums; }
.critical { color:var(--critical); } .high { color:var(--high); } .medium { color:var(--medium); }
.low { color:var(--low); } .info { color:var(--info); }
.critical, .high { font-weight:600; }
.warn { color:var(--high); font-weight:600; }
td small.warn { color:var(--high); }
.box { border:1px solid var(--line); border-radius:8px; padding:.9rem 1.1rem; margin:1rem 0; }
.box > :first-child { margin-top:0; } .box > :last-child { margin-bottom:0; }
.alert, .ask { border-color:var(--high); border-width:2px; }
.stage { font-size:1.1rem; }
.facts { display:grid; grid-template-columns:minmax(9rem, max-content) 1fr; gap:.3rem 1.25rem; margin:.5rem 0 1rem; }
.facts dt { color:var(--dim); } .facts dd { margin:0; overflow-wrap:anywhere; min-width:0; }
form { margin:.6rem 0; } header form { margin:0; }
label { display:block; } label.tick { display:flex; gap:.6rem; align-items:baseline; margin:.6rem 0; }
label small { display:block; color:var(--dim); }
input:not([type=checkbox]), select { font:inherit; color:inherit; background:var(--bg); border:1px solid var(--dim); border-radius:6px;
  padding:.35rem .5rem; width:100%; max-width:30rem; margin:.2rem 0 .5rem; }
input[type=number] { max-width:8rem; display:block; }
input:focus-visible, select:focus-visible, summary:focus-visible { outline:2px solid var(--link); outline-offset:2px; }
details { margin:1rem 0; } summary { cursor:pointer; font-weight:600; }
iframe { display:block; width:100%; height:80vh; min-height:24rem; border:1px solid var(--line); border-radius:8px; background:var(--bg); }
.row { display:flex; flex-wrap:wrap; gap:.6rem 1.25rem; align-items:center; margin:.6rem 0 1rem; } .row form { margin:0; }
button.main { background:var(--link); border-color:var(--link); color:var(--bg); font-weight:600; }
button.stop { border-color:var(--critical); color:var(--critical); font-weight:600; }
@media (max-width:44rem) {
  thead { position:absolute; clip-path:inset(50%); width:1px; height:1px; overflow:hidden; }
  table, tbody, tr, td { display:block; }
  tr { border-bottom:1px solid var(--line); padding:.7rem 0; }
  td { border:0; padding:.15rem 0; }
  td[data-h]::before { content:attr(data-h) ": "; color:var(--dim); }
  td.name { font-size:1.02rem; min-width:0; }
  .facts { grid-template-columns:1fr; gap:0; } .facts dd { margin-bottom:.5rem; }
}
"""

_redactor = Redactor()


def e(s: object) -> str:
    return html.escape(str(s), quote=True)


def site_text(s: str) -> str:
    return e(_redactor.text(s))


def page(title: str, body: str, form_token: str | None = None, *, script: bool = False) -> str:
    close = (f'<form method="post" action="/quit"><input type="hidden" name="token" value="{e(form_token)}">'
             "<button>Close console</button></form>") if form_token else ""  # fmt: skip
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(title)}</title>'
            '<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/style.css">'
            f'{"<script src=/live.js defer></script>" if script else ""}</head><body><header><a href="/">SecurityCheck</a>{close}</header><main>{body}</main></body></html>')  # fmt: skip


def message(title: str, text: str) -> str:
    return page(title, f"<h1>{e(title)}</h1><p>{e(text)}</p>")


def _when(t: datetime | None) -> str:
    return f'<time datetime="{e(t.isoformat())}">{t.astimezone():%d %b %Y, %H:%M}</time>' if t else "unknown"


def _counts(c: Counter[Severity]) -> str:
    if not c:
        return "none"
    return " ".join(f'<span class="sev {s.value}">{c[s]} {s.value}</span>' for s in Severity if c[s])


def _changes(c: Changes | None) -> str:
    if c is None:
        return '<span class="dim">nothing to compare</span>'
    out = f"{len(c.new)} new, {len(c.gone)} gone"
    return out + (f"<small>{c.not_judged} could not be judged</small>" if c.not_judged else "")


def _permission(end: date | None, today: date) -> str:
    if end is None:
        return '<span class="dim">no scope file</span>'
    left = (end - today).days
    if left < 0:
        return f'<span class="warn">ended {end:%d %b %Y}</span>'
    return f"{end:%d %b %Y}" + (f'<small class="warn">{left} day(s) left</small>' if left <= 30 else "")


def _table(head: list[str], rows: list[list[str]]) -> str:
    """The first column names the row; on a phone the others carry their heading."""
    th = "".join(f'<th scope="col">{e(h)}</th>' for h in head)
    body = "".join(
        "<tr>" + "".join(f'<td class="name">{c}</td>' if i == 0 else f'<td data-h="{e(head[i])}">{c}</td>' for i, c in enumerate(r))
        + "</tr>" for r in rows)  # fmt: skip
    return f'<div class="wrap"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def _run_state(r: Run) -> str:
    text = e(r.state.value)
    return f'<a href="/run/{e(r.id)}">{text}</a>' if RUN_ID.match(r.id) and r.state is not State.UNREADABLE else text


def _links(r: Run) -> str:
    """What can be done with a run that has results."""
    if r.result is None or not RUN_ID.match(r.id):
        return ""
    retest = f' <a href="/run/{e(r.id)}/retest">Retest its findings</a>' if r.can_retest else ""
    return f'<a href="/run/{e(r.id)}/report">Report</a>{retest}'


def _later(site: Site) -> str:
    """Newer runs that the row doesn't show: they must not go unnoticed."""
    bad = [r for r in site.later if r.result is None and r.state is not State.RUNNING]
    retests = sum(r.is_retest for r in site.later)
    out = f'<small class="warn">{len(bad)} later run(s) without results</small>' if bad and site.last else ""
    return out + (f"<small>{retests} retest(s) since</small>" if retests else "")


def dashboard(sites: list[tuple[Site, Changes | None]], lost: list[Run], runs_dir: str, today: date, form_token: str,
              active: str = "") -> str:  # fmt: skip
    out = ["<h1>Sites</h1>", f'<p class="box">A run is going. <a href="/run/{e(active)}">Watch it</a></p>' if active
           else '<p><a href="/start">Start a run</a></p>']  # fmt: skip
    if not sites and not lost:
        out.append(f"<p>No runs yet in <code>{e(runs_dir)}</code>. Start one here, or with "
                   "<code>seccheck run scope.yaml</code>.</p>")  # fmt: skip
    rows = []
    for s, c in sites:
        r = s.last
        name = f'<a href="/site/{e(s.id)}">{site_text(s.target)}</a><small>{e((r or s.runs[0]).environment)}</small>'
        if r is None:
            rows.append([name, f"{_when(s.runs[0].started)}<small>{_run_state(s.runs[0])}</small>",
                         '<span class="dim">no full run finished</span>', _changes(None),
                         _permission(s.permission_ends, today)])  # fmt: skip
            continue
        stopped = '<small class="warn">stopped early</small>' if r.state is State.STOPPED else ""
        rows.append([name, _when(r.started) + stopped + _later(s), _counts(r.counts), _changes(c),
                     _permission(s.permission_ends, today)])  # fmt: skip
    if rows:
        out.append(_table(["Site", "Last full run", "Open findings", "Since the run before", "Permission ends"], rows))
        out.append('<p class="dim">Findings that did not show up again when re-tested are not counted. No findings doesn\'t mean '
                   "safe: the report lists what was not checked.</p>")  # fmt: skip
    if lost:
        out.append("<h2>Folders that can't be read</h2>")
        out.append(_table(["Folder", "Problem"], [[e(r.id), e(r.problem)] for r in lost]))
    return page("Sites", "".join(out), form_token)


def _finding_rows(findings: list[Finding]) -> list[list[str]]:
    said = {VerificationStatus.CONFIRMED: "confirmed", VerificationStatus.UNVERIFIED: "seen once"}
    return [[site_text(f.title), f'<span class="sev {f.severity.value}">{f.severity.value}</span>', e(f.check_id),
             e(said.get(f.status, f.status.value))] for f in findings]  # fmt: skip


def site(s: Site, changes: dict[str, Changes | None], today: date, form_token: str) -> str:
    out = ['<p><a href="/">All sites</a></p>', f"<h1>{site_text(s.target)}</h1>"]
    if s.permission_ends:
        out.append(f"<p>Permission ends: {_permission(s.permission_ends, today)}</p>")
    last = s.last
    if last:
        c = changes.get(last.id)
        if links := _links(last):
            out.append(f'<p class="row">Last full run: {links}</p>')
        for head, items in (("New since the run before", c.new if c else ()), ("Gone since the run before", c.gone if c else ())):
            if items:
                out.append(f"<h2>{head}</h2>" + _table(["Finding", "Severity", "Check", "Status"], _finding_rows(list(items))))
        out.append(f"<h2>Open in the last full run ({len(last.open)})</h2>")
        out.append(_table(["Finding", "Severity", "Check", "Status"], _finding_rows(last.open)) if last.open else "<p>None.</p>")
    rows = []
    for r in s.runs:
        state = _run_state(r) if r.state in (State.FINISHED, State.RUNNING) else f'<span class="warn">{_run_state(r)}</span>'
        if r.problem:
            state += f"<small>{e(r.problem)}</small>"
        if r.result and r.result.stopped:
            state += f"<small>{site_text(r.result.stopped)}</small>"
        if RUN_ID.match(r.id) and r.result:
            state += f'<small><a href="/run/{e(r.id)}/report">Report</a></small>'
        if r.result and r.result.retest:
            t = r.result.retest
            kind = "retest"
            since = (f"{len(t.by_status(RetestStatus.FIXED))} fixed, {len(t.by_status(RetestStatus.STILL_PRESENT))} still there, "
                     f"{len(t.by_status(RetestStatus.NOT_RETESTED))} not retested")  # fmt: skip
        else:
            kind, since = ("full run" if r.result else "-"), _changes(changes.get(r.id))
        rows.append([f"{_when(r.started)}<small>{e(r.id)}</small>", kind, state, _counts(r.counts) if r.result else "-", since])
    out.append(f"<h2>Runs ({len(rows)})</h2>" + _table(["Started", "Kind", "State", "Open findings", "Changes"], rows))
    return page(s.target, "".join(out), form_token)
