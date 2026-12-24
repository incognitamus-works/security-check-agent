"""The pages for starting a run and following it. Every value goes through ``e`` or ``site_text``."""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import date

from seccheck.checks.applicability import tier_block
from seccheck.checks.base import ORCHESTRATOR_CHECKS
from seccheck.console.history import RUN_ID, site_id
from seccheck.console.live import Progress, Result, Stage
from seccheck.console.pages import _permission, _table, _when, e, page, site_text
from seccheck.console.runs import Job, Question, scope_digest
from seccheck.evidence.redact import Redactor
from seccheck.models.checks import CATALOG, CATEGORIES
from seccheck.models.config_review import DONT_KNOW, QUESTIONS
from seccheck.models.scope import Environment, Scope
from seccheck.orchestrator.retest import Previous

Form = Mapping[str, str]
DEFAULTS: Form = {"browser": "on", "login": "on", "nuclei": "on", "max_pages": "60"}


def _hidden(name: str, value: str) -> str:
    return f'<input type="hidden" name="{e(name)}" value="{e(value)}">'


def _errors(headline: str, details: Collection[str]) -> str:
    lines = "".join(f"<li>{e(d)}</li>" for d in details)
    return f'<div class="box alert" role="alert"><p><strong>{e(headline)}</strong></p>{f"<ul>{lines}</ul>" if lines else ""}</div>'


# -- start ----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ScopeRow:
    id: str
    name: str
    scope: Scope | None
    problems: int = 0


def choose(rows: list[ScopeRow], folder: str, today: date, token: str) -> str:
    out = ['<p><a href="/">All sites</a></p><h1>Start a run</h1>']
    if not rows:
        out.append(f"<p>There are no scope files in <code>{e(folder)}</code>. A scope file (<code>*.yaml</code>) says which site may be "
                   "tested and who allowed it. To use another folder, start the console with <code>--scopes</code>.</p>")  # fmt: skip
        return page("Start a run", "".join(out), token)
    out.append("<p>Choose a scope file. The next page shows what the run will do before anything is sent.</p>")
    table = []
    for r in rows:
        name = f'<a href="/start/{e(r.id)}">{e(r.name)}</a>'
        if r.scope is None:
            table.append([name, f'<span class="warn">can\'t be used, {r.problems} problem(s)</span>', "-", "-"])
        else:
            table.append([name, e(r.scope.target), e(r.scope.environment.value), _permission(r.scope.authorization.valid_until, today)])
    out.append(_table(["Scope file", "Site", "Environment", "Permission ends"], table))
    return page("Start a run", "".join(out), token)


def unusable(name: str, headline: str, details: list[str], token: str) -> str:
    return page(name, f'<p><a href="/start">All scope files</a></p><h1>{e(name)}</h1>{_errors(headline, details)}'
                      "<p>Correct the file and reload this page. No run can start with it as it is.</p>", token)  # fmt: skip


def _coverage(scope: Scope, installed: Collection[str]) -> str:
    """What can run by the scope and the environment. What the site lacks is only known after exploring it."""
    selected = scope.checks.selected()
    rows = []
    for cat, name in CATEGORIES.items():
        ids = [c for c, m in CATALOG.items() if m.category == cat]
        why: Counter[str] = Counter()
        for c in ids:
            if c not in selected:
                why["turned off"] += 1
            elif tier_block(scope, c):
                why["not allowed in this environment"] += 1
            elif c not in installed:
                why["not built"] += 1
            else:
                why["ok"] += 1
        ok = why.pop("ok", 0)
        rows.append([f"{cat} {e(name)}", f"{ok} of {len(ids)}", e(", ".join(f"{n} {w}" for w, n in why.items())) or "-"])
    return _table(["Category", "Can run", "Will not run"], rows)


def _doubtful(scope: Scope) -> str:
    return {
        "ask": "You are asked on the run's page, one action at a time. Without an answer in 5 minutes the action is skipped, so "
               "keep the page open.",
        "skip": "They are skipped, as the scope file says.",
        "pre_approved": f"Allowed without asking for {', '.join(scope.pre_approved_checks)}, as the scope file says. Skipped for all "
                        "other checks.",
    }[scope.on_doubtful]  # fmt: skip


def _box(name: str, label: str, hint: str, form: Form) -> str:
    return (f'<label class="tick"><input type="checkbox" name="{name}"{" checked" if form.get(name) else ""}> '
            f"<span>{e(label)}<small>{e(hint)}</small></span></label>")  # fmt: skip


def _questions(form: Form) -> str:
    out = [f"<details{' open' if form.get('answered_by') else ''}><summary>Config review: {len(QUESTIONS)} questions for the owner (optional)"
           "</summary><p>About things a test from outside can't see. The answers go into this run's report. Leave a question open and "
           "the report says it was not assessed. Don't type passwords or keys.</p>",
           '<p><label for="answered_by">Answered by (name, role)</label>'
           f'<input id="answered_by" name="answered_by" maxlength="200" value="{e(form.get("answered_by", ""))}"></p>']  # fmt: skip
    for q in QUESTIONS.values():
        got = form.get(q.id, "")
        options = "".join(f'<option value="{e(k)}"{" selected" if got == k else ""}>{e(label)}</option>' for k, label in
                          [("", "Not answered"), *((k, o.label) for k, o in q.options.items()), (DONT_KNOW, "Don't know")])  # fmt: skip
        out.append(f'<p><label for="{q.id}">{e(q.title)}: {e(q.ask)}</label><select id="{q.id}" name="{q.id}">{options}</select>'
                   f'<label for="{q.id}_note">Note (optional)</label><input id="{q.id}_note" name="{q.id}_note" maxlength="500" '
                   f'value="{e(form.get(q.id + "_note", ""))}"></p>')  # fmt: skip
    return "".join(out) + "</details>"


def _facts(name: str, scope: Scope, warnings: list[str], today: date) -> str:
    a, lim = scope.authorization, scope.limits
    production = scope.environment is Environment.PRODUCTION
    out = []
    env = "<strong>Production</strong>: real customers use this site" if production else "Staging"
    rows = [("Scope file", e(name)), ("Environment", env),
            ("Permission", f"{e(a.owner)}, {e(a.reference)}, until {_permission(a.valid_until, today)}"),
            ("Hosts it may contact", e(", ".join(scope.allowed_hosts))),
            ("Paths it leaves alone", e(", ".join(scope.excluded_paths)) or "none"),
            ("Limits", f"{lim.max_requests} requests, {lim.max_runtime_min} minutes, {lim.rps:g} requests a second"),
            ("Actions that may not be safe", e(_doubtful(scope))), ("Unsafe actions", "Never sent.")]  # fmt: skip
    out.append('<dl class="facts">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>")
    if warnings:
        out.append("<h2>Worth knowing</h2><ul>" + "".join(f"<li>{e(w)}</li>" for w in warnings) + "</ul>")
    return "".join(out)


def _blocked(scope: Scope, active: str) -> str:
    """Why there is no form, if there is a reason."""
    if scope.purchases_active:
        return _errors("This run can't be started here.", [
            "Production purchases are on in this scope. Those runs need someone at the terminal: use `seccheck run` or `seccheck retest`."])
    if active:
        return (f'<div class="box"><p>A run is already going, and the console does one at a time. <a href="/run/{e(active)}">Go to it</a>'
                "</p></div>")  # fmt: skip
    return ""


def _pages_field(form: Form) -> str:
    return ('<p><label for="max_pages">Stop exploring after this many pages</label>'
            f'<input id="max_pages" name="max_pages" type="number" min="1" max="1000" required value="{e(form.get("max_pages", ""))}"></p>')


def _confirm(scope: Scope) -> str:
    if scope.environment is not Environment.PRODUCTION:
        return ""
    return (f'<p><label for="confirm">This is a live site. Type <strong>{e(_host(scope))}</strong> to confirm.</label>'
            '<input id="confirm" name="confirm" autocomplete="off" autocapitalize="none" spellcheck="false" required></p>')  # fmt: skip


_NUCLEI = ("nuclei", "Look for known weaknesses with nuclei", "Needs Docker.")


def prepare(
    sid: str, name: str, scope: Scope, warnings: list[str], installed: Collection[str], form: Form, today: date, token: str,
    *, error: tuple[str, list[str]] | None = None, active: str = "",
) -> str:  # fmt: skip
    out = [f'<p><a href="/start">All scope files</a></p><h1>{e(scope.target)}</h1>']
    if error:
        out.append(_errors(*error))
    out.append(_facts(name, scope, warnings, today))
    out.append("<h2>What it checks</h2>" + _coverage(scope, set(installed) | ORCHESTRATOR_CHECKS))
    out.append('<p class="dim">Checks the site has nothing for, such as shop checks on a site without a shop, drop out once it has been '
               "explored.</p>")  # fmt: skip
    if blocked := _blocked(scope, active):
        return page(scope.target, "".join(out) + blocked, token)
    out.append(f'<h2>Start</h2><form method="post" action="/start/{e(sid)}">{_hidden("token", token)}{_hidden("digest", scope_digest(scope))}')
    out.append(_box("browser", "Explore the site in a real browser", "Needed for sites built mostly in JavaScript. Slower.", form))
    out.append(_box("login", "Explore it signed in too", "Uses the first test account of the scope file.", form))
    out.append(_box(*_NUCLEI, form))
    out.append(_pages_field(form))
    if scope.config_review != "skip":
        out.append(_questions(form))
    out.append(_confirm(scope))
    out.append('<p><button class="main">Start the run</button></p></form>')
    return page(scope.target, "".join(out), token)


def _host(scope: Scope) -> str:
    from urllib.parse import urlsplit

    return urlsplit(scope.target).hostname or ""


# -- retest ---------------------------------------------------------------------------------------


def _run_head(run_id: str, target: str, title: str) -> str:
    return (f'<p><a href="/">All sites</a> / <a href="/site/{e(site_id(target))}">{site_text(target)}</a> / '
            f'<a href="/run/{e(run_id)}">run {e(run_id)}</a></p><h1>{e(title)}</h1>')  # fmt: skip


def cannot_retest(run_id: str, target: str, headline: str, details: list[str], token: str) -> str:
    return page("Retest", _run_head(run_id, target, "Retest") + _errors(headline, details), token)


def choose_for_retest(run_id: str, target: str, files: Mapping[str, str], token: str) -> str:
    links = "".join(f'<li><a href="/run/{e(run_id)}/retest?scope={e(sid)}">{e(name)}</a></li>' for sid, name in files.items())
    return page("Retest", _run_head(run_id, target, "Retest") + f"<p>Several scope files are about this site. Which one applies?</p><ul>{links}</ul>",
                token)  # fmt: skip


def prepare_retest(
    run_id: str, previous: Previous, sid: str, name: str, scope: Scope, warnings: list[str], installed: Collection[str], form: Form,
    today: date, token: str, *, error: tuple[str, list[str]] | None = None, active: str = "",
) -> str:  # fmt: skip
    out = [_run_head(run_id, previous.result.target, "Retest")]
    if error:
        out.append(_errors(*error))
    out.append(f"<p>Runs the checks behind these {len(previous.findings)} finding(s) again and says which are fixed, which are still there, "
               "and which could not be retested. It explores the site first, the way the earlier run did. Nothing else is checked.</p>")
    red = Redactor()
    rows = []
    for _, f in previous.findings:
        gone = "" if f.check_id in installed or f.check_id in ORCHESTRATOR_CHECKS else '<small class="warn">its check is not installed</small>'
        rows.append([e(red.text(f.title)) + gone, f'<span class="sev {f.severity.value}">{f.severity.value}</span>', e(f.check_id)])
    out.append(_table(["Finding", "Severity", "Check"], rows))
    out.append("<h2>What applies now</h2>" + _facts(name, scope, warnings, today))
    if blocked := _blocked(scope, active):
        return page("Retest", "".join(out) + blocked, token)
    out.append(f'<h2>Start</h2><form method="post" action="/run/{e(run_id)}/retest">{_hidden("token", token)}{_hidden("scope", sid)}'
               f'{_hidden("digest", scope_digest(scope))}')  # fmt: skip
    if "C1.2" in previous.checks:
        out.append(_box(*_NUCLEI, form))
    out += [_pages_field(form), _confirm(scope), '<p><button class="main">Start the retest</button></p></form>']
    return page("Retest", "".join(out), token)


# -- report ---------------------------------------------------------------------------------------


def report(run_id: str, target: str, can_retest: bool, token: str, notice: str = "") -> str:
    retest = f'<a href="/run/{e(run_id)}/retest">Retest its findings</a>' if can_retest else ""
    return page(f"Report - {target}", _run_head(run_id, target, "Report") + (_errors(notice, []) if notice else "")
                + f'<div class="row"><form method="post" action="/run/{e(run_id)}/pdf">{_hidden("token", token)}<button>Download as PDF</button>'
                f'</form>{retest}<a href="/run/{e(run_id)}/report.html">Report without this frame</a></div>'
                '<p class="dim">The PDF takes a few seconds. It leaves out the raw requests and answers; the report below has them. Both can '
                "hold confidential findings.</p>"
                f'<iframe src="/run/{e(run_id)}/report.html" sandbox title="Report of run {e(run_id)}"></iframe>', token)  # fmt: skip


# -- live -----------------------------------------------------------------------------------------

_LOUD = {Result.FAILED, Result.SKIPPED, Result.NOT_JUDGED, Result.UNKNOWN}


def _question(run_id: str, q: Question, token: str, red: Redactor) -> str:
    i, c = q.request.intent, q.request.classification

    def t(s: str) -> str:
        return e(red.text(s))

    facts = [("Check", f"{e(i.check_id)} {e(CATALOG[i.check_id].title)}"), ("Action", t(i.what)),
             ("Request", f"<code>{e(i.method)} {t(q.request.target)}</code>" + (f", {i.repeat} times" if i.repeat > 1 else "")),
             ("Effects", e(", ".join(sorted(x.value.replace("_", " ") for x in c.effects))) or "none known")]  # fmt: skip
    if i.risk:
        facts.append(("Risk", t(i.risk)))
    facts.append(("Why it's flagged", "<br>".join(t(r) for r in c.reasons)))
    dl = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts)
    ids = _hidden("token", token) + _hidden("question", str(q.id))
    action = f'method="post" action="/run/{e(run_id)}/answer"'
    # Allow needs a tick as well: if this question gives way to the next one under the mouse, one click can't allow the wrong thing.
    return (f'<div class="box ask"><h2>May the agent do this? ({e(q.request.environment)})</h2><dl class="facts">{dl}</dl>'
            f'<form {action}>{ids}<button class="main" name="decision" value="skip">Skip it</button></form>'
            f'<form {action}>{ids}<label class="tick"><input type="checkbox" name="read" required> <span>I have read this and it may be sent'
            '</span></label><button name="decision" value="allow">Allow it</button></form>'
            f'<p class="dim">Without an answer it is skipped at {q.until:%H:%M:%S}.</p></div>')  # fmt: skip


def _stage(p: Progress, job: Job | None, over: bool) -> str:
    stopping = job is not None and job.ctx is not None and job.ctx.kill.stopped and not over
    if over:
        problem = f'</p><p class="warn">{e(job.problem)}' if job and job.problem else ""
        if p.stopped:
            return f"Stopped early: {site_text(p.stopped)}{problem}"
        return ("Finished." if p.planned else "Ended without running any checks.") + problem
    if stopping:
        return "Stopping. Nothing new is sent; refunds and clean-up still finish."
    if p.stage is Stage.CHECKING and p.current:
        return f"Running {e(p.current)}: {e(CATALOG[p.current].title)}"
    if p.stage is Stage.ENDED:
        return "Writing the report"
    return e(p.stage.value)


def live_parts(run_id: str, p: Progress, job: Job | None, token: str) -> str:
    """The parts of the page that change. The script swaps those that differ, so nothing here may change without a reason."""
    ours = job is not None and job.ctx is not None
    over = job.done if job is not None else p.stage is Stage.ENDED
    q = job.approver.question if job is not None and job.approver and not over else None

    def part(name: str, body: str) -> str:
        return f'<div id="{name}" data-part>{body}</div>'

    title = "Question waiting" if q else "Ended" if over else f"{p.done} of {len(p.planned)} checks" if p.planned else "Exploring"
    out = [f'<div id="info" data-over="{"yes" if over else "no"}" data-title="{e(f"{title} - {p.target}")}" hidden></div>',
           '<div role="status">', part("stage", f'<p class="stage">{_stage(p, job, over)}</p>'), "</div>"]  # fmt: skip

    ask = ""
    if q is not None and job is not None:
        ask = _question(run_id, q, token, job.redactor)
    elif p.waiting and not ours:
        ask = '<div class="box ask"><p>This run is waiting for an answer in the terminal it was started from.</p></div>'
    out += ['<div aria-live="assertive">', part("question", ask), "</div>"]

    budget = f" of {job.ctx.budget.max_requests}" if ours else ""
    sent = job.ctx.budget.used if ours else p.requests
    facts = [("Checks finished", f"{p.done} of {len(p.planned)}" if p.planned else "not planned yet"),
             ("Findings so far" if not over else "Findings", str(p.findings)),
             ("Requests sent", f"{sent}{budget}")]  # fmt: skip
    if p.verified:
        facts.insert(2, ("Tested a second time", str(p.verified)))
    if p.retest is not None:
        r = p.retest
        facts.insert(0, ("Outcome", f"{r['fixed']} fixed, {r['still_present']} still there, {r['not_retested']} could not be retested, "
                                    f"{r['new']} new"))  # fmt: skip
    out.append(part("numbers", '<dl class="facts">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts) + "</dl>"))

    if over:
        control = f'<a href="/site/{e(site_id(p.target))}">Open findings and all runs of this site</a>'
        if p.has_results:
            again = f'<a href="/run/{e(run_id)}/retest">Retest its findings</a>' if p.findings or (p.retest or {}).get("not_retested") else ""
            control = f'<a href="/run/{e(run_id)}/report">Read the report</a>{again}{control}'
        control = f'<p class="row">{control}</p>'
    elif not ours:
        control = ("<p>This run was started outside this console, or was interrupted. To stop it, press Ctrl+C in its terminal, or "
                   f"create an empty file named <code>STOP</code> in its folder, <code>{e(run_id)}</code>.</p>")  # fmt: skip
    elif job.ctx.kill.stopped:
        control = ""
    else:
        control = (f'<form method="post" action="/run/{e(run_id)}/stop">{_hidden("token", token)}<button class="stop">Stop the run</button>'
                   "</form>")  # fmt: skip
    out.append(part("controls", control))

    table = ""
    if p.planned or p.results:
        rows = []
        for cat, name in CATEGORIES.items():
            done, planned, results = p.category(cat)
            said = "<br>".join(f'<span class="{"warn" if r in _LOUD else ""}">{results[r]} {e(r.value)}</span>' for r in Result if results[r])
            rows.append([f"{cat} {e(name)}", f"{done} of {planned}" if planned else "none planned", said or '<span class="dim">nothing yet</span>'])
        table = "<h2>By category</h2>" + _table(["Category", "Finished", "Checks"], rows)
    out.append(part("categories", table))
    return "".join(out)


def live(run_id: str, p: Progress, job: Job | None, token: str, notice: str = "") -> str:
    first = p.retest_of or (job.previous.result.run_id if job and job.previous else "")
    of = f', retest of <a href="/run/{e(first)}">{e(first)}</a>' if RUN_ID.match(first) else ""
    body = (f'<p><a href="/">All sites</a></p><h1>{site_text(p.target)}</h1><p class="dim">{e(p.environment)}, started {_when(p.started)}, '
            f"run {e(run_id)}{of}</p>" + (f'<div class="box alert" role="alert"><p>{e(notice)}</p></div>' if notice else "")
            + '<p id="stale" class="warn" role="alert" hidden>The console has closed or isn\'t answering, so this page is out of date.</p>'
            + "<noscript><p>Reload this page to see how the run is doing.</p></noscript>"
            + f'<div id="live" data-src="/run/{e(run_id)}/live">{live_parts(run_id, p, job, token)}</div>')  # fmt: skip
    return page(f"Run - {p.target}", body, token, script=True)


def confirm_quit(run_id: str, token: str) -> str:
    return page("Close console", f'<h1>A run is still going</h1><p>Closing the console stops it. Refunds and clean-up still finish, and the '
                f'checks that did not run are listed as not run.</p><form method="post" action="/quit">{_hidden("token", token)}'
                f'{_hidden("sure", "yes")}<button class="stop">Stop the run and close</button></form>'
                f'<p><a href="/run/{e(run_id)}">Back to the run</a></p>')  # fmt: skip
