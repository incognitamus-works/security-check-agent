"""``seccheck retest`` (B16): test an earlier run's findings again after the owner fixed them.

Only the checks behind those findings run, through the normal orchestrator, so
every safety rule (scope, gate, budget, audit) holds as in a first run. The
result is an ordinary run folder whose results.json also has a ``Retest``.

The hard part is not saying "fixed" when the test merely failed to look:

* **The site is crawled again.** Some checks judge the site map alone (is there a
  CSRF token in this form?), so an old map would show a fixed form as broken for
  ever. What only the old map knew (a page that lost its link) is kept in, so it
  is still probed: ``merge_maps``.
* **"Fixed" must be earned.** The check has to have run to the end, sent nothing
  less than before, been able to log in if the first run could, reached the same
  address, and the site has to be up before and after. Otherwise the answer is
  "could not be retested", with the reason: ``judge``.
"""

from __future__ import annotations

import re
import sqlite3
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from seccheck.checks.base import ModuleRegistry
from seccheck.models.findings import CheckOutcome, Finding, OutcomeStatus, VerificationStatus
from seccheck.models.retest import Retest, RetestItem, RetestStatus
from seccheck.models.run import RunResult
from seccheck.orchestrator.loop import Orchestrator, SiteMapMismatchError
from seccheck.recon import ReconLimits, SiteMap, run_recon
from seccheck.recon.sitemap import Endpoint, Form, template_path
from seccheck.safety import HarmGate, SafetyContext, make_http_client
from seccheck.safety.errors import BudgetExceededError, OutOfScopeError, RunStoppedError
from seccheck.safety.gate import Approver

# These judge the site map and send no probe of their own to the address they report.
MAP_ONLY = frozenset({"C4.0", "C4.5", "C4.7", "C4.11", "C7.2"})
# Here "429 Too Many Requests" is the fix; for every other check it means the probe was turned away.
_LIMIT_CHECKS = ("C2.1", "C2.5", "C6.", "C10.4")
_GATEWAY_DOWN = frozenset({502, 503, 504})
_GONE = frozenset({401, 403, 404, 410})
MAX_FAILED_SHARE = 0.25


class RetestError(Exception):
    """The retest can't be done (nothing to retest, wrong target, site down). Nothing was judged."""


@dataclass(frozen=True)
class Previous:
    """The earlier run: its result, its site map and which findings still need an answer."""

    run_dir: Path
    result: RunResult
    sitemap: SiteMap
    findings: tuple[tuple[str, Finding], ...]  # (run that found it, finding)

    @property
    def checks(self) -> frozenset[str]:
        return frozenset(f.check_id for _, f in self.findings)


def load_previous(run_dir: str | Path) -> Previous:
    run_dir = Path(run_dir)
    try:
        result = RunResult.load(run_dir / "results.json")
        sitemap = SiteMap.load(run_dir / "sitemap.json")
    except FileNotFoundError as e:
        raise RetestError(f"{e.filename} is missing; a retest needs the folder of a finished `seccheck run`") from None
    except (OSError, ValueError) as e:
        raise RetestError(f"cannot read {run_dir}: {e}") from None
    findings = [(result.run_id, f) for f in result.findings if f.status is not VerificationStatus.NOT_REPRODUCED]
    if result.retest:  # a retest of a retest: what got no answer last time is still open
        findings += [(i.from_run, i.finding) for i in result.retest.by_status(RetestStatus.NOT_RETESTED)]
    if not findings:
        raise RetestError(f"run {result.run_id} has no open findings, so there is nothing to retest")
    return Previous(run_dir, result, sitemap, tuple(findings))


# -- site map ---------------------------------------------------------------------------------


def _path(url: str | None) -> str:
    return template_path(urlsplit(url or "").path or "/")


def _form_key(f: Form) -> tuple[str, str]:
    return f.method.upper(), _path(f.action) if f.action else f"(script) {_path(f.page)}"


def merge_maps(old: SiteMap, new: SiteMap) -> tuple[SiteMap, frozenset[str]]:
    """The new map plus what only the old one had, and the paths of that old part.

    Old things come first and in their old order: checks stop after so many targets, and the ones
    probed last time must not fall off the end. Where both maps know something, the new one wins.
    """
    m = new.model_copy(deep=True)
    gone: set[str] = set()

    fresh_eps = {e.key: e for e in m.endpoints}
    endpoints: list[Endpoint] = []
    for e in old.endpoints:
        now = fresh_eps.pop(e.key, None)
        if now is None:
            gone.add(e.path)
            endpoints.append(e.model_copy(deep=True))
            continue
        if e.method == "GET":  # probed live, so an unlinked parameter is worth trying again
            now.query_params = list(dict.fromkeys([*e.query_params, *now.query_params]))
            now.examples = list(dict.fromkeys([*e.examples, *now.examples]))
        endpoints.append(now)
    m.endpoints = [*endpoints, *fresh_eps.values()]
    gone -= {e.path for e in new.endpoints}

    keys = {_form_key(f) for f in new.forms}
    stale = [f.model_copy(deep=True) for f in old.forms if _form_key(f) not in keys]
    order = {_form_key(f): i for i, f in reversed(list(enumerate(old.forms)))}
    m.forms = sorted([*stale, *m.forms], key=lambda f: order.get(_form_key(f), len(order) + len(old.forms)))
    gone |= {_path(f.action) for f in stale if f.action}

    def union(a, b, key):  # noqa: ANN001, ANN202
        fresh = {key(x): x for x in b}
        return [fresh.pop(key(x), x) for x in a] + list(fresh.values())

    m.pages = union(old.pages, m.pages, lambda p: p.url)
    m.scripts = union(old.scripts, m.scripts, lambda s: s.url)
    m.routes = list(dict.fromkeys([*old.routes, *m.routes]))
    m.robots_disallow = list(dict.fromkeys([*old.robots_disallow, *m.robots_disallow]))
    m.platforms = list(dict.fromkeys([*old.platforms, *m.platforms]))
    m.features = {**old.features, **m.features}
    flows = {f.kind: f for f in m.flows}
    for f in old.flows:
        if (now := flows.get(f.kind)) is None:
            m.flows.append(f.model_copy(deep=True))
            continue
        for name in ("pages", "routes", "endpoints", "forms"):  # the new crawl's first: modules take the first match
            setattr(now, name, list(dict.fromkeys([*getattr(now, name), *getattr(f, name)])))
    m.notes.append(f"retest: this crawl was combined with the site map of run {old.run_id}")
    return m, frozenset(gone)


# -- what was sent --------------------------------------------------------------------------------


@dataclass
class Traffic:
    """What the checks (not recon) requested over HTTP, from the run's audit log."""

    paths: set[str] = field(default_factory=set)
    answers: dict[tuple[str, str], list[int | None]] = field(default_factory=lambda: defaultdict(list))  # (check, path)

    @classmethod
    def read(cls, run_dir: Path, run_id: str) -> Traffic | None:
        db_path = run_dir / "audit.sqlite"
        if not db_path.exists():
            return None
        t = cls()
        try:
            db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            try:
                rows = db.execute(
                    "SELECT kind, check_id, target, status FROM events WHERE run_id = ? AND check_id IS NOT NULL"
                    " AND kind IN ('request', 'response', 'error') AND target LIKE 'http%' AND tool = 'checks'",
                    (run_id,),
                ).fetchall()
            finally:
                db.close()
        except sqlite3.DatabaseError:
            return None
        for kind, cid, target, status in rows:
            path = _path(target)
            if kind == "request":
                t.paths.add(path)
            else:
                t.answers[cid, path].append(status if kind == "response" else None)
        return t

    def failed_share(self, check_id: str, path: str | None = None) -> float:
        """How many of the check's requests (to ``path``) got no usable answer, 0 to 1."""
        got = [s for (c, p), ss in self.answers.items() if c == check_id and path in (None, p) for s in ss]
        limits_ok = check_id.startswith(_LIMIT_CHECKS)
        bad = [s for s in got if s is None or s in _GATEWAY_DOWN or (s == 429 and not limits_ok)]
        return len(bad) / len(got) if got else 0.0


# -- judging ----------------------------------------------------------------------------------------


def _same_title(a: str, b: str) -> bool:
    """Equal apart from numbers: 'expires in 12 day(s)' is the same problem a week later."""
    return re.sub(r"\d+", "#", a) == re.sub(r"\d+", "#", b)


def match(old: list[tuple[str, Finding]], new: list[Finding]) -> dict[int, Finding]:
    """Index in ``old`` -> the same finding in ``new``. Best matches first, each new finding used once."""
    tests = (
        lambda o, n: o.title == n.title and _path(o.url) == _path(n.url),
        lambda o, n: o.title == n.title,
        lambda o, n: _same_title(o.title, n.title) and _path(o.url) == _path(n.url),
    )
    out: dict[int, Finding] = {}
    left = list(new)
    for test in tests:
        for i, (_, o) in enumerate(old):
            if i in out:
                continue
            hit = next((n for n in left if n.check_id == o.check_id and test(o, n)), None)
            if hit is not None:
                out[i] = hit
                left.remove(hit)
    return out


@dataclass(frozen=True)
class Situation:
    """What ``judge`` needs to know about the retest as a whole."""

    now: RunResult
    then: RunResult
    gone: frozenset[str] = frozenset()  # paths only the old site map had
    login_lost: bool = False  # the first run could log in, this one could not
    down: str = ""  # why the site can't be trusted to have answered
    traffic: Traffic | None = None
    traffic_then: Traffic | None = None


def _why_unanswered(f: Finding, o: CheckOutcome, s: Situation) -> str:
    """Why finding nothing proves nothing here, or "" if it does prove something."""
    if s.now.stopped:
        return f"the run stopped early ({s.now.stopped})"
    if o.status is not OutcomeStatus.RAN:
        return f"{f.check_id} did not run: {o.reason}"
    if s.down:
        return s.down
    if s.login_lost:
        return "the test account could log in last time but not now, so the check saw less of the site"
    before = {k.request for k in s.then.skipped_actions if k.check_id == f.check_id}
    if any(k.check_id == f.check_id and k.request not in before for k in s.now.skipped_actions):
        return f"{f.check_id} was not allowed to send everything it wanted to: {o.reason}"
    if o.incomplete:
        return f"{f.check_id} could not judge everything: {o.reason}"
    if s.traffic is None or not (f.url or "").startswith("http"):
        return ""
    path = _path(f.url)
    if s.traffic_then and path in s.traffic_then.paths and path not in s.traffic.paths:
        return f"the check did not get to {path} this time"
    if s.traffic.failed_share(f.check_id, path) > MAX_FAILED_SHARE or s.traffic.failed_share(f.check_id) > MAX_FAILED_SHARE:
        return "too many of the check's requests got no answer or were turned away"
    return ""


def _fixed_reason(f: Finding, s: Situation, new: list[Finding]) -> str:
    text = "the same test ran again and no longer finds it"
    if f.status is not VerificationStatus.CONFIRMED:
        text += "; it was never confirmed the first time, so it may have been a false alarm"
    got = s.traffic.answers.get((f.check_id, _path(f.url)), []) if s.traffic and f.url else []
    if got and all(c in _GONE for c in got):
        codes = "/".join(str(c) for c in sorted(set(got)))  # type: ignore[type-var]
        text += f"; the address now answers HTTP {codes}, so make sure it was closed and not just moved"
    if others := [n.id for n in new if n.check_id == f.check_id]:
        text += f"; the same check did find something else ({', '.join(others)})"
    return text


def judge(previous: Previous, s: Situation) -> Retest:
    old = list(previous.findings)
    current = [f for f in s.now.findings if f.status is not VerificationStatus.NOT_REPRODUCED]
    matched = match(old, current)
    used = {n.id for n in matched.values()}
    fresh = [f for f in current if f.id not in used]
    shaky = match([o for i, o in enumerate(old) if i not in matched],
                  [f for f in s.now.findings if f.status is VerificationStatus.NOT_REPRODUCED])  # fmt: skip
    unmatched = [i for i in range(len(old)) if i not in matched]
    flaky = {unmatched[k]: n for k, n in shaky.items()}

    items: dict[int, RetestItem] = {}

    def put(i: int, status: RetestStatus, reason: str, now_id: str | None = None) -> None:
        items[i] = RetestItem(from_run=old[i][0], finding=old[i][1], status=status, reason=reason, now_id=now_id)

    for i, (_, f) in enumerate(old):
        n = matched.get(i)
        if f.chained_from and n is None:
            continue  # below, from its parts
        seen_only_in_old_map = f.check_id in MAP_ONLY and any(
            p in s.gone for p in (_path(f.url), *map(template_path, re.findall(r"/[^\s()]*", f.title))))  # fmt: skip
        if seen_only_in_old_map:
            put(i, RetestStatus.NOT_RETESTED, "the form or request it was about was not found on the site this time; "
                "if you removed it, it is fixed", n.id if n else None)  # fmt: skip
        elif n is not None:
            moved = f" (now at {_path(n.url)})" if n.url and f.url and _path(n.url) != _path(f.url) else ""
            again = "found and confirmed again" if n.status is VerificationStatus.CONFIRMED else "found again"
            put(i, RetestStatus.STILL_PRESENT, again + moved, n.id)
        elif i in flaky:
            put(i, RetestStatus.NOT_RETESTED, "seen once but not a second time, so it may only be fixed in part", flaky[i].id)
        elif why := _why_unanswered(f, s.now.outcome(f.check_id), s):
            put(i, RetestStatus.NOT_RETESTED, why)
        else:
            put(i, RetestStatus.FIXED, _fixed_reason(f, s, fresh))

    for i, (run_id, f) in enumerate(old):  # an attack chain is broken as soon as one link is
        if i in items:
            continue
        parts = [items[k] for k, (r, p) in enumerate(old) if k in items and r == run_id and p.id in f.chained_from]
        broken = [p.finding.id for p in parts if p.status is RetestStatus.FIXED]
        if broken:
            put(i, RetestStatus.FIXED, f"the chain is broken: {', '.join(broken)} is fixed")
        else:
            put(i, RetestStatus.NOT_RETESTED, "not all of the findings it combines could be retested")

    return Retest(of_run=previous.result.run_id, of_finished_at=previous.result.finished_at,
                  items=[items[i] for i in range(len(old))], new_ids=[f.id for f in fresh])  # fmt: skip


# -- running it -----------------------------------------------------------------------------------------


def _start_status(sm: SiteMap) -> int | None:
    page = next((p for p in sm.pages if p.via == "start"), sm.pages[0] if sm.pages else None)
    return page.status if page else None


def _bad(status: int | None, before: int | None) -> bool:
    return status is None or (status >= 400 and status != before)


async def _still_up(ctx: SafetyContext, before: int | None, transport: httpx.AsyncBaseTransport | None) -> str:
    """One request after the checks: a site that went down or blocked us halfway would look perfectly fixed."""
    try:
        async with make_http_client(ctx, inner=transport, tool="retest") as client:
            r = await client.get(ctx.scope.target, follow_redirects=True)
    except (BudgetExceededError, RunStoppedError) as e:
        return f"could not check that the site was still up after the tests ({e})"
    except (OutOfScopeError, httpx.HTTPError) as e:
        return f"the site did not answer after the tests ({type(e).__name__}), so it may have been down or blocking us"
    return f"the site answered HTTP {r.status_code} after the tests, so it may have been down or blocking us" if _bad(
        r.status_code, before) else ""  # fmt: skip


async def run_retest(
    ctx: SafetyContext,
    previous: Previous,
    *,
    registry: ModuleRegistry,
    env: Mapping[str, str] | None = None,
    approver: Approver | None = None,
    browser: bool | None = None,
    limits: ReconLimits | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> RunResult:
    """Crawl, run the checks behind ``previous``'s findings and compare. Saves results.json in ``ctx.run_dir``.

    ``browser``: None crawls the way the first run did.
    """
    if previous.result.target.rstrip("/") != ctx.scope.target.rstrip("/"):
        raise SiteMapMismatchError(f"run {previous.result.run_id} tested {previous.result.target}, "
                                   f"but the scope's target is {ctx.scope.target}")  # fmt: skip
    old = previous.sitemap
    use_browser = old.mode == "browser" if browser is None else browser
    kw = {"transport": transport} if transport is not None else {}
    fresh = await run_recon(ctx, env=env or {}, gate=HarmGate(ctx, approver), browser=use_browser, login=old.logged_in,
                            **({"limits": limits} if limits else {}), **kw)  # fmt: skip
    before = _start_status(old)
    if _bad(status := _start_status(fresh), before):
        got = f"answered HTTP {status}" if status else "did not answer"
        raise RetestError(f"{ctx.scope.target} {got}, so nothing was retested; check the site and try again")
    merged, gone = merge_maps(old, fresh)

    orch = Orchestrator(ctx, registry=registry, env=env, approver=approver, transport=transport,
                        only=previous.checks | {"C8.3"}, config_review=previous.result.config_review)  # fmt: skip
    now = await orch.run(merged)
    down = "" if now.stopped else await _still_up(ctx, before, transport)
    retest = judge(previous, Situation(
        now=now, then=previous.result, gone=gone, login_lost=old.logged_in and not fresh.logged_in, down=down,
        traffic=Traffic.read(ctx.run_dir, ctx.run_id), traffic_then=Traffic.read(previous.run_dir, previous.result.run_id),
    ))  # fmt: skip
    now = now.model_copy(update={"retest": retest})
    now.save(ctx.run_dir / "results.json")
    ctx.audit.event(ctx.run_id, "retest", tool="orchestrator", detail={
        "of_run": retest.of_run, **{st.value: len(retest.by_status(st)) for st in RetestStatus}, "new": len(retest.new_ids),
    })  # fmt: skip
    return now
