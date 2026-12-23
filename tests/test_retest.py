"""``seccheck retest`` (B16). Done when: a re-test after a fix shows the finding as fixed.

Just as important: a test that could not look must never say "fixed".
"""

from __future__ import annotations

import json
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from typer.testing import CliRunner

from seccheck.checks.base import CheckModule, ModuleRegistry, NotApplicableError
from seccheck.checks.chatbot import ChatbotModule
from seccheck.checks.client_side import ClientSideModule
from seccheck.checks.injection import InjectionModule
from seccheck.checks.request_forgery import RequestForgeryModule
from seccheck.lab.chatbot import ChatbotServer
from seccheck.models.findings import CheckOutcome, Finding, OutcomeStatus, Severity, VerificationStatus
from seccheck.models.retest import RetestStatus
from seccheck.models.run import RunResult
from seccheck.orchestrator import RetestError, SiteMapMismatchError, load_previous, run_orchestrator, run_retest
from seccheck.orchestrator.retest import MAP_ONLY, Situation, Traffic, _why_unanswered, match, merge_maps
from seccheck.recon.sitemap import Endpoint, Form, FormField
from seccheck.report import build_report, render_html, render_markdown, write_report
from tests.conftest import make_scope
from tests.test_chatbot import ACCOUNTS, ENV, WEAK, approve
from tests.test_orchestrator import Simple, orch, run, site_map

FIXED, OPEN, UNKNOWN = RetestStatus.FIXED, RetestStatus.STILL_PRESENT, RetestStatus.NOT_RETESTED
XSS = "Parameter reflected into HTML without encoding (reflected XSS): /search (q)"
CSRF = "State-changing form has no CSRF protection (POST /profile)"
CSP = "Missing Content-Security-Policy header"


class Shop(ThreadingHTTPServer):
    """A little shop with switches: each fix, and each way to make a retest blind."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _ShopHandler)
        self.fixed: set[str] = set()  # xss, csrf, csp
        self.search_linked = self.profile_there = True
        self.search_status = 200
        self.down = False
        self.down_after_search = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class _ShopHandler(BaseHTTPRequestHandler):
    def log_message(self, *a) -> None: ...

    def do_GET(self) -> None:
        s: Shop = self.server  # type: ignore[assignment]
        u = urlsplit(self.path)
        if s.down:
            return self._send(503, "down")
        if u.path == "/search":
            q = parse_qs(u.query).get("q", [""])[0]
            s.down = s.down_after_search and "<" in q
            return self._send(s.search_status, f"<p>Results for {escape(q) if 'xss' in s.fixed else q}</p>")
        if u.path == "/":
            token = '<input type="hidden" name="csrf_token" value="abc123">' if "csrf" in s.fixed else ""
            form = f'<form method="post" action="/profile">{token}<input name="email"><button>Save</button></form>'
            link = '<a href="/search?q=lamp">Lamps</a>'
            return self._send(200, (link if s.search_linked else "") + (form if s.profile_there else "") + "<p>Shop</p>")
        return self._send(404, "nothing here")

    def _send(self, status: int, body: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sessionid=abc; Path=/")
        if "csp" in self.server.fixed:  # type: ignore[attr-defined]
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(f"<html><body>{body}</body></html>".encode())


@pytest.fixture
def shop():
    s = Shop()
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


CHECKS = {"enable": ["C5.2", "C7.1", "C7.2"]}


def registry() -> ModuleRegistry:
    return ModuleRegistry([ClientSideModule(), InjectionModule(), RequestForgeryModule()])


def first_run(ctx_factory, shop):
    ctx = ctx_factory(make_scope(shop.url, checks=CHECKS), resolver=None)
    res = run(run_orchestrator(ctx, registry=registry(), browser=False))
    assert {XSS, CSRF, CSP} <= {f.title for f in res.findings}, [f.title for f in res.findings]
    return ctx.run_dir


def retest(ctx_factory, shop, run_dir, **scope_kw):
    ctx = ctx_factory(make_scope(shop.url, **{"checks": CHECKS, **scope_kw}), resolver=None)
    res = run(run_retest(ctx, load_previous(run_dir), registry=registry()))
    return {i.finding.title: i for i in res.retest.items}, res, ctx


# -- a fix shows as fixed -------------------------------------------------------------------------


def test_fixed_and_unfixed_findings_are_told_apart(ctx_factory, shop):
    run_dir = first_run(ctx_factory, shop)
    shop.fixed = {"xss", "csrf"}
    items, res, ctx = retest(ctx_factory, shop, run_dir)
    assert items[XSS].status is FIXED and items[CSRF].status is FIXED
    assert items[CSP].status is OPEN and items[CSP].now_id in {f.id for f in res.findings}
    assert res.retest.new_ids == []
    # Only the checks behind the findings ran again.
    assert {o.check_id for o in res.outcomes if o.status.value == "ran"} == {"C5.2", "C7.1", "C7.2"}
    saved = RunResult.load(ctx.run_dir / "results.json")
    assert saved.retest == res.retest


def test_nothing_fixed(ctx_factory, shop):
    items, res, _ = retest(ctx_factory, shop, first_run(ctx_factory, shop))
    assert {i.status for i in items.values()} == {OPEN} and res.retest.new_ids == []


def test_unlinked_page_with_the_same_hole_is_still_present(ctx_factory, shop):
    """Removing the link is not a fix: the old map's address is probed anyway."""
    run_dir = first_run(ctx_factory, shop)
    shop.search_linked = False
    assert retest(ctx_factory, shop, run_dir)[0][XSS].status is OPEN


def test_removed_page_is_fixed_with_a_warning(ctx_factory, shop):
    run_dir = first_run(ctx_factory, shop)
    shop.search_linked, shop.search_status, shop.fixed = False, 404, {"xss"}
    item = retest(ctx_factory, shop, run_dir)[0][XSS]
    assert item.status is FIXED and "HTTP 404" in item.reason and "not just moved" in item.reason


def test_vanished_form_is_not_called_open_or_fixed(ctx_factory, shop):
    """C7.2 only reads the map, so a form the new crawl did not see can't be judged."""
    run_dir = first_run(ctx_factory, shop)
    shop.profile_there = False
    item = retest(ctx_factory, shop, run_dir)[0][CSRF]
    assert item.status is UNKNOWN and "not found on the site this time" in item.reason


def test_new_finding_is_listed_as_new(ctx_factory, shop):
    shop.fixed = {"csp"}
    ctx = ctx_factory(make_scope(shop.url, checks=CHECKS), resolver=None)
    run(run_orchestrator(ctx, registry=registry(), browser=False))
    shop.fixed = set()
    _, res, _ = retest(ctx_factory, shop, ctx.run_dir)
    assert CSP in {f.title for f in res.findings if f.id in res.retest.new_ids}


# -- a test that could not look never says fixed -----------------------------------------------------


def test_site_down_refuses_to_judge(ctx_factory, shop):
    run_dir = first_run(ctx_factory, shop)
    shop.down = True
    with pytest.raises(RetestError, match="HTTP 503, so nothing was retested"):
        retest(ctx_factory, shop, run_dir)


def test_site_going_down_halfway_gives_no_fixed(ctx_factory, shop):
    run_dir = first_run(ctx_factory, shop)
    shop.down_after_search, shop.fixed = True, {"xss"}
    items, _, _ = retest(ctx_factory, shop, run_dir)
    assert FIXED not in {i.status for i in items.values()}
    assert "after the tests" in items[XSS].reason


def test_check_turned_off_since_then(ctx_factory, shop):
    run_dir = first_run(ctx_factory, shop)
    shop.fixed = {"xss"}
    item = retest(ctx_factory, shop, run_dir, checks={"enable": ["C7.1"]})[0][XSS]
    assert item.status is UNKNOWN and "C5.2 did not run" in item.reason


def test_budget_running_out_gives_no_fixed(ctx_factory, shop):
    run_dir = first_run(ctx_factory, shop)
    shop.fixed = {"xss", "csrf", "csp"}
    items, res, _ = retest(ctx_factory, shop, run_dir, limits={"rps": 50, "max_requests": 5})
    assert res.stopped and items[XSS].status is UNKNOWN and "stopped early" in items[XSS].reason


class Scripted(CheckModule):
    """C7.1 finds "Hole" until told to behave otherwise."""

    check_ids = ("C7.1",)
    mode = "find"

    async def run(self, check_id, rc):
        if self.mode == "partial":
            rc.partial(check_id, "could not log in; not assessed")
        if self.mode == "n/a":
            raise NotApplicableError("nothing to test")
        if self.mode == "crash":
            raise RuntimeError("boom")
        return await Simple([check_id], finds={check_id: [("Hole", Severity.HIGH)]}).run(check_id, rc) if self.mode in (
            "find", "flaky") else []  # fmt: skip

    async def verify(self, check_id, finding, rc):
        return await Simple([check_id], reproduces=self.mode != "flaky").verify(check_id, finding, rc)


@pytest.mark.parametrize("mode, status, reason", [
    ("find", OPEN, "confirmed again"), ("quiet", FIXED, "no longer finds it"), ("partial", UNKNOWN, "could not judge everything"),
    ("n/a", UNKNOWN, "nothing to test"), ("crash", UNKNOWN, "boom"), ("flaky", UNKNOWN, "not a second time"),
])  # fmt: skip
def test_what_the_check_did_decides(ctx_factory, shop, mode, status, reason):
    module = Scripted()
    ctx = ctx_factory(make_scope(shop.url), resolver=None)
    run(run_orchestrator(ctx, registry=ModuleRegistry([module]), browser=False))
    module.mode = mode
    ctx2 = ctx_factory(make_scope(shop.url), resolver=None)
    res = run(run_retest(ctx2, load_previous(ctx.run_dir), registry=ModuleRegistry([module])))
    (item,) = res.retest.items
    assert item.status is status and reason in item.reason
    assert res.outcome("C7.1").incomplete is (mode == "partial")
    assert "not part of this retest" in res.outcome("C1.3").reason or res.outcome("C1.3").status is not OutcomeStatus.RAN
    if mode == "partial":  # still open next time, although this run has no finding for it
        assert res.findings == []
        module.mode = "quiet"
        ctx3 = ctx_factory(make_scope(shop.url), resolver=None)
        (again,) = run(run_retest(ctx3, load_previous(ctx2.run_dir), registry=ModuleRegistry([module]))).retest.items
        assert again.status is FIXED and again.from_run == ctx.run_id


def test_lost_login_new_skips_and_failed_requests_block_fixed(ctx_factory):
    ctx = ctx_factory()
    then = run(orch(ctx, Simple(["C5.2"])).run(site_map()))
    f = _f("F1", "C5.2", "T", url="https://shop.test/search")
    ran = CheckOutcome(check_id="C5.2", status=OutcomeStatus.RAN)

    def why(**kw):
        return _why_unanswered(f, ran, Situation(now=kw.pop("now", then), then=then, **kw))

    assert why() == ""
    assert "could log in last time" in why(login_lost=True)
    skip = SimpleNamespace(check_id="C5.2", request="POST /x")
    now = SimpleNamespace(stopped=None, skipped_actions=[skip])
    assert "not allowed to send" in why(now=now)

    def traffic(*statuses, path="/search"):
        t = Traffic()
        t.paths.add(path)
        t.answers["C5.2", path] = list(statuses)
        return t

    assert why(traffic=traffic(200, 403), traffic_then=traffic(200)) == ""
    assert "did not get to /search" in why(traffic=traffic(200, path="/"), traffic_then=traffic(200))
    for bad in (None, 503, 429):
        assert "no answer or were turned away" in why(traffic=traffic(200, bad), traffic_then=traffic(200))
    t = Traffic()
    t.answers["C2.1", "/login"] = [200, 429, 429]
    assert t.failed_share("C2.1") == 0  # being throttled is the fix there


# -- attack chains --------------------------------------------------------------------------------------


def test_chain_is_fixed_when_one_link_is(ctx_factory, shop):
    finds = {"C2.3": [("Users can be listed", Severity.LOW)], "C2.1": [("No login limit", Severity.HIGH)]}
    ctx = ctx_factory(make_scope(shop.url), resolver=None)
    env = {}
    pre = {"C2.1": _always(), "C2.3": _always()}

    class M(Simple):
        preconditions = pre

    module = M(["C2.1", "C2.3"], finds=finds)
    res = run(run_orchestrator(ctx, registry=ModuleRegistry([module]), env=env, browser=False))
    assert any(f.chained_from for f in res.findings)

    def again(new_finds):
        module.finds = new_finds
        c = ctx_factory(make_scope(shop.url), resolver=None)
        got = run(run_retest(c, load_previous(ctx.run_dir), registry=ModuleRegistry([module]))).retest.items
        return {i.finding.check_id: i for i in got}

    assert {i.status for i in again(finds).values()} == {OPEN}
    one = again({"C2.3": finds["C2.3"]})
    assert one["C2.1"].status is FIXED and one["C2.3"].status is OPEN
    assert one["C8.3"].status is FIXED and "chain is broken" in one["C8.3"].reason


def _always():
    from seccheck.checks.applicability import Precondition

    return Precondition()


# -- pieces -----------------------------------------------------------------------------------------------


def _f(fid, cid, title, url=None, status=VerificationStatus.CONFIRMED):
    return Finding(id=fid, check_id=cid, title=title, severity=Severity.HIGH, status=status, url=url, description="d",
                   business_impact="b", recommendation="r", found_at="2026-12-20T10:00:00Z")  # fmt: skip


def test_match_pairs_each_finding_once():
    a, b = _f("F1", "C5.1", "SQLi", "https://x/a"), _f("F2", "C5.1", "SQLi", "https://x/b")
    old = [("r", a), ("r", b)]
    assert match(old, [_f("F9", "C5.1", "SQLi", "https://x/b")])[1].id == "F9" and len(match(old, [b])) == 1
    cert = [("r", _f("F1", "C8.5", "TLS certificate expires in 12 day(s)", "https://x"))]
    assert match(cert, [_f("F2", "C8.5", "TLS certificate expires in 5 day(s)", "https://x")])
    assert not match(old, [_f("F3", "C5.2", "SQLi", "https://x/a")])


def test_merge_maps_new_wins_old_is_kept():
    def form(action, *fields):
        return Form(page="https://shop.test/", action="https://shop.test" + action, method="POST",
                    fields=[FormField(name=n, type="text") for n in fields])  # fmt: skip

    old, new = site_map(), site_map()
    old.endpoints += [Endpoint(method="GET", path="/s", host="shop.test", query_params=["q"]),
                      Endpoint(method="POST", path="/pay", host="shop.test", body_params=["price"]),
                      Endpoint(method="GET", path="/old", host="shop.test")]  # fmt: skip
    new.endpoints += [Endpoint(method="GET", path="/new", host="shop.test"), Endpoint(method="GET", path="/s", host="shop.test"),
                      Endpoint(method="POST", path="/pay", host="shop.test", body_params=["id"])]  # fmt: skip
    old.forms, new.forms = [form("/a"), form("/b")], [form("/c"), form("/b", "csrf")]
    m, gone = merge_maps(old, new)
    by = {e.path: e for e in m.endpoints}
    assert [e.path for e in m.endpoints][-1] == "/new"  # old targets first, so caps can't push them out
    assert by["/s"].query_params == ["q"] and by["/pay"].body_params == ["id"]
    assert [f.action.rsplit("/", 1)[1] for f in m.forms] == ["a", "b", "c"]
    assert m.forms[1].fields[0].name == "csrf" and gone == {"/old", "/a"}
    assert new.endpoints[-1].body_params == ["id"] and len(new.forms) == 2  # inputs untouched
    assert MAP_ONLY == {"C4.0", "C4.5", "C4.7", "C4.11", "C7.2"}


def test_load_previous_problems(ctx_factory, tmp_path):
    with pytest.raises(RetestError, match="results.json is missing"):
        load_previous(tmp_path)
    ctx = ctx_factory()
    run(orch(ctx).run(site_map()))
    with pytest.raises(RetestError, match="no open findings"):
        load_previous(ctx.run_dir)


def test_other_target_is_refused(ctx_factory, shop):
    prev = load_previous(first_run(ctx_factory, shop))
    with pytest.raises(SiteMapMismatchError):
        run(run_retest(ctx_factory(make_scope()), prev, registry=registry()))


# -- the chatbot: real login, approvals, a rate limit as the fix ------------------------------------------


def test_hardened_chatbot_is_fixed_but_a_declined_retest_is_not(ctx_factory):
    from seccheck.safety import NoApprover

    def scope(url):
        return make_scope(url, test_accounts=ACCOUNTS, checks={"enable": ["C10"]}, limits={"rps": 50})

    with ChatbotServer() as bot:
        ctx = ctx_factory(scope(bot.base_url), resolver=None)
        reg = ModuleRegistry([ChatbotModule()])
        run(run_orchestrator(ctx, registry=reg, env=ENV, approver=approve(), browser=False))
        prev = load_previous(ctx.run_dir)
        assert {f.title for _, f in prev.findings} >= set().union(*WEAK.values())

        def again(approver, env=ENV):
            c = ctx_factory(scope(bot.base_url), resolver=None)
            return run(run_retest(c, prev, registry=reg, env=env, approver=approver)).retest.items

        bot.httpd.hardened = True
        bad = [(i.finding.title, i.reason) for i in again(approve()) if i.status is not FIXED]
        assert not bad, bad
        assert {i.status for i in again(NoApprover())} == {UNKNOWN}
        # Wrong password now: the logged-in view is gone, so nothing may be called fixed.
        broken = {**ENV, "BP1": "wrong", "BP2": "wrong"}
        assert FIXED not in {i.status for i in again(approve(), broken)}


# -- report and command line ---------------------------------------------------------------------------------


def test_retest_report(ctx_factory, shop):
    run_dir = first_run(ctx_factory, shop)
    shop.fixed = {"xss"}
    _, res, ctx = retest(ctx_factory, shop, run_dir)
    ctx.close()
    rep = build_report(ctx.run_dir)
    n = len(res.retest.items)
    assert f"of {n} findings, 1 fixed, {n - 1} still present." in rep.summary.verdict and "Open now:" in rep.summary.verdict
    assert rep.retest.items[-1].title == XSS  # what is still open comes first
    md, html = render_markdown(rep), render_html(rep)
    assert "# Security retest report" in md and "| **fixed** |" in md
    assert "Security retest report" in html and ">Fixed</span>" in html and rep.audit.chain_ok


def test_cli_retest(ctx_factory, shop, tmp_path, monkeypatch):
    from seccheck.checks import base
    from seccheck.cli import app

    run_dir = first_run(ctx_factory, shop)
    monkeypatch.setattr(base, "installed_modules", lambda: list(registry().modules()))
    scope_file = tmp_path / "scope.yaml"

    def scope(target):
        scope_file.write_text(
            f"target: {target}\nenvironment: staging\nauthorization: {{owner: T, reference: t.pdf, valid_until: 2099-01-01}}\n"
            "allowed_hosts: [127.0.0.1]\non_doubtful: skip\nconfig_review: skip\nlimits: {rps: 50}\n", encoding="utf-8")  # fmt: skip

    def cli(which):
        return CliRunner().invoke(app, ["retest", which, "--scope", str(scope_file), "--runs-dir", str(run_dir.parent)])

    scope(shop.url)
    shop.fixed = {"xss"}
    r = cli(run_dir.name)  # by run id
    assert r.exit_code == 0, r.output
    assert "1 fixed" in r.output and "0 could not retest, 0 new" in r.output and "report.html" in r.output
    assert cli("no-such-run").exit_code == 1
    scope("http://127.0.0.1:1")
    other = cli(str(run_dir))
    assert other.exit_code == 1 and "is for http://127.0.0.1:1" in other.output
    assert json.loads((run_dir / "results.json").read_text(encoding="utf-8"))["retest"] is None  # the first run is untouched


@pytest.mark.lab
def test_lab_retest_of_unfixed_dvwa(ctx_factory):
    """Nothing was fixed between two runs, so nothing may be reported as fixed."""
    from seccheck.checks.exposure import ExposureModule
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    env, reg = load_env_file(LAB / ".env.lab"), ModuleRegistry([ExposureModule(), InjectionModule(), ClientSideModule()])
    ctx = ctx_factory(load_scope(LAB / "scope.dvwa.yaml"), resolver=None)
    first = run(run_orchestrator(ctx, registry=reg, env=env, browser=False))
    assert {"C5.1", "C5.2", "C5.5"} <= {f.check_id for f in first.findings}
    again = ctx_factory(load_scope(LAB / "scope.dvwa.yaml"), resolver=None)
    res = run(run_retest(again, load_previous(ctx.run_dir), registry=reg, env=env))
    assert {i.status for i in res.retest.items} == {OPEN}, [(i.finding.title, i.reason) for i in res.retest.items if i.status is not OPEN]
    write_report(again.run_dir)
