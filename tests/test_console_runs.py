"""The web console, part 2 (B19): starting a run, watching it, answering its questions and stopping it.

The runs are real ones against a small mock site on this machine: engine, gate, permits and network layer included.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from seccheck.checks.base import CheckModule, FindingDraft
from seccheck.console.live import Progress, Result, Stage, read_progress
from seccheck.console.runs import Options, RunManager, ScopeFiles, WebApprover
from seccheck.models.config_review import build_review
from seccheck.models.findings import OutcomeStatus, Severity
from seccheck.models.run import RunResult
from seccheck.orchestrator.schedule import one_at_a_time
from seccheck.runner import StartError
from seccheck.safety import ActionIntent, Effect, tag
from seccheck.safety.limits import KillSwitch
from tests.test_console import Running


class Site(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><title>Shop</title><p>Hello</p></html>"
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.server.posts.append(self.path)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


class Asks(CheckModule):
    """Finds one thing, then wants to send ``n`` doubtful requests."""

    check_ids = ("C7.1", "C7.3")
    n = 1

    def __init__(self, url):
        self.url = url

    async def run(self, check_id, rc):
        if check_id == "C7.3":
            rc.partial(check_id, "blocked")
            return []
        for i in range(self.n):
            if await rc.gate.authorize(ActionIntent(check_id, "POST", f"{self.url}/profile{i}", "Change <b>a profile</b>",
                                                    risk="changes a profile", effects=frozenset({Effect.WRITE}))):  # fmt: skip
                await rc.http.post(f"{self.url}/profile{i}", extensions=tag(check_id))
        return [FindingDraft(title="Alpha", severity=Severity.LOW, description="d", business_impact="b", recommendation="r", url=self.url)]


@pytest.fixture
def web(tmp_path, monkeypatch):
    from seccheck.checks import base
    from seccheck.console import server

    site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    site.posts = []
    threading.Thread(target=site.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{site.server_port}"
    module = Asks(url)
    monkeypatch.setattr(base, "installed_modules", lambda: [module])
    managers = []
    monkeypatch.setattr(server, "RunManager", lambda d: (managers.append(RunManager(d)), managers[-1])[1])

    def scope(name="shop.yaml", extra="on_doubtful: ask\nconfig_review: ask\n", env="staging", until="2099-01-01"):
        (tmp_path / name).write_text(f"target: {url}\nenvironment: {env}\nallowed_hosts: [127.0.0.1]\n"
                                     f"authorization: {{owner: T, reference: t.pdf, valid_until: {until}}}\n{extra}", encoding="utf-8")  # fmt: skip

    scope()
    with Running(tmp_path / "runs", tmp_path) as c:
        c.sign_in()
        c.site, c.url, c.module, c.scope, c.manager, c.managers = site, url, module, scope, managers[0], managers
        yield Web(c)
    site.shutdown()


class Web:
    def __init__(self, c):
        self.c = c

    def __getattr__(self, name):
        return getattr(self.c, name)

    def post(self, path, **data):
        return self.c.ask(path, "POST", headers={"Origin": f"http://{self.c.host}"}, data={"token": self.c.token(), **data})

    def start_page(self, name="shop.yaml"):
        href = re.search(rf'href="(/start/\w+)">{re.escape(name)}<', self.c.ask("/start").text)[1]
        return href, self.c.ask(href).text

    def start(self, name="shop.yaml", **data):
        href, html = self.start_page(name)
        digest = re.search(r'name="digest" value="(\w+)"', html)
        return self.post(href, **{"digest": digest[1] if digest else "", "max_pages": "3", **data})

    def started(self, **data):
        r = self.start(**data)
        assert r.status_code == 303, r.text
        return r.headers["location"]

    def until(self, path, text, seconds=30):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            r = self.c.ask(path + "/live")
            if text in r.text:
                return r.text
            time.sleep(0.05)
        raise AssertionError(f"{text!r} not in {r.text}")

    def question(self, path):
        return re.search(r'name="question" value="(\d+)"', self.until(path, "May the agent do this?"))[1]

    def result(self, path):
        self.until(path, 'data-over="yes"')
        return RunResult.load(self.c.runs / path.split("/")[-1] / "results.json")


def kinds(folder, *want):
    import sqlite3

    db = sqlite3.connect(folder / "audit.sqlite")
    try:
        rows = db.execute("SELECT kind, detail FROM events ORDER BY id").fetchall()
    finally:
        db.close()
    return [(k, json.loads(d) if d else None) for k, d in rows if k in want]


# -- a whole run ----------------------------------------------------------------------------------


def test_start_watch_allow_and_finish(web):
    path = web.started()
    number = web.question(path)
    html = web.c.ask(path).text
    assert "Change &lt;b&gt;a profile&lt;/b&gt;" in html and "changes a profile" in html and "POST" in html and "/profile0" in html
    assert f'href="{path}"' in web.c.ask("/").text and "running now" in web.c.ask("/").text
    assert web.site.posts == []

    r = web.post(path + "/answer", question=number, decision="allow")  # the box isn't ticked
    assert r.status_code == 409 and "Nothing was allowed" in r.text and web.site.posts == []
    assert web.post(path + "/answer", question=str(int(number) + 1), decision="allow", read="on").status_code == 409
    assert web.post(path + "/answer", question=number, decision="allow", read="on").status_code == 303
    assert web.post(path + "/answer", question=number, decision="allow", read="on").status_code == 409

    res = web.result(path)
    assert web.site.posts == ["/profile0"] and [f.title for f in res.findings] == ["Alpha"] and not res.stopped
    folder = web.c.runs / res.run_id
    assert (folder / "report.html").exists()
    [(_, granted)] = kinds(folder, "approval_granted")
    assert granted["by"] == "operator (web console)"
    html = web.c.ask(path).text
    assert "Finished." in html and "1 found something" in html and "1 could not judge everything" in html and "not built" in html
    assert web.manager.active is None


def test_skip_and_one_answer_per_question(web):
    web.module.n = 2
    path = web.started()
    first = web.question(path)
    assert web.post(path + "/answer", question=first, decision="skip").status_code == 303
    web.until(path, "/profile1")
    assert web.post(path + "/answer", question=first, decision="allow", read="on").status_code == 409  # a late click on the old one
    web.post(path + "/answer", question=web.question(path), decision="skip")
    assert web.result(path).findings and web.site.posts == []


def test_no_answer_means_skipped(web):
    """Also what happens when the tab is closed: nobody asks for the page any more."""
    web.manager.answer_time_s = 0.5
    path = web.started()
    web.manager.job(path.split("/")[-1]).up.wait(5)
    while web.manager.active:  # the page isn't open
        time.sleep(0.05)
    res = web.result(path)
    assert web.site.posts == [] and len(res.skipped_actions) == 1 and "no answer" in res.skipped_actions[0].why_skipped


def test_stop_drops_the_question(web):
    path = web.started()
    number = web.question(path)
    assert web.post(path + "/stop").status_code == 303
    assert web.post(path + "/answer", question=number, decision="allow", read="on").status_code == 409
    res = web.result(path)
    assert "web console" in res.stopped and web.site.posts == []
    assert any(o.check_id == "C7.3" and o.status is OutcomeStatus.ERROR for o in res.outcomes)  # not reached, not a pass
    assert "Stopped early" in web.c.ask(path).text and web.post(path + "/stop").status_code == 303


def test_closing_asks_first_then_stops_the_run(web):
    path = web.started()
    web.question(path)
    r = web.post("/quit")
    assert "still going" in r.text and web.manager.active and web.c.thread.is_alive()
    assert "Console closing" in web.post("/quit", sure="yes").text
    web.c.thread.join(20)
    assert not web.c.thread.is_alive() and web.manager.active is None
    res = RunResult.load(web.c.runs / path.split("/")[-1] / "results.json")
    assert "closed" in res.stopped and web.site.posts == []
    assert kinds(web.c.runs / res.run_id, "run_end")


def test_a_redacted_question_stays_the_same(web, monkeypatch):
    """The live page swaps what differs: a new placeholder on every update would clear the tick every two seconds."""
    monkeypatch.setenv("SC_T_USER", "someone")
    monkeypatch.setenv("SC_T_PASS", "profile")  # a word of the question
    web.scope(extra="on_doubtful: ask\ntest_accounts: [{role: user, username_env: SC_T_USER, password_env: SC_T_PASS}]\n")
    path = web.started()
    web.question(path)
    seen = {re.search(r'<div id="question".*?</div></div>', web.c.ask(path + "/live").text, re.S)[0] for _ in range(3)}
    assert len(seen) == 1 and "REDACTED" in seen.pop()
    web.post(path + "/stop")


# -- what may start -------------------------------------------------------------------------------


def test_one_run_at_a_time(web):
    path = web.started()
    web.question(path)
    r = web.start()
    assert r.status_code == 409 and "already going" in r.text
    assert "Start the run" not in web.start_page()[1]
    web.post(path + "/stop")
    web.result(path)
    with one_at_a_time(web.c.runs, web.url):  # a scheduled run of the same site
        r = web.start()
        assert r.status_code == 409 and "still going" in r.text
    assert len(list(web.c.runs.glob("*/audit.sqlite"))) == 1


def test_start_page_says_what_it_does_and_checks_the_form(web):
    _, html = web.start_page()
    assert "Staging" in html and "until" in html and "2 of 7" in html and "not built" in html and "You are asked" in html
    assert web.start(max_pages="0").status_code == 409 and web.start(max_pages="x").status_code == 409
    assert "Say who answered" in web.start(K1="strong_hash").text
    assert "not one of the choices" in web.start(K1="nonsense", answered_by="T").text

    href, html = web.start_page()
    digest = re.search(r'name="digest" value="(\w+)"', html)[1]
    web.scope(extra="on_doubtful: skip\n")
    r = web.post(href, digest=digest, max_pages="3")
    assert r.status_code == 409 and "was changed" in r.text
    assert web.c.ask("/start/0123456789ab").status_code == 404
    assert not web.c.runs.exists() or not list(web.c.runs.glob("*/audit.sqlite"))


def test_config_answers_go_into_the_run(web):
    web.module.n = 0
    res = web.result(web.started(K1="strong_hash", K1_note="bcrypt", answered_by="Ann, owner"))
    assert res.config_review.answered_by == "Ann, owner"
    assert next(i for i in res.config_review.items if i.id == "K1").note == "bcrypt"


def test_bad_scopes_can_not_start(web):
    web.scope("old.yaml", until="2020-01-01")
    (web.scopes / "broken.yaml").write_text("target: 1", encoding="utf-8")
    listing = web.c.ask("/start").text
    assert listing.count("can&#x27;t be used") + listing.count("can't be used") == 2
    href, html = web.start_page("old.yaml")
    assert "expired" in html and "<form method=\"post\" action=\"/start" not in html
    assert web.post(href, digest="x", max_pages="3").status_code in (200, 409)
    assert web.manager.active is None and not list(web.c.runs.glob("*/audit.sqlite"))


def test_production_needs_the_host_name_and_refuses_purchases(web):
    web.scope("live.yaml", env="production", extra="on_doubtful: skip\nconfig_review: skip\n")
    assert "real customers" in web.start_page("live.yaml")[1]
    for wrong in ({}, {"confirm": "yes"}, {"confirm": "shop.test"}):
        r = web.start("live.yaml", **wrong)
        assert r.status_code == 409 and "host name" in r.text
    buy = ("production_purchases: {enabled: true, approved_by: T, approval_reference: t.pdf, payment_source: gift_card,\n"
           "  window: {start: 2098-01-01T00:00, end: 2098-01-02T00:00}, max_per_order: 1, max_total_spend: 1, max_orders: 1,\n"
           "  currency: EUR, order_note: test, allowed_checks: [C4.1]}\n")  # fmt: skip
    web.scope("buys.yaml", env="production", extra=buy)
    assert "Start the run" not in web.start_page("buys.yaml")[1]
    scope, env = ScopeFiles(web.scopes, None).load(web.scopes / "buys.yaml")
    with pytest.raises(StartError, match="purchases"):
        web.manager.start(scope, env, None, None)
    assert not list(web.c.runs.glob("*/audit.sqlite"))
    assert web.result(web.started(name="live.yaml", confirm="127.0.0.1")).environment == "production"


def test_new_routes_keep_the_rules(web):
    path = web.started()
    number = web.question(path)
    for p in (path, path + "/live", "/start"):
        assert web.c.ask(p, cookie="wrong").status_code == 403 and web.c.ask(p, host="evil.test").status_code == 403
    for p, data in ((path + "/stop", {}), (path + "/answer", {"question": number, "decision": "allow", "read": "on"})):
        assert web.c.ask(p, "POST", headers={"Origin": "http://evil.test"}, data={"token": web.c.token(), **data}).status_code == 403
        assert web.c.ask(p, "POST", headers={"Origin": f"http://{web.c.host}"}, data=data or {"x": "1"}).status_code == 403
        assert web.c.ask(p).status_code == 405
    assert web.manager.active and web.site.posts == []
    csp = web.c.ask(path).headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe" not in csp
    assert "script-src" not in web.c.ask("/start").headers["content-security-policy"]
    assert web.c.ask("/run/20200101-000000-aaaaaa").status_code == 404 and web.c.ask("/run/..%2fx").status_code == 404
    web.post(path + "/stop")


def test_a_run_that_fails_says_so(web, monkeypatch):
    from seccheck.console import runs

    def boom(*a, **kw):
        a[0].close()
        raise RuntimeError("<i>no</i>")

    monkeypatch.setattr(runs, "full_run", boom)
    path = web.started()
    html = web.until(path, 'data-over="yes"')
    assert "The run failed" in html and "&lt;i&gt;" in html and "<i>" not in html
    assert web.manager.active is None


# -- the pieces -----------------------------------------------------------------------------------


def test_approver_after_stop_never_says_yes():
    from types import SimpleNamespace

    async def go():
        kill = KillSwitch()
        a = WebApprover(kill, 5)
        asking = asyncio.create_task(a.ask(SimpleNamespace(gate_event_id=7)))
        await asyncio.sleep(0.02)
        assert not a.answer(8, True) and a.answer(7, True) and not a.answer(7, False)
        kill.stop("x")
        assert await asking is None and a.question is None and not a.answer(7, True)
        started = time.monotonic()
        assert await a.ask(SimpleNamespace(gate_event_id=9)) is None and time.monotonic() - started < 1

    asyncio.run(go())


def test_progress_of_a_run_from_elsewhere(web):
    """Followed from the files alone; the question stays with the terminal it was asked in."""
    path = web.started()
    web.question(path)
    folder = web.c.runs / path.split("/")[-1]
    p = read_progress(folder)
    assert isinstance(p, Progress) and p.waiting and p.stage is Stage.CHECKING and p.planned == ["C7.1", "C7.3", "C8.3"]
    assert p.results["C9.1"] in (Result.NOT_BUILT, Result.NOT_APPLICABLE)
    web.manager._jobs.clear()
    html = web.c.ask(path).text
    assert "waiting for an answer in the terminal" in html and "/answer" not in html and "STOP" in html and "Stop the run" not in html
    web.post(path + "/stop")
    assert read_progress(web.c.runs / "none") is None


@pytest.mark.browser
def test_live_page_in_a_real_browser(tmp_path, web):
    """The page updates itself, keeps the focus, and its buttons work."""
    from playwright.sync_api import sync_playwright

    web.module.n = 2
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context()
        context.add_cookies([{"name": web.c.cookie_name, "value": web.c.cookie, "url": f"http://{web.c.host}/"}])
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.goto(f"http://{web.c.host}/start")
        page.click("text=shop.yaml")
        page.uncheck("input[name=browser]")
        page.uncheck("input[name=nuclei]")
        page.click("text=Start the run")
        page.wait_for_selector("text=/profile0")
        assert "Question waiting" in page.title()
        page.click("text=Allow it")  # without the tick the browser holds it back
        assert web.site.posts == []
        page.check("input[name=read]")
        page.focus("button.stop")
        page.wait_for_timeout(2500)  # at least one update
        assert page.is_checked("input[name=read]") and page.evaluate("document.activeElement.className") == "stop"
        page.click("text=Allow it")
        page.wait_for_selector("text=/profile1")
        assert not page.is_checked("input[name=read]")
        page.click("text=Skip it")
        page.wait_for_selector("text=Finished.")
        assert web.site.posts == ["/profile0"] and page.title().startswith("Ended")
        assert not errors
        browser.close()


def test_ctrl_c_stops_the_run_and_waits_for_it(web):
    """Ctrl+C cancels the server's task; the run must still end properly, with results."""
    from seccheck.console import server

    folder = web.scopes / "own-runs"

    async def go():
        up, said = asyncio.Event(), []
        task = asyncio.create_task(server.serve(folder, web.scopes, lambda link: up.set(), say=said.append))
        await up.wait()
        manager = web.managers[-1]
        scope, env = ScopeFiles(web.scopes, None).load(web.scopes / "shop.yaml")
        run_id = await asyncio.to_thread(manager.start, scope, env, Options(browser=False), build_review("skip"))
        while manager.job(run_id).approver.question is None:
            await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert manager.active is None and "Stopping the run" in said[0]
        with pytest.raises(StartError, match="closing"):
            manager.start(scope, env, Options(), build_review("skip"))
        return run_id

    run_id = asyncio.run(go())
    assert "closed" in RunResult.load(folder / run_id / "results.json").stopped and web.site.posts == []
