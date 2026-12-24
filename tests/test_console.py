"""The web console, part 1 (B19): the locked-down server, the run history and the dashboard."""

from __future__ import annotations

import asyncio
import re
import shutil
import sqlite3
import threading
from datetime import date

import httpx
import pytest

from seccheck.console import pages
from seccheck.console.history import History, State, site_id
from seccheck.console.server import serve
from seccheck.models.findings import Severity
from seccheck.models.run import RunResult
from tests.test_schedule import job  # noqa: F401  (fixture)

TARGET = "http://127.0.0.1:3000"


class Running:
    """A console in a thread of its own, and the headers a browser would send."""

    def __init__(self, runs, scopes):
        self.runs, self.scopes = runs, scopes
        self.link = ""
        self._up = threading.Event()
        self.thread = threading.Thread(target=lambda: asyncio.run(serve(runs, scopes, self._ready)), daemon=True)

    def _ready(self, link):
        self.link = link
        self._up.set()

    def __enter__(self):
        self.thread.start()
        assert self._up.wait(10)
        self.host = self.link.split("/")[2]
        self.port = int(self.host.rsplit(":", 1)[1])
        self.cookie_name = f"seccheck_console_{self.port}"
        self.cookie = ""
        return self

    def __exit__(self, *exc):
        if self.thread.is_alive():
            if not self.cookie:
                self.sign_in()
            self.quit()
        self.thread.join(10)
        assert not self.thread.is_alive()

    def ask(self, path, method="GET", *, cookie=None, host=None, headers=None, data=None):
        h = {"Host": host or self.host, **(headers or {})}
        cookie = self.cookie if cookie is None else cookie
        if cookie:
            h["Cookie"] = f"{self.cookie_name}={cookie}"
        with httpx.Client(trust_env=False) as c:
            return c.request(method, f"http://127.0.0.1:{self.port}{path}", headers=h, data=data)

    def sign_in(self):
        r = self.ask(self.link.split(self.host)[1])
        self.cookie = r.cookies[self.cookie_name]
        return r

    def token(self):
        return re.search(r'name="token" value="([^"]+)"', self.ask("/").text)[1]

    def quit(self, **kw):
        kw = {"headers": {"Origin": f"http://{self.host}"}, "data": {"token": self.token()}, **kw}
        return self.ask("/quit", "POST", **kw)


@pytest.fixture
def console(tmp_path):
    (tmp_path / "runs").mkdir(exist_ok=True)
    with Running(tmp_path / "runs", tmp_path) as c:
        yield c


# -- the server -----------------------------------------------------------------------------------


def test_listens_on_this_machine_only(tmp_path, monkeypatch):
    from seccheck.console import server

    bound, real = [], server.bind_sockets
    monkeypatch.setattr(server, "bind_sockets", lambda *a: (bound.append(a), real(*a))[1])
    with Running(tmp_path, tmp_path) as c:
        assert bound == [(0, "127.0.0.1")] and c.link.startswith("http://seccheck.localhost:")


def test_the_link_works_once(console):
    path = console.link.split(console.host)[1]
    assert console.ask("/open?key=wrong").status_code == 403
    assert console.ask("/open").status_code == 403
    r = console.sign_in()
    set_cookie = r.headers["set-cookie"].lower()
    assert r.status_code == 200 and "httponly" in set_cookie and "samesite=strict" in set_cookie and "domain" not in set_cookie
    assert console.ask("/").status_code == 200
    again = console.ask(path, cookie="")
    assert again.status_code == 403 and "set-cookie" not in again.headers


@pytest.mark.parametrize("path", ["/", "/site/0123456789ab", "/nothing"])
def test_every_page_needs_the_cookie(console, path):
    console.sign_in()
    for bad in ("", "wrong"):
        r = console.ask(path, headers={"Cookie": f"{console.cookie_name}={bad}"}, cookie="")
        assert r.status_code == 403 and "Not signed in" in r.text


def test_a_wrong_host_is_refused_even_with_the_cookie(console):
    console.sign_in()
    for host in ("evil.test", f"evil.test:{console.port}", f"127.0.0.1:{console.port}", f"localhost:{console.port}", "seccheck.localhost"):
        assert console.ask("/", host=host).status_code == 403
        assert console.ask("/style.css", host=host).status_code == 403
    assert console.ask("/").status_code == 200


def test_a_change_needs_our_origin_and_token(console):
    console.sign_in()
    ours, token = {"Origin": f"http://{console.host}"}, console.token()
    for headers, data in [
        ({}, {"token": token}),
        ({"Origin": "http://evil.test"}, {"token": token}),
        ({"Origin": "null"}, {"token": token}),
        (ours, {}),
        (ours, {"token": "wrong"}),
        (ours, {"token": ["wrong", token]}),
    ]:
        r = console.quit(headers=headers, data=data)
        assert r.status_code == 403, (headers, data)
    assert console.quit(cookie="wrong").status_code == 403
    assert console.ask("/quit").status_code == 405  # a link or an image can't do it
    assert console.ask("/").status_code == 200  # still running
    assert console.quit().status_code == 200
    console.thread.join(10)
    assert not console.thread.is_alive()


def test_headers_on_every_answer(console):
    console.sign_in()
    for r in (console.ask("/"), console.ask("/nothing"), console.ask("/", cookie="no"), console.ask("/style.css"),
              console.ask("/", "OPTIONS", headers={"Origin": "http://evil.test"})):  # fmt: skip
        csp = r.headers["content-security-policy"]
        assert "default-src 'none'" in csp and "script-src" not in csp and "frame-ancestors 'none'" in csp
        assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "same-origin"
        assert r.headers["x-content-type-options"] == "nosniff" and "server" not in r.headers
        assert not [h for h in r.headers if h.startswith("access-control-")]


# -- the dashboard --------------------------------------------------------------------------------


def _dash(runs, scopes, today=date(2026, 12, 24)):
    h = History(runs, scopes)
    sites, lost = h.sites()
    return pages.dashboard([(s, h.changes(s, s.last) if s.last else None) for s in sites], lost, "runs", today, "t"), sites, lost


def test_dashboard_matches_results(job, tmp_path):  # noqa: F811
    job("Alpha", "Beta")
    job("Alpha", "Gamma")
    html, [site], lost = _dash(job.runs, tmp_path)
    newest = RunResult.load(sorted(job.runs.glob("*/results.json"))[-1])
    assert [r.id for r in site.runs] == ["20270101-000002-aaaaaa", "20270101-000001-aaaaaa"] and not lost
    assert site.last.counts == {Severity.LOW: len(newest.findings)} and "2 low" in html
    assert "1 new, 1 gone" in html and "01 Jan 2099" in html

    # The same answer when the runs have to be compared here, as for runs of `seccheck run`; and nothing is written.
    for d in job.runs.iterdir():
        (d / "changes.json").unlink(missing_ok=True)
    before = {p: p.stat().st_mtime_ns for p in job.runs.rglob("*") if p.name in ("results.json", "changes.json", "sitemap.json")}
    assert "1 new, 1 gone" in _dash(job.runs, tmp_path)[0]
    assert before == {p: p.stat().st_mtime_ns for p in job.runs.rglob("*") if p.name in ("results.json", "changes.json", "sitemap.json")}


def test_bad_and_unfinished_runs_are_shown(job, tmp_path):  # noqa: F811
    job("Alpha")
    good = next(d for d in job.runs.iterdir() if (d / "results.json").exists())

    broken = job.runs / "20270102-000000-bbbbbb"
    shutil.copytree(good, broken)
    (broken / "results.json").write_text("{", encoding="utf-8")
    going = job.runs / "20270103-000000-cccccc"
    shutil.copytree(good, going)
    (going / "results.json").unlink()
    db = sqlite3.connect(going / "audit.sqlite")
    for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
        db.execute(f'DROP TRIGGER "{name}"')
    db.execute("DELETE FROM events WHERE kind = 'run_end'")
    db.commit()
    db.close()
    (job.runs / "20270104-000000-dddddd").mkdir()
    (job.runs / "notes").mkdir()

    html, [site], [lost] = _dash(job.runs, tmp_path)
    assert [r.state for r in site.runs] == [State.UNFINISHED, State.UNREADABLE, State.FINISHED]
    assert site.last.id == good.name and "2 later run(s) without results" in html
    assert lost.id == "20270104-000000-dddddd" and "Folders that can&#x27;t be read" in html.replace("can't", "can&#x27;t")


def test_a_site_whose_only_run_failed_is_listed(job, tmp_path):  # noqa: F811
    job("Alpha")
    for p in job.runs.glob("*/results.json"):
        p.unlink()
    html, [site], _ = _dash(job.runs, tmp_path)
    assert site.last is None and "ended without results" in html and "no full run finished" in html


def test_permission_warnings(job, tmp_path):  # noqa: F811
    job("Alpha")
    assert "ended 01 Jan 2099" in _dash(job.runs, tmp_path, date(2099, 1, 2))[0]
    assert "10 day(s) left" in _dash(job.runs, tmp_path, date(2098, 12, 22))[0]
    assert "no scope file" in _dash(job.runs, tmp_path / "none")[0]


def test_site_text_is_escaped(job, tmp_path):  # noqa: F811
    job("<script>alert(1)</script>")
    with Running(job.runs, tmp_path) as c:
        c.sign_in()
        assert f"/site/{site_id(TARGET)}" in c.ask("/").text
        r = c.ask(f"/site/{site_id(TARGET)}")
        assert r.status_code == 200 and "&lt;script&gt;" in r.text and "<script" not in r.text
        assert c.ask("/site/0123456789ab").status_code == 404
        assert c.ask("/site/..%2f..%2fscope").status_code == 404


def test_empty_folder(tmp_path):
    assert "No runs yet" in _dash(tmp_path / "none", tmp_path)[0]


@pytest.mark.browser
def test_in_a_real_browser(tmp_path):
    """Opening the link and closing the console: whether browsers send the cookie and Origin we insist on."""
    from playwright.sync_api import sync_playwright

    with Running(tmp_path, tmp_path) as c, sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.goto(c.link)
        page.wait_for_url(f"http://{c.host}/")
        assert "No runs yet" in page.inner_text("main") and page.evaluate("document.cookie") == ""
        page.click("text=Close console")
        page.wait_for_selector("text=You can close this tab")
        browser.close()
        c.thread.join(10)
        assert not c.thread.is_alive()
