"""The web console, part 3 (B19): the report in the page, the PDF, and a retest of a run."""

from __future__ import annotations

import re
import shutil
import threading

import pytest

from seccheck.checks.client_side import ClientSideModule
from seccheck.console import server
from seccheck.models.findings import VerificationStatus
from seccheck.models.retest import RetestStatus
from seccheck.models.run import RunResult
from tests.test_console import Running
from tests.test_console_runs import Web
from tests.test_retest import CSP, Shop


@pytest.fixture
def web(tmp_path, monkeypatch):
    """A console, and a shop on this machine that has been checked once (run 1)."""
    from seccheck.checks import base

    shop = Shop()
    threading.Thread(target=shop.serve_forever, daemon=True).start()
    monkeypatch.setattr(base, "installed_modules", lambda: [ClientSideModule()])
    made, real = [], server.RunManager
    monkeypatch.setattr(server, "RunManager", lambda d: (made.append(real(d)), made[-1])[1])

    def scope(name="shop.yaml", extra="", env="staging", until="2099-01-01"):
        (tmp_path / name).write_text(
            f"target: {shop.url}\nenvironment: {env}\nallowed_hosts: [127.0.0.1]\non_doubtful: skip\nconfig_review: skip\n"
            f"limits: {{rps: 50}}\nauthorization: {{owner: T, reference: t.pdf, valid_until: {until}}}\n{extra}", encoding="utf-8")  # fmt: skip

    scope()
    with Running(tmp_path / "runs", tmp_path) as c:
        c.sign_in()
        c.shop, c.scope, c.manager = shop, scope, made[0]
        w = Web(c)
        c.first = w.started()
        w.result(c.first)
        yield w
    shop.shutdown()


def retest(web, path, **data):
    html = web.c.ask(path + "/retest").text
    fields = {k: re.search(rf'name="{k}" value="(\w+)"', html)[1] for k in ("scope", "digest")}
    return web.post(path + "/retest", **{**fields, "max_pages": "5", **data})


# -- report ---------------------------------------------------------------------------------------


def test_report_in_a_locked_frame(web):
    page = web.c.ask(web.first + "/report")
    assert page.status_code == 200 and f'src="{web.first}/report.html" sandbox title=' in page.text
    csp = page.headers["content-security-policy"]
    assert "frame-src 'self'" in csp and "script-src" not in csp and "frame-ancestors 'none'" in csp

    r = web.c.ask(web.first + "/report.html")
    folder = web.c.runs / web.first.split("/")[-1]
    assert r.status_code == 200 and r.text == (folder / "report.html").read_text(encoding="utf-8") and CSP in r.text
    csp = r.headers["content-security-policy"]
    assert csp.endswith("; sandbox") and "default-src 'none'" in csp and "frame-ancestors 'self'" in csp and "script" not in csp
    assert r.headers["x-frame-options"] == "SAMEORIGIN" and r.headers["cache-control"] == "no-store"


def test_report_is_made_if_it_was_not_saved(web, monkeypatch):
    """Scrubbed with the credentials of the site's scope files, and nothing is written."""
    folder = web.c.runs / web.first.split("/")[-1]
    (folder / "report.html").unlink()
    text = (folder / "results.json").read_text(encoding="utf-8")
    (folder / "results.json").write_text(text.replace(CSP, "Shows <script>x</script> hunter2hunter2 to all"), encoding="utf-8")
    monkeypatch.setenv("SC_T_USER", "someone")
    monkeypatch.setenv("SC_T_PASS", "hunter2hunter2")
    web.scope("old.yaml", until="2020-01-01", extra="test_accounts: [{role: user, username_env: SC_T_USER, password_env: SC_T_PASS}]\n")
    before = sorted(p.name for p in folder.iterdir())
    r = web.c.ask(web.first + "/report.html")
    assert r.status_code == 200 and "to all" in r.text and "hunter2" not in r.text and "<script" not in r.text
    assert sorted(p.name for p in folder.iterdir()) == before


def test_pdf(web):
    folder = web.c.runs / web.first.split("/")[-1]
    assert web.c.ask(web.first + "/report.pdf").status_code == 404 and web.c.ask(web.first + "/pdf").status_code == 405
    r = web.post(web.first + "/pdf")
    assert r.status_code == 303 and (folder / "report.pdf").exists()
    r = web.c.ask(r.headers["location"])
    assert r.content.startswith(b"%PDF-") and r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].startswith("attachment;")
    stamp = (folder / "report.pdf").stat().st_mtime_ns
    assert web.post(web.first + "/pdf").status_code == 303 and (folder / "report.pdf").stat().st_mtime_ns == stamp


def test_pdf_failure_is_said(web, monkeypatch):
    from seccheck.console import reports
    from seccheck.report import PdfError

    def fail(*a, **kw):
        raise PdfError("could not write report.pdf: no Chromium")

    monkeypatch.setattr(reports, "write_report", fail)
    r = web.post(web.first + "/pdf")
    assert r.status_code == 500 and "no Chromium" in r.text and "<iframe" in r.text


# -- retest ---------------------------------------------------------------------------------------


def test_retest_says_fixed_and_links_both_runs(web):
    assert f'{web.first}/retest"' in web.c.ask(web.first).text and f'{web.first}/report"' in web.c.ask(web.first).text
    assert CSP in web.c.ask(web.first + "/retest").text
    web.shop.fixed.add("csp")
    r = retest(web, web.first)
    assert r.status_code == 303, r.text
    path = r.headers["location"]
    res = web.result(path)
    assert res.retest.of_run == web.first.split("/")[-1]
    fixed = [i.finding.title for i in res.retest.by_status(RetestStatus.FIXED)]
    assert fixed == [CSP, "Page can be framed by other sites (clickjacking)"]  # the shop's new header cures both
    html = web.c.ask(path).text
    n = len(res.retest.by_status(RetestStatus.STILL_PRESENT))
    assert f"2 fixed, {n} still there, 0 could not be retested, 0 new" in html and f'href="{web.first}"' in html
    assert "not part of this retest" in html and "turned off" not in html
    assert "Security retest report" in web.c.ask(path + "/report.html").text
    site = re.search(r'href="(/site/\w+)"', web.c.ask("/").text)[1]
    assert "1 retest(s) since" in web.c.ask("/").text and f"2 fixed, {n} still there" in web.c.ask(site).text


def test_site_down_judges_nothing_and_says_so(web):
    page = web.c.ask(web.first + "/retest").text
    web.shop.down = True
    fields = {k: re.search(rf'name="{k}" value="(\w+)"', page)[1] for k in ("scope", "digest")}
    path = web.post(web.first + "/retest", max_pages="5", **fields).headers["location"]
    html = web.until(path, 'data-over="yes"')
    assert "nothing was retested" in html and "Read the report" not in html and "fixed" not in html
    assert web.c.ask(path + "/report").status_code == 404 and web.c.ask(path + "/retest").status_code == 404


def test_retest_needs_a_usable_scope_for_the_same_site(web):
    page = web.c.ask(web.first + "/retest").text
    digest = re.search(r'name="digest" value="(\w+)"', page)[1]
    before = len(list(web.c.runs.glob("*/audit.sqlite")))

    (web.scopes / "other.yaml").write_text(
        (web.scopes / "shop.yaml").read_text(encoding="utf-8").replace(web.shop.url, "http://127.0.0.1:1"), encoding="utf-8")
    from seccheck.console.runs import ScopeFiles, scope_digest

    files = ScopeFiles(web.scopes, None)
    other = next(k for k, p in files.all().items() if p.name == "other.yaml")
    r = web.post(web.first + "/retest", scope=other, digest=scope_digest(files.load(web.scopes / "other.yaml")[0]), max_pages="5")
    assert r.status_code == 409 and "tested" in r.text  # another site's permission doesn't count

    web.scope("live.yaml", env="production")  # two files about this site: the person chooses
    assert "Which one applies?" in web.c.ask(web.first + "/retest").text
    live = next(k for k, p in files.all().items() if p.name == "live.yaml")
    html = web.c.ask(f"{web.first}/retest?scope={live}").text
    assert "real customers" in html
    r = web.post(web.first + "/retest", scope=live, digest=re.search(r'name="digest" value="(\w+)"', html)[1], max_pages="5")
    assert r.status_code == 409 and "host name" in r.text

    (web.scopes / "live.yaml").unlink()
    web.scope(until="2020-01-01")
    html = web.c.ask(web.first + "/retest").text
    assert "expired" in html and "Start the retest" not in html
    assert web.post(web.first + "/retest", scope=other, digest=digest, max_pages="5").status_code == 409
    (web.scopes / "shop.yaml").unlink()
    assert "no scope file for this site" in web.c.ask(web.first + "/retest").text
    assert len(list(web.c.runs.glob("*/audit.sqlite"))) == before


def test_new_routes_keep_the_rules(web):
    for p in ("/report", "/report.html", "/report.pdf", "/retest"):
        assert web.c.ask(web.first + p, cookie="wrong").status_code == 403
        assert web.c.ask(web.first + p, host="evil.test").status_code == 403
        assert web.c.ask("/run/20200101-000000-aaaaaa" + p).status_code == 404
    for p in ("/pdf", "/retest"):
        assert web.c.ask(web.first + p, "POST", headers={"Origin": "http://evil.test"}, data={"token": web.c.token()}).status_code == 403
    assert not list(web.c.runs.glob("*/report.pdf"))


def test_nothing_to_retest(web):
    folder = web.c.runs / "20200101-000000-aaaaaa"
    shutil.copytree(web.c.runs / web.first.split("/")[-1], folder)
    res = RunResult.load(folder / "results.json")
    gone = [f.model_copy(update={"status": VerificationStatus.NOT_REPRODUCED}) for f in res.findings]
    res.model_copy(update={"findings": gone}).save(folder / "results.json")
    assert "nothing to retest" in web.c.ask(f"/run/{folder.name}/retest").text
    assert "/retest" not in web.c.ask(f"/run/{folder.name}/report").text


@pytest.mark.browser
def test_report_and_pdf_in_a_real_browser(web):
    """The frame loads with the cookie, its links work, its scripts don't, and the PDF arrives as a download."""
    from playwright.sync_api import sync_playwright

    folder = web.c.runs / web.first.split("/")[-1]
    saved = (folder / "report.html").read_text(encoding="utf-8")
    (folder / "report.html").write_text(saved.replace("</main>", "<script>document.title='ran'</script><b id=ran></b></main>"), encoding="utf-8")
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(accept_downloads=True)
        context.add_cookies([{"name": web.c.cookie_name, "value": web.c.cookie, "url": f"http://{web.c.host}/"}])
        page = context.new_page()
        page.goto(f"http://{web.c.host}{web.first}/report")
        frame = page.frame_locator("iframe")
        frame.locator("h1").wait_for()
        assert "Security check report" in frame.locator("h1").inner_text()
        inner = page.frames[1]
        assert inner.title() != "ran"
        frame.locator("table a").first.click()
        page.wait_for_timeout(200)
        assert "#F" in page.frames[1].url and page.url.endswith("/report")
        with page.expect_download() as got:
            page.click("text=Download as PDF")
        assert got.value.suggested_filename.startswith("seccheck-") and got.value.path().read_bytes().startswith(b"%PDF-")
        page.click("text=Report without this frame")
        page.wait_for_selector("text=Security check report")
        assert page.title() != "ran"
        browser.close()
