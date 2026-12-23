"""C5 injection checks (B14), against mock sites.

Each check is run against a weak site that must produce the finding and a
hardened one that must stay quiet, plus safety assertions: only GET requests go
out (no gate permit needed, nothing is written), the SQLi probe sends only a
quote (no UNION/boolean/time payload), and the XSS probe sends an inert marker.
``@pytest.mark.lab`` tests check Juice Shop's tokenless search endpoint, and DVWA against its
list of known issues.
"""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError
from seccheck.checks.injection import (
    CMD_PAYLOADS,
    SQL_ERRORS,
    SSTI_PAYLOADS,
    _EVAL_EXPR,
    _EVAL_PRODUCT,
    InjectionModule,
    injectable_targets,
    post_form_targets,
)
from seccheck.recon.sitemap import Endpoint, Form, FormField, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map


def drive(ctx_factory, site, sm, check, *, approver=None, env=None, scope_kw=None):
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return site(request)

    async def go():
        ctx = ctx_factory(make_scope(**(scope_kw or {})))
        async with make_http_client(ctx, inner=httpx.MockTransport(wrapped)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env=env or {}, sitemap=sm, http=client,
                                 gate=HarmGate(ctx, approver or NoApprover()),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            return await InjectionModule().run(check, rc), ctx, rc, seen

    return run(go())


def search_map(target: str = "https://shop.test") -> SiteMap:
    sm = site_map(target, Feature.API, Feature.SEARCH)
    sm.endpoints.append(Endpoint(method="GET", path="/rest/products/search", host="shop.test",
                                 query_params=["q"], api=True, examples=[target + "/rest/products/search?q=apple"]))  # fmt: skip
    return sm


def form_map(target: str = "https://shop.test") -> SiteMap:
    sm = site_map(target, Feature.FORMS)
    sm.forms.append(Form(page=target + "/search", action=target + "/search", method="GET",
                         fields=[FormField(name="name", type="text")]))  # fmt: skip
    return sm


# -- C5.1 SQL injection -----------------------------------------------------------------------


def sql_shop(*, vulnerable: bool):
    def handle(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        if vulnerable and "'" in q:
            return httpx.Response(500, text="SQLITE_ERROR: unrecognized token near \"'\": syntax error")
        return httpx.Response(200, json={"status": "success", "data": []})

    return handle


def test_c5_1_flags_sql_error(ctx_factory):
    out, _, _, seen = drive(ctx_factory, sql_shop(vulnerable=True), search_map(), "C5.1")
    assert len(out) == 1 and out[0].title.startswith("Database error from a quote")
    assert out[0].severity.value == "critical" and {"sqli", "param:q"} <= set(out[0].tags)
    assert all(r.method == "GET" for r in seen), "C5.1 probes with GET only; nothing is written"
    # Besides the quote probes: one harmless value, to see that the error isn't always on the page.
    assert {v for r in seen if "'" not in (v := r.url.params.get("q", "1"))} <= {"1", "apple"}


def test_c5_1_quiet_when_errors_are_handled(ctx_factory):
    out, _, rc, _ = drive(ctx_factory, sql_shop(vulnerable=False), search_map(), "C5.1")
    assert out == [] and "probed" in rc.notes["C5.1"][0]


def test_c5_1_payloads_are_detection_only(ctx_factory):
    _, _, _, seen = drive(ctx_factory, sql_shop(vulnerable=True), search_map(), "C5.1")
    sent = [r.url.params.get("q", "") for r in seen]
    banned = ("union", "select", "drop", "sleep", "benchmark", "waitfor", "or 1=1", "--;")
    assert not any(b in v.lower() for v in sent for b in banned), sent


# -- C5.2 reflected XSS -----------------------------------------------------------------------


def xss_shop(*, encode: bool):
    def handle(request: httpx.Request) -> httpx.Response:
        term = request.url.params.get("q") or request.url.params.get("name") or ""
        shown = term.replace("<", "&lt;").replace(">", "&gt;") if encode else term
        return httpx.Response(200, text=f"<html><body>Results for {shown}</body></html>",
                              headers={"content-type": "text/html; charset=utf-8"})

    return handle


def test_c5_2_flags_unencoded_reflection(ctx_factory):
    out, _, _, seen = drive(ctx_factory, xss_shop(encode=False), search_map(), "C5.2")
    assert len(out) == 1 and "reflected XSS" in out[0].title
    assert out[0].severity.value == "high" and {"xss", "reflected_xss"} <= set(out[0].tags)
    assert all(r.method == "GET" for r in seen)


def test_c5_2_quiet_when_output_encoded(ctx_factory):
    out, _, _, _ = drive(ctx_factory, xss_shop(encode=True), search_map(), "C5.2")
    assert out == []


def test_c5_2_quiet_on_non_html_response(ctx_factory):
    def json_echo(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"q": request.url.params.get("q", "")})  # reflected, but not HTML

    out, _, _, _ = drive(ctx_factory, json_echo, search_map(), "C5.2")
    assert out == [], "a marker reflected into JSON is not XSS"


def test_c5_2_marker_runs_no_script(ctx_factory):
    _, _, _, seen = drive(ctx_factory, xss_shop(encode=False), search_map(), "C5.2")
    sent = [r.url.params.get("q", "") for r in seen]
    assert sent and all("script" not in v.lower() and "onerror" not in v.lower() and "onload" not in v.lower()
                        for v in sent), sent


# -- C5.3 command injection / SSTI ------------------------------------------------------------


def eval_shop(evaluates: set[str]):
    """Returns the arithmetic product (expression gone) for payloads it 'evaluates'; echoes the rest."""
    def handle(request: httpx.Request) -> httpx.Response:
        val = request.url.params.get("q", "")
        shown = _EVAL_PRODUCT if val in evaluates else val
        return httpx.Response(200, text=f"<html><body>{shown}</body></html>",
                              headers={"content-type": "text/html"})  # fmt: skip

    return handle


def test_c5_3_flags_ssti(ctx_factory):
    out, _, _, _ = drive(ctx_factory, eval_shop(set(SSTI_PAYLOADS)), search_map(), "C5.3")
    assert len(out) == 1 and "server-side template injection" in out[0].title
    assert out[0].severity.value == "critical" and {"ssti", "command_injection"} <= set(out[0].tags)


def test_c5_3_flags_command_injection(ctx_factory):
    out, _, _, _ = drive(ctx_factory, eval_shop(set(CMD_PAYLOADS)), search_map(), "C5.3")
    assert len(out) == 1 and "command injection" in out[0].title
    assert out[0].severity.value == "critical" and "command_injection" in out[0].tags


def test_c5_3_quiet_when_expression_is_only_echoed(ctx_factory):
    out, _, _, _ = drive(ctx_factory, eval_shop(set()), search_map(), "C5.3")
    assert out == [], "reflecting the expression (product absent) is not evaluation"


def test_c5_3_payloads_are_arithmetic_only(ctx_factory):
    _, _, _, seen = drive(ctx_factory, eval_shop(set()), search_map(), "C5.3")
    sent = [r.url.params.get("q", "") for r in seen]
    assert sent and all(_EVAL_EXPR in v for v in sent), sent  # every payload is the arithmetic, nothing else
    banned = ("cat ", "/etc/", "curl", "wget", "rm ", "nc ", "http://", "passwd")
    assert not any(b in v.lower() for v in sent for b in banned), sent


# -- C5.5 path traversal ----------------------------------------------------------------------


def file_shop(*, vulnerable: bool):
    def handle(request: httpx.Request) -> httpx.Response:
        val = request.url.params.get("q", "")
        if vulnerable and "etc/passwd" in val:
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin\n")
        return httpx.Response(200, text="file not found")

    return handle


def test_c5_5_flags_traversal(ctx_factory):
    out, _, _, _ = drive(ctx_factory, file_shop(vulnerable=True), search_map(), "C5.5")
    assert len(out) == 1 and "path traversal" in out[0].title
    assert out[0].severity.value == "high" and {"path_traversal", "lfi"} <= set(out[0].tags)


def test_c5_5_quiet_when_path_is_confined(ctx_factory):
    out, _, _, _ = drive(ctx_factory, file_shop(vulnerable=False), search_map(), "C5.5")
    assert out == []


# -- targets and applicability ----------------------------------------------------------------


def test_targets_from_endpoints_and_get_forms(ctx_factory):
    sm = form_map()
    sm.endpoints.append(Endpoint(method="GET", path="/rest/products/search", host="shop.test",
                                 query_params=["q"], api=True))  # fmt: skip
    _, _, _, _ = drive(ctx_factory, xss_shop(encode=True), sm, "C5.2")  # runs without error over both targets
    targets = injectable_targets(SimpleNamespace(scope=make_scope(), sitemap=sm))
    assert {t.source for t in targets} == {"endpoint", "form"}
    assert any("name" in t.params for t in targets) and any("q" in t.params for t in targets)


def test_destructive_and_post_targets_are_skipped(ctx_factory):
    sm = site_map("https://shop.test", Feature.API, Feature.FORMS)
    sm.endpoints.append(Endpoint(method="GET", path="/account/delete", host="shop.test", query_params=["id"], api=True))
    sm.forms.append(Form(page="https://shop.test/c", action="https://shop.test/comment", method="POST",
                         fields=[FormField(name="body", type="text")]))  # fmt: skip
    targets = injectable_targets(SimpleNamespace(scope=make_scope(), sitemap=sm))
    assert targets == [], "a destructive-looking GET and a POST form are both left out"


def test_not_applicable_without_injectable_params(ctx_factory):
    with pytest.raises(NotApplicableError, match="injectable"):
        drive(ctx_factory, sql_shop(vulnerable=True), site_map("https://shop.test", Feature.LOGIN), "C5.1")


def test_sql_error_signatures_cover_common_engines():
    for text in ("You have an error in your SQL syntax", "ORA-00933: SQL command not properly ended",
                 "SQLITE_ERROR", "PostgreSQL query failed: ERROR", "Unclosed quotation mark after the character"):
        assert SQL_ERRORS.search(text), text


# -- forms as a browser sends them, linked pages, POST forms, logged-in probing ------------------

SHOP = "https://shop.test"


def tool_site(form: str, answer):
    """A page at /tool/ showing ``form``; ``answer(params)`` replies once the form's button is sent."""
    def handle(request: httpx.Request) -> httpx.Response:
        sent = httpx.QueryParams(request.content.decode()) if request.method == "POST" else request.url.params
        text = answer(sent) if "Submit" in sent else form
        return httpx.Response(200, text=text, headers={"content-type": "text/html"})

    return handle


def tool_map(method: str, *fields: tuple[str, str]) -> SiteMap:
    sm = site_map(SHOP, Feature.FORMS)
    sm.forms.append(Form(page=SHOP + "/tool/", action=SHOP + "/tool/", method=method,
                         fields=[FormField(name=n, type=t) for n, t in fields]))  # fmt: skip
    return sm


def test_get_form_is_sent_with_its_button_and_hidden_fields(ctx_factory):
    form = """<form action="#" method="GET"><input name="id"><input type="hidden" name="lang" value="en">
              <input type="submit" name="Submit" value="Submit"></form>"""
    site = tool_site(form, lambda p: "You have an error in your SQL syntax" if "'" in p["id"] and p["lang"] == "en" else "ok")
    out, _, _, seen = drive(ctx_factory, site, tool_map("GET", ("id", "text"), ("lang", "hidden")), "C5.1")
    assert len(out) == 1 and "param:id" in out[0].tags
    assert "Submit" in out[0].reproduction[0] and "en" not in out[0].reproduction[0].split("fields:")[1]
    assert all(r.method == "GET" for r in seen)


@pytest.mark.parametrize("button", ['name="Change" value="Change"', 'name="go" value="Save settings"', 'name="btnUpdate"'])
def test_get_form_that_changes_something_is_never_submitted(ctx_factory, button):
    form = f'<form method="GET"><input name="nick"><input type="submit" {button}></form>'
    out, _, rc, seen = drive(ctx_factory, tool_site(form, lambda p: ""), tool_map("GET", ("nick", "text")), "C5.1")
    assert out == [] and [r.url.raw_path for r in seen] == [b"/tool/"]
    assert any("left out the form" in n for n in rc.notes["C5.1"])


def test_get_form_with_a_password_is_not_a_target():
    """DVWA's CSRF page changes the password over GET. Its endpoint copy must not be probed either."""
    sm = tool_map("GET", ("password_new", "password"), ("password_conf", "password"), ("hint", "text"))
    sm.endpoints.append(Endpoint(method="GET", path="/tool", host="shop.test",
                                 query_params=["password_new", "password_conf", "hint"]))  # fmt: skip
    assert injectable_targets(SimpleNamespace(scope=make_scope(), sitemap=sm)) == []


def test_pages_linked_with_a_query_are_targets(ctx_factory):
    sm = site_map(SHOP, Feature.FORMS)
    for q in ("view?page=a.php", "view?page=b.php", "cart?remove=1", "plain"):
        sm.pages.append(Page(url=f"{SHOP}/{q}", status=200))
    sm.pages.append(Page(url="https://elsewhere.test/x?id=1", status=200))
    targets = injectable_targets(SimpleNamespace(scope=make_scope(), sitemap=sm))
    assert [(t.url, t.params, t.source) for t in targets] == [(SHOP + "/view?page=a.php", ("page",), "page")]

    def site(request):
        hit = "etc/passwd" in request.url.params.get("page", "")
        return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash" if hit else "hello")

    out, _, _, _ = drive(ctx_factory, site, sm, "C5.5")
    assert len(out) == 1 and "param:page" in out[0].tags


@pytest.mark.parametrize("check, text", [("C5.1", "Help: 'You have an error in your SQL syntax' means ..."),
                                         ("C5.5", "Example passwd line: root:x:0:0:root:/root:/bin/sh")])  # fmt: skip
def test_text_that_is_always_on_the_page_is_not_a_finding(ctx_factory, check, text):
    out, _, _, _ = drive(ctx_factory, lambda r: httpx.Response(200, text=text), search_map(), check)
    assert out == []


PING_FORM = '<form action="#" method="post"><input name="ip"><input type="submit" name="Submit" value="Submit"></form>'


def ping_site():
    return tool_site(PING_FORM, lambda p: _EVAL_PRODUCT if p["ip"] == CMD_PAYLOADS[0] else "ping: bad address")


def test_c5_3_post_form_goes_through_the_gate(ctx_factory):
    approver = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
    out, _, _, seen = drive(ctx_factory, ping_site(), tool_map("POST", ("ip", "text")), "C5.3", approver=approver)
    assert len(out) == 1 and {"command_injection", "param:ip", "method:POST"} <= set(out[0].tags)
    assert out[0].reproduction[0].startswith("POST ")
    assert len(approver.asked) == 1 and approver.asked[0].intent.repeat == len(SSTI_PAYLOADS) + len(CMD_PAYLOADS)


def test_c5_3_post_form_is_not_sent_without_approval(ctx_factory):
    out, _, _, seen = drive(ctx_factory, ping_site(), tool_map("POST", ("ip", "text")), "C5.3")
    assert out == [] and all(r.method == "GET" for r in seen)


def test_c5_3_post_form_is_never_sent_on_production(ctx_factory):
    approver = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
    _, _, _, seen = drive(ctx_factory, ping_site(), tool_map("POST", ("ip", "text")), "C5.3", approver=approver,
                          scope_kw={"environment": "production"})  # fmt: skip
    assert approver.asked == [] and all(r.method == "GET" for r in seen)


@pytest.mark.parametrize("check", ["C5.1", "C5.2", "C5.5"])
def test_other_checks_do_not_use_post_forms(ctx_factory, check):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, ping_site(), tool_map("POST", ("ip", "text")), check)


@pytest.mark.parametrize("name, kind", [("comment", "text"), ("mail", "email"), ("pw", "password"), ("doc", "file")])
def test_post_forms_that_publish_log_in_or_upload_are_left_out(name, kind):
    sm = tool_map("POST", ("ip", "text"), (name, kind))
    assert post_form_targets(SimpleNamespace(scope=make_scope(), sitemap=sm)) == []


def test_probes_run_logged_in_when_recon_could_log_in(ctx_factory):
    def site(request):
        if request.method == "POST":
            return httpx.Response(200, json={"token": "tok-1"})
        if request.headers.get("authorization") != "Bearer tok-1":
            return httpx.Response(401)
        return sql_shop(vulnerable=True)(request)

    sm = search_map()
    account = {"role": "user", "username_env": "U1", "password_env": "P1"}
    kw = dict(env={"U1": "a@shop.test", "P1": "pw-123456"}, scope_kw={"test_accounts": [account]})
    assert drive(ctx_factory, site, sm, "C5.1", **kw)[0] == []  # recon never logged in: stay logged out
    sm.logged_in = True
    assert len(drive(ctx_factory, site, sm, "C5.1", **kw)[0]) == 1


# -- against the running lab ------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_search_injection(ctx_factory):
    """Juice Shop's GET /rest/products/search?q= is SQL-injectable and needs no CSRF token, so C5.1
    finds it. Its response is JSON (the search UI renders client-side), so the server-reflection
    C5.2 probe correctly stays quiet; Juice Shop's XSS is DOM-based, not server-reflected."""
    from datetime import UTC, datetime

    from seccheck.checks.base import ModuleRegistry
    from seccheck.models.scope import load_scope
    from seccheck.orchestrator import Orchestrator
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    ctx = ctx_factory(load_scope(LAB / "scope.juiceshop.yaml"), resolver=None)
    sm = SiteMap(target="http://127.0.0.1:3000", run_id="r", started_at=datetime.now(UTC), mode="http",
                 features={Feature.API.name: ["x"], Feature.SEARCH.name: ["x"]},
                 endpoints=[Endpoint(method="GET", path="/rest/products/search", host="127.0.0.1:3000",
                                     query_params=["q"], api=True,
                                     examples=["http://127.0.0.1:3000/rest/products/search?q=apple"])])  # fmt: skip
    orch = Orchestrator(ctx, registry=ModuleRegistry([InjectionModule()]), env={})
    res = run(orch.run(sm))
    assert any(f.check_id == "C5.1" for f in res.findings), res.outcome("C5.1").reason
    assert res.outcome("C5.2").status.value == "ran" and not any(f.check_id == "C5.2" for f in res.findings)
    # C5.3 and C5.5 ran against the search parameter and (correctly) found nothing there: no false positives.
    for cid in ("C5.3", "C5.5"):
        assert res.outcome(cid).status.value == "ran" and not any(f.check_id == cid for f in res.findings)
    # Every request the module sent was a GET (nothing written, no gate permit needed).
    reqs = ctx.audit.events(ctx.run_id, kind="request")
    assert reqs and all(e["method"] == "GET" for e in reqs), [e["method"] for e in reqs]


@pytest.mark.lab
def test_dvwa_known_issues(ctx_factory):
    """B14's "done when": results on DVWA (level "low") match its known issues.

    Known and left out on purpose: blind SQL injection (needs boolean or time-based payloads), stored
    XSS (would show to real users), DOM XSS (never reaches the server) and the brute-force page's SQL
    injection (a GET form with a password field).
    """
    from seccheck.checks.base import ModuleRegistry
    from seccheck.checks.input_abuse import InputAbuseModule
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope
    from seccheck.orchestrator import run_orchestrator
    from seccheck.recon.crawler import ReconLimits
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    # Only the ping form and the upload are approved; anything else doubtful is declined.
    approver = CallbackApprover(lambda r: ApprovalAnswer(r.intent.check_id in ("C5.3", "C5.6"), "lab test"))
    ctx = ctx_factory(load_scope(LAB / "scope.dvwa.yaml"), resolver=None)
    res = run(run_orchestrator(ctx, registry=ModuleRegistry([InjectionModule(), InputAbuseModule()]),
                               env=load_env_file(LAB / ".env.lab"), approver=approver, browser=False,
                               limits=ReconLimits(max_pages=60)))  # fmt: skip
    assert res.recon.logged_in
    found = {(f.check_id, httpx.URL(f.url).path.rstrip("/").rsplit("/", 1)[-1], f.status.value)
             for f in res.findings if f.check_id.startswith("C5.")}  # fmt: skip
    assert found == {
        ("C5.1", "sqli", "confirmed"),
        ("C5.2", "xss_r", "confirmed"),
        ("C5.3", "exec", "confirmed"),
        ("C5.5", "fi", "confirmed"),
        ("C5.6", "upload", "confirmed"),
    }, [(f.check_id, f.title, f.status) for f in res.findings]
    sent = ctx.audit.events(ctx.run_id, kind="request")
    posted = {(e["check_id"], httpx.URL(e["target"]).path) for e in sent if e["method"] == "POST"}
    assert {p for p in posted if p[1] != "/login.php"} == {
        ("C5.3", "/vulnerabilities/exec/"), ("C5.3", "/vulnerabilities/csp/"), ("C5.6", "/vulnerabilities/upload/"),
    }  # fmt: skip
    # The change-password form was never submitted: the account still logs in with its old password.
    assert not [e["target"] for e in sent if "/csrf" in e["target"] and "?" in e["target"]]
