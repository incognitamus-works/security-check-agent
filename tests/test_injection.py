"""C5 injection checks (B14), against mock sites.

Each check is run against a weak site that must produce the finding and a
hardened one that must stay quiet, plus safety assertions: only GET requests go
out (no gate permit needed, nothing is written), the SQLi probe sends only a
quote (no UNION/boolean/time payload), and the XSS probe sends an inert marker.
A ``@pytest.mark.lab`` test checks Juice Shop's tokenless search endpoint.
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
)
from seccheck.recon.sitemap import Endpoint, Form, FormField, SiteMap
from seccheck.safety import HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map


def drive(ctx_factory, site, sm, check):
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return site(request)

    async def go():
        ctx = ctx_factory(make_scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(wrapped)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=sm, http=client,
                                 gate=HarmGate(ctx, NoApprover()),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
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
    assert all("'" in r.url.params.get("q", "") or r.url.params.get("q") is None for r in seen if "q" in r.url.params)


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
