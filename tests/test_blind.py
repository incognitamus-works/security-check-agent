"""C5.4 SSRF and C5.7 XXE, confirmed through the callback server (B14), against mock sites.

The mock handler plays both roles: the target (the URL-fetch / XML sink) and our callback's
hit API (routed by path, ``/api/hits/<token>``). When the "server" is vulnerable it records a
hit for the token it was given, modelling the out-of-band fetch in-process. These checks are not
run against the live lab, because its containers are not egress-blocked (see PLAN.md, B4).
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError
from seccheck.checks.blind import BlindCallbackModule, url_fetch_sinks, xml_sinks
from seccheck.recon.sitemap import Endpoint, Form, FormField, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, Effect, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

CALLBACK = {"url": "http://api.shop.test", "api_url": "http://api.shop.test"}
APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
_TOKEN_IN = re.compile(r"/cb/([A-Za-z0-9_-]{16,64})")


def drive(ctx_factory, site, sm, check, *, approver=APPROVE):
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return site(request)

    async def go():
        ctx = ctx_factory(make_scope(callback=CALLBACK))
        async with make_http_client(ctx, inner=httpx.MockTransport(wrapped)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=sm, http=client, gate=HarmGate(ctx, approver),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev",
                                                          record_note=lambda *a, **k: "evn"),
                                 scratch={}, notes={},
                                 note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            return await BlindCallbackModule().run(check, rc), ctx, rc, seen

    return run(go())


def _record_hit_if_cb(recorded: dict, value: str | None, source: str = "10.0.0.9") -> None:
    if value and (m := _TOKEN_IN.search(value)):
        recorded.setdefault(m.group(1), []).append({"method": "GET", "source": source, "path": f"/cb/{m.group(1)}"})


def _hits_response(recorded: dict, path: str) -> httpx.Response:
    token = path.rsplit("/", 1)[-1]
    return httpx.Response(200, json={"token": token, "hits": recorded.get(token, [])})


# -- C5.4 SSRF --------------------------------------------------------------------------------


def ssrf_site(*, vulnerable: bool):
    recorded: dict[str, list] = {}

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith("/api/hits/"):
            return _hits_response(recorded, path)
        if path in ("/rest/import", "/rest/fetch"):
            value = request.url.params.get("url") or request.url.params.get("imageUrl")
            if value is None and request.content:
                try:
                    body = json.loads(request.content)
                    value = body.get("url") or body.get("imageUrl")
                except ValueError:
                    value = None
            if vulnerable:
                _record_hit_if_cb(recorded, value)
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    return handle


def ssrf_map(method: str = "POST") -> SiteMap:
    sm = site_map("https://shop.test", Feature.API, Feature.URL_FETCH)
    if method == "POST":
        sm.endpoints.append(Endpoint(method="POST", path="/rest/import", host="shop.test",
                                     body_params=["url"], api=True))  # fmt: skip
    else:
        sm.endpoints.append(Endpoint(method="GET", path="/rest/fetch", host="shop.test",
                                     query_params=["imageUrl"], api=True))  # fmt: skip
    return sm


def test_c5_4_flags_ssrf_via_post(ctx_factory):
    out, _, _, _ = drive(ctx_factory, ssrf_site(vulnerable=True), ssrf_map("POST"), "C5.4")
    assert len(out) == 1 and "SSRF" in out[0].title
    assert out[0].severity.value == "high" and "ssrf" in out[0].tags


def test_c5_4_flags_ssrf_via_get_without_approval(ctx_factory):
    # A GET URL-fetch sink is a read, so it needs no approval.
    out, _, _, _ = drive(ctx_factory, ssrf_site(vulnerable=True), ssrf_map("GET"), "C5.4", approver=NoApprover())
    assert len(out) == 1 and "ssrf" in out[0].tags


def test_c5_4_quiet_when_server_does_not_fetch(ctx_factory):
    out, _, rc, _ = drive(ctx_factory, ssrf_site(vulnerable=False), ssrf_map("POST"), "C5.4")
    assert out == [] and "callback" in rc.notes["C5.4"][0]


def test_c5_4_post_skipped_without_approval(ctx_factory):
    out, _, _, seen = drive(ctx_factory, ssrf_site(vulnerable=True), ssrf_map("POST"), "C5.4", approver=NoApprover())
    assert out == []
    assert not any(r.url.path == "/rest/import" for r in seen), "a POST SSRF probe is doubtful; nothing sent"


def test_c5_4_payload_points_only_at_our_callback(ctx_factory):
    _, _, _, seen = drive(ctx_factory, ssrf_site(vulnerable=True), ssrf_map("POST"), "C5.4")
    sent = []
    for r in seen:
        if r.url.path == "/rest/import" and r.content:
            sent.append(json.loads(r.content).get("url", ""))
    assert sent and all("api.shop.test/cb/" in u for u in sent), sent
    bad = ("169.254", "metadata", "localhost", "127.0.0.1", "internal", "file:")
    assert not any(b in u.lower() for u in sent for b in bad), sent


def test_c5_4_not_applicable_without_callback(ctx_factory):
    async def go():
        ctx = ctx_factory(make_scope())  # no callback configured
        async with make_http_client(ctx, inner=httpx.MockTransport(ssrf_site(vulnerable=True))) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=ssrf_map(), http=client,
                                 gate=HarmGate(ctx, APPROVE), evidence=SimpleNamespace(), scratch={}, notes={},
                                 note=lambda *a: None, partial=lambda *a: None)  # fmt: skip
            return await BlindCallbackModule().run("C5.4", rc)

    with pytest.raises(NotApplicableError, match="callback"):
        run(go())


def test_c5_4_not_applicable_without_url_sink(ctx_factory):
    with pytest.raises(NotApplicableError, match="URL-fetch"):
        drive(ctx_factory, ssrf_site(vulnerable=True), site_map("https://shop.test", Feature.API), "C5.4")


# -- C5.7 XXE ---------------------------------------------------------------------------------


def xxe_site(*, vulnerable: bool):
    recorded: dict[str, list] = {}

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith("/api/hits/"):
            return _hits_response(recorded, path)
        if path == "/soap":
            if vulnerable and request.content:  # a parser that resolves the entity fetches its SYSTEM url
                _record_hit_if_cb(recorded, request.content.decode("utf-8", "replace"))
            return httpx.Response(200, text="<ok/>")
        return httpx.Response(404)

    return handle


def xxe_map() -> SiteMap:
    sm = site_map("https://shop.test", Feature.API)
    sm.features[Feature.XML_INPUT.name] = ["posts XML"]
    sm.endpoints.append(Endpoint(method="POST", path="/soap", host="shop.test",
                                 content_types=["application/xml"], api=True))  # fmt: skip
    return sm


def test_c5_7_flags_xxe(ctx_factory):
    out, _, _, _ = drive(ctx_factory, xxe_site(vulnerable=True), xxe_map(), "C5.7")
    assert len(out) == 1 and "XXE" in out[0].title
    assert out[0].severity.value == "high" and {"xxe", "ssrf"} <= set(out[0].tags)


def test_c5_7_quiet_when_entities_not_resolved(ctx_factory):
    out, _, _, _ = drive(ctx_factory, xxe_site(vulnerable=False), xxe_map(), "C5.7")
    assert out == []


def test_c5_7_skipped_without_approval(ctx_factory):
    out, _, _, seen = drive(ctx_factory, xxe_site(vulnerable=True), xxe_map(), "C5.7", approver=NoApprover())
    assert out == [] and not any(r.url.path == "/soap" for r in seen)


def test_c5_7_not_applicable_without_xml_sink(ctx_factory):
    with pytest.raises(NotApplicableError, match="XML"):
        drive(ctx_factory, xxe_site(vulnerable=True), site_map("https://shop.test", Feature.API), "C5.7")


# -- safety -----------------------------------------------------------------------------------


def test_writes_go_through_the_gate(ctx_factory):
    _, ctx, _, seen = drive(ctx_factory, ssrf_site(vulnerable=True), ssrf_map("POST"), "C5.4")
    gated = [e for e in ctx.audit.events(ctx.run_id, kind="gate") if e.get("check_id") == "C5.4"]
    writes = [r for r in seen if r.method != "GET"]
    assert writes and gated, "the POST probe was both sent and gated"


def test_sink_finders_see_forms_and_xml(ctx_factory):
    sm = site_map("https://shop.test", Feature.API)
    sm.forms.append(Form(page="https://shop.test/p", action="https://shop.test/profile", method="POST",
                         fields=[FormField(name="avatarUrl", type="text")]))  # fmt: skip
    sm.forms.append(Form(page="https://shop.test/x", action="https://shop.test/upload-xml", method="POST",
                         enctype="text/xml", fields=[]))  # fmt: skip
    assert any(s.field == "avatarUrl" for s in url_fetch_sinks(SimpleNamespace(scope=make_scope(), sitemap=sm)))
    assert any(s.url.endswith("/upload-xml") for s in xml_sinks(SimpleNamespace(scope=make_scope(), sitemap=sm)))
