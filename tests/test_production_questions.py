"""What a person is asked before it goes to a live site, and which addresses the checks leave alone (review of 2026-12-26)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from seccheck.checks.availability import AvailabilityModule, sample_urls
from seccheck.checks.base import RunContext
from seccheck.checks.blind import BlindCallbackModule, url_fetch_sinks
from seccheck.checks.data_exposure import DataExposureModule
from seccheck.checks.injection import InjectionModule, injectable_targets
from seccheck.checks.input_abuse import InputAbuseModule
from seccheck.evidence import EvidenceStore
from seccheck.recon.sitemap import Endpoint, Form, FormField, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, Harm, HarmGate, NoApprover, classify, make_http_client
from seccheck.safety.harm import names_an_action
from tests.conftest import make_scope
from tests.test_gate import intent

BASE = "https://shop.test"
CALLBACK = {"url": "http://cb.test:8899", "api_url": "http://127.0.0.1:8899"}


def endpoint(path: str, *params: str) -> Endpoint:
    return Endpoint(method="GET", host="shop.test", path=path, query_params=list(params), api=True, sources=["js"])


def site_map(*endpoints: Endpoint) -> SiteMap:
    from datetime import UTC, datetime

    return SiteMap(run_id="r", target=BASE, mode="http", started_at=datetime.now(UTC), endpoints=list(endpoints))


def drive(ctx_factory, module, cid, sm, approver, environment, **scope_kw):
    sent: list[str] = []

    def shop(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, json={"hits": []})

    async def go():
        ctx = ctx_factory(make_scope(environment=environment, **scope_kw))
        async with make_http_client(ctx, inner=httpx.MockTransport(shop)) as client:
            evidence = EvidenceStore.for_run(ctx, {})
            try:
                gate = HarmGate(ctx, approver)
                await module.run(cid, RunContext(ctx, {}, sm, client, gate, evidence))
                return gate
            finally:
                evidence.close()

    return sent, asyncio.run(go())


CASES = [
    (InjectionModule, "C5.1", "/search", "q", {}),
    (InjectionModule, "C5.2", "/search", "q", {}),
    (InjectionModule, "C5.3", "/search", "q", {}),
    (InjectionModule, "C5.5", "/search", "q", {}),
    (BlindCallbackModule, "C5.4", "/preview", "url", {"callback": CALLBACK}),
    (AvailabilityModule, "C6.1", "/search", "q", {}),
    (AvailabilityModule, "C6.2", "/products", "limit", {}),
]


@pytest.mark.parametrize("module, cid, path, param, scope_kw", CASES)
def test_nothing_attack_like_reaches_production_without_a_yes(ctx_factory, module, cid, path, param, scope_kw):
    sm = site_map(endpoint(path, param))
    sent, gate = drive(ctx_factory, module(), cid, sm, NoApprover(), "production", **scope_kw)
    assert sent == [] and [s.check_id for s in gate.skips] == [cid]


@pytest.mark.parametrize("module, cid, path, param, scope_kw", CASES)
def test_one_question_per_check_on_production_and_none_on_staging(ctx_factory, module, cid, path, param, scope_kw):
    sm = site_map(endpoint(path, param), endpoint(path + "2", param))
    yes = CallbackApprover(lambda req: ApprovalAnswer(True, "expert@test"))
    sent, _ = drive(ctx_factory, module(), cid, sm, yes, "production", **scope_kw)
    assert sent and len(yes.asked) == 1
    sent, gate = drive(ctx_factory, module(), cid, sm, NoApprover(), "staging", **scope_kw)
    assert sent and gate.skips == []


def test_an_intrusive_write_is_asked_about_on_production_only():
    kw = dict(own_test_data=True, reversible=True, intrusive=True)
    assert classify(intent("C2.1", **kw), make_scope(environment="production")).level is Harm.DOUBTFUL
    assert classify(intent("C2.1", **kw), make_scope()).level is Harm.SAFE


@pytest.mark.parametrize("url", ["/approve?id=3", "/cart/add?id=5", "/logout", "/user/changePassword", "/item?do=publish"])
def test_addresses_that_do_something_are_left_alone(ctx_factory, url):
    path, _, query = url.partition("?")
    sm = site_map(Endpoint(method="GET", host="shop.test", path=path, query_params=["id", "url"], api=True,
                           sources=["js"], examples=[BASE + url]))  # fmt: skip
    rc = RunContext(ctx_factory(make_scope()), {}, sm, None, None, None)
    assert names_an_action(BASE + url)
    assert injectable_targets(rc) == [] and DataExposureModule()._api_targets(rc) == []
    assert [s.label for s in sample_urls(rc, 10)] == ["GET /"]
    if not query:
        assert url_fetch_sinks(rc) == []


@pytest.mark.parametrize("path", ["/order-confirmation", "/payments", "/settings", "/address", "/updates", "/products/search"])
def test_ordinary_addresses_are_still_tested(path):
    assert not names_an_action(BASE + path)


def test_test_messages_never_go_into_account_or_checkout_forms(ctx_factory):
    def form(action: str, *fields: tuple[str, str], kinds: tuple[str, ...] = ()) -> Form:
        return Form(page=BASE + "/", action=BASE + action, method="POST", kinds=list(kinds),
                    fields=[FormField(name=n, type=t) for n, t in fields])  # fmt: skip

    sm = site_map()
    sm.forms += [
        form("/login", ("email", "email"), ("password", "password"), kinds=("login",)),
        form("/checkout/address", ("email", "email"), ("street", "text")),
        form("/contact", ("email", "email"), ("message", "textarea")),
    ]
    rc = RunContext(ctx_factory(make_scope()), {}, sm, None, None, None)
    module = InputAbuseModule()
    assert module._message_sink(rc)[0] == BASE + "/contact"
    assert module._settable_field(rc)[0] == BASE + "/contact"


@pytest.mark.browser
def test_page_websocket_messages_are_on_record_and_stop_with_the_run(ctx_factory):
    from seccheck.safety.proxy import ScopingProxy
    from seccheck.tools.browser import scoped_browser
    from tests.test_websockets import WsServer, _with_server

    async def go(port: int):
        ctx = ctx_factory(make_scope(f"http://127.0.0.1:{port}", allowed_hosts=["127.0.0.1"]))
        async with ScopingProxy(ctx) as proxy, scoped_browser(ctx, proxy) as browser:
            page = await browser.new_page()
            await page.evaluate("""url => new Promise(done => {
                window.got = []; window.ws = new WebSocket(url);
                ws.onmessage = m => { got.push(m.data); done(); };
                ws.onclose = () => { window.wsEnded = true; };
                ws.onopen = () => ws.send('one'); })""", f"ws://127.0.0.1:{port}/ws")
            ctx.kill.stop("test")
            await page.evaluate("ws.send('two')")
            await page.wait_for_function("window.wsEnded === true", timeout=10_000)
            return ctx, await page.evaluate("got")

    ctx, got = asyncio.run(_with_server(WsServer(reply="echo"), go))
    assert got == ["ok: one"]
    assert len(ctx.audit.events(ctx.run_id, kind="page_websocket")) == 1
