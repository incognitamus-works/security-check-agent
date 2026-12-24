"""C7.7 web cache checks (B17c part 3), against a mock shop with a shared cache in front.

The cache is a real little cache, so the safety tests can look inside it: no address a visitor might ask for
may ever hold a private or altered page.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from seccheck.checks.base import ModuleRegistry
from seccheck.checks.cache import CacheModule
from seccheck.models.findings import OutcomeStatus, VerificationStatus
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, NoApprover
from tests.conftest import make_scope
from tests.test_orchestrator import run

EMAIL = "alice@shop.test"
ENV = {"SC_U1": EMAIL, "SC_P1": "pw-alice-1"}
ACCOUNTS = [{"role": "user", "username_env": "SC_U1", "password_env": "SC_P1"}]
APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))


class CachedShop:
    def __init__(self, *, weak: bool, query_in_key: bool = True, cache: bool = True):
        self.weak, self.query_in_key, self.cache = weak, query_in_key, cache
        self.store: dict[str, httpx.Response] = {}
        self.odd_hosts = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.odd_hosts += "x-forwarded-host" in request.headers
        path = request.url.path
        key = path + ("?" + request.url.query.decode() if self.query_in_key else "")
        if key in self.store:
            old = self.store[key]
            return httpx.Response(200, html=old.text, headers={"x-cache": "HIT"})
        r = self.app(request, path)
        if self.cache and request.method == "GET" and r.status_code == 200 and (path == "/" or path.endswith(".css")):
            self.store[key] = r
            r.headers["x-cache"] = "MISS"
        return r

    def app(self, request: httpx.Request, path: str) -> httpx.Response:
        if path == "/rest/user/login":
            ok = json.loads(request.content).get("password") == ENV["SC_P1"]
            return httpx.Response(200, json={"token": "tok-alice"}) if ok else httpx.Response(401, json={})
        if path == "/":
            host = request.headers.get("x-forwarded-host", "shop.test") if self.weak else "shop.test"
            return httpx.Response(200, html=f'<script src="https://{host}/app.js"></script>')
        if path == "/account" or self.weak and path.startswith("/account/"):
            if request.headers.get("authorization") != "Bearer tok-alice":
                return httpx.Response(401, html="log in")
            cc = "public, max-age=600" if self.weak else "private, no-store"
            return httpx.Response(200, html=f"<p>{EMAIL}</p>", headers={"cache-control": cc})
        return httpx.Response(404, html="not found")


def go(ctx_factory, shop, *, approver=APPROVE, accounts=ACCOUNTS, **scope_kw):
    scope = make_scope(test_accounts=accounts, checks={"enable": ["C7.7"]}, **scope_kw)
    sm = SiteMap(target="https://shop.test", run_id="r", started_at=datetime.now(UTC),
                 pages=[Page(url="https://shop.test/", status=200), Page(url="https://shop.test/account", status=401)],
                 endpoints=[Endpoint(method="POST", path="/rest/user/login", host="shop.test", api=True)])  # fmt: skip
    orch = Orchestrator(ctx_factory(scope), registry=ModuleRegistry([CacheModule()]), env=ENV, approver=approver,
                        transport=httpx.MockTransport(shop))  # fmt: skip
    return run(orch.run(sm))


def tags(res) -> set[str]:
    return {t for f in res.findings for t in f.tags}


def test_weak_site(ctx_factory):
    res = go(ctx_factory, CachedShop(weak=True))
    assert tags(res) == {"cache_headers", "cache_deception", "cache_poisoning"}
    (h,) = [f for f in res.findings if "cache_headers" in f.tags]
    assert h.status is VerificationStatus.CONFIRMED


def test_hardened_site(ctx_factory):
    res = go(ctx_factory, CachedShop(weak=False))
    o = res.outcome("C7.7")
    assert res.findings == [] and o.status is OutcomeStatus.RAN
    assert "does not change the page" in str(o) and "not assessed" not in str(o)


@pytest.mark.parametrize("query_in_key", [True, False])
def test_no_address_a_visitor_uses_is_touched(ctx_factory, query_in_key):
    shop = CachedShop(weak=True, query_in_key=query_in_key)
    go(ctx_factory, shop)
    for key, r in shop.store.items():
        if "seccheck" not in key:
            assert ".invalid" not in r.text and EMAIL not in r.text, key


def test_no_altered_request_when_the_cache_ignores_the_query(ctx_factory):
    shop = CachedShop(weak=True, query_in_key=False)
    res = go(ctx_factory, shop)
    assert shop.odd_hosts == 0 and "poisoning was not assessed" in str(res.outcome("C7.7"))


def test_no_altered_request_without_a_cache(ctx_factory):
    shop = CachedShop(weak=True, cache=False)
    assert tags(go(ctx_factory, shop)) == {"cache_headers"}
    assert shop.odd_hosts == 0


def test_no_altered_request_on_production(ctx_factory):
    shop = CachedShop(weak=True)
    assert "cache_poisoning" not in tags(go(ctx_factory, shop, environment="production"))
    assert shop.odd_hosts == 0


def test_without_approval_only_headers_are_read(ctx_factory):
    shop = CachedShop(weak=True)
    assert tags(go(ctx_factory, shop, approver=NoApprover())) == {"cache_headers"}
    assert shop.odd_hosts == 0 and not any(k.startswith("/account") for k in shop.store)


def test_without_an_account_private_pages_are_not_judged(ctx_factory):
    res = go(ctx_factory, CachedShop(weak=False), accounts=[])
    assert "private pages were not checked" in str(res.outcome("C7.7"))
