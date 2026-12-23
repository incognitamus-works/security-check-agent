"""C6 availability checks (B14), against mock sites.

Each check is run against a weak site that must produce the finding and a
hardened one that must stay quiet, plus safety assertions: every request is a
GET (reads, no gate permit, nothing written), the rate-limit burst is capped at
``RATE_PROBES``, and the pagination probe never asks for more than ``PAGE_BIG``.
A ``@pytest.mark.lab`` test checks Juice Shop's unthrottled search endpoint.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.availability import (
    MAX_EXPENSIVE,
    PAGE_BIG,
    RATE_PROBES,
    SCRAPE_MIN,
    UNCAPPED_MIN,
    AvailabilityModule,
    expensive_targets,
    paginated_targets,
    sample_urls,
)
from seccheck.checks.base import NotApplicableError
from seccheck.recon.sitemap import Endpoint, Form, FormField, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client

APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map


def drive(ctx_factory, site, sm, check, *, timer=None, approver=None, scope_kw=None):
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return site(request)

    module = AvailabilityModule(timer) if timer is not None else AvailabilityModule()

    async def go():
        ctx = ctx_factory(make_scope(**(scope_kw or {})))
        async with make_http_client(ctx, inner=httpx.MockTransport(wrapped)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=sm, http=client,
                                 gate=HarmGate(ctx, approver or NoApprover()),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            return await module.run(check, rc), ctx, rc, seen

    return run(go())


def scripted_timer(durations):
    """A timer whose consecutive (start, end) call pairs yield each duration in turn."""
    ticks = []
    for d in durations:
        ticks += [0.0, d]
    it = iter(ticks)
    return lambda: next(it)


# -- maps -------------------------------------------------------------------------------------


def search_map(target: str = "https://shop.test") -> SiteMap:
    sm = site_map(target, Feature.API, Feature.SEARCH)
    sm.endpoints.append(Endpoint(method="GET", path="/rest/products/search", host="shop.test",
                                 query_params=["q"], api=True, examples=[target + "/rest/products/search?q=apple"]))  # fmt: skip
    return sm


def paginated_map(target: str = "https://shop.test", param: str = "limit") -> SiteMap:
    sm = site_map(target, Feature.API)
    sm.endpoints.append(Endpoint(method="GET", path="/api/items", host="shop.test",
                                 query_params=[param], api=True, examples=[target + f"/api/items?{param}=20"]))  # fmt: skip
    return sm


# -- C6.1 missing rate limits -----------------------------------------------------------------


def rate_shop(*, throttle_after: int | None = None, header: bool = False, status: int = 200):
    """A search endpoint that optionally starts throttling after N requests."""
    calls = {"n": 0}

    def handle(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if throttle_after is not None and calls["n"] > throttle_after:
            return httpx.Response(429, text="slow down")
        if header:
            return httpx.Response(status, json={"data": []}, headers={"X-RateLimit-Remaining": "4"})
        return httpx.Response(status, json={"data": []})

    return handle


def test_c6_1_flags_missing_rate_limit(ctx_factory):
    out, _, rc, seen = drive(ctx_factory, rate_shop(), search_map(), "C6.1")
    assert len(out) == 1 and out[0].title.startswith("No rate limiting on an expensive endpoint")
    assert out[0].severity.value == "medium" and {"rate_limit", "availability"} <= set(out[0].tags)
    # it sent exactly the capped number of reads, all GET, all to the same endpoint
    probes = [r for r in seen if r.url.path == "/rest/products/search"]
    assert len(probes) == RATE_PROBES
    assert all(r.method == "GET" for r in seen), "C6.1 only reads; nothing is written"


def test_c6_1_quiet_when_server_returns_429(ctx_factory):
    out, _, _, _ = drive(ctx_factory, rate_shop(throttle_after=3), search_map(), "C6.1")
    assert out == []


def test_c6_1_quiet_on_ratelimit_header(ctx_factory):
    out, _, _, seen = drive(ctx_factory, rate_shop(header=True), search_map(), "C6.1")
    assert out == []
    # a RateLimit header stops the burst early: far fewer than the cap go out
    assert len([r for r in seen if r.url.path == "/rest/products/search"]) == 1


def test_c6_1_quiet_when_endpoint_errors(ctx_factory):
    out, _, _, _ = drive(ctx_factory, rate_shop(status=500), search_map(), "C6.1")
    assert out == []


def test_c6_1_not_applicable_without_expensive_endpoint(ctx_factory):
    plain = site_map("https://shop.test", Feature.API)
    plain.endpoints.append(Endpoint(method="GET", path="/api/profile", host="shop.test", api=True,
                                     examples=["https://shop.test/api/profile"]))  # fmt: skip
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, rate_shop(), plain, "C6.1")


def test_c6_1_caps_endpoints_probed(ctx_factory):
    sm = site_map("https://shop.test", Feature.API, Feature.SEARCH)
    for i in range(MAX_EXPENSIVE + 3):
        sm.endpoints.append(Endpoint(method="GET", path=f"/api/list{i}", host="shop.test",
                                     query_params=["query"], api=True, examples=[f"https://shop.test/api/list{i}?query=a"]))  # fmt: skip
    out, _, _, seen = drive(ctx_factory, rate_shop(), sm, "C6.1")
    assert len(out) == MAX_EXPENSIVE
    assert len({r.url.path for r in seen}) == MAX_EXPENSIVE


def test_c6_1_verify_reproduces(ctx_factory):
    out, _, _, _ = drive(ctx_factory, rate_shop(), search_map(), "C6.1")
    finding = out[0]

    async def go():
        ctx = ctx_factory(make_scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(rate_shop())) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=search_map(), http=client,
                                 gate=HarmGate(ctx, NoApprover()),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda *a: None, partial=lambda *a: None)  # fmt: skip
            f = SimpleNamespace(url=finding.url, title=finding.title, tags=finding.tags)
            return await AvailabilityModule().verify("C6.1", f, rc)

    res = run(go())
    assert res is not None and res.reproduced


# -- C6.2 unbounded pagination ----------------------------------------------------------------


def page_shop(*, cap: int | None, total: int = 5000, param: str = "limit", wrap: bool = True):
    """A list endpoint returning min(requested, cap, total) records; cap=None means unbounded."""
    def handle(request: httpx.Request) -> httpx.Response:
        try:
            want = int(request.url.params.get(param, "20"))
        except ValueError:
            want = 20
        n = min(want, total)
        if cap is not None:
            n = min(n, cap)
        rows = [{"id": i} for i in range(n)]
        return httpx.Response(200, json={"data": rows} if wrap else rows)

    return handle


def test_c6_2_flags_unbounded_pagination(ctx_factory):
    out, _, _, seen = drive(ctx_factory, page_shop(cap=None), paginated_map(), "C6.2")
    assert len(out) == 1 and out[0].title.startswith("Unbounded page size honoured")
    assert out[0].severity.value == "medium" and "param:limit" in out[0].tags
    assert all(r.method == "GET" for r in seen), "C6.2 only reads"
    # the largest page it ever asks for is capped at PAGE_BIG
    assert all(int(r.url.params.get("limit", 1)) <= PAGE_BIG for r in seen)


def test_c6_2_quiet_when_server_caps(ctx_factory):
    out, _, _, _ = drive(ctx_factory, page_shop(cap=50), paginated_map(), "C6.2")
    assert out == []  # 50 records is below UNCAPPED_MIN, so the cap is respected


def test_c6_2_flags_bare_json_array(ctx_factory):
    out, _, _, _ = drive(ctx_factory, page_shop(cap=None, wrap=False), paginated_map(), "C6.2")
    assert len(out) == 1


def test_c6_2_quiet_on_non_list_response(ctx_factory):
    def html(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html><body>page</body></html>", headers={"content-type": "text/html"})

    out, _, rc, _ = drive(ctx_factory, html, paginated_map(), "C6.2")
    assert out == []
    assert any("couldn't be measured" in n for n in rc.notes.get("C6.2", []))


def test_c6_2_not_applicable_without_pagination_param(ctx_factory):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, page_shop(cap=None), search_map(), "C6.2")


def test_c6_2_recognises_per_page(ctx_factory):
    out, _, _, _ = drive(ctx_factory, page_shop(cap=None, param="per_page"), paginated_map(param="per_page"), "C6.2")
    assert len(out) == 1


def test_c6_2_uncapped_min_threshold(ctx_factory):
    # exactly UNCAPPED_MIN-1 records: just under the bar, so no finding
    out, _, _, _ = drive(ctx_factory, page_shop(cap=UNCAPPED_MIN - 1), paginated_map(), "C6.2")
    assert out == []


# -- target selection -------------------------------------------------------------------------


def test_expensive_targets_skips_templated_and_destructive(ctx_factory):
    sm = site_map("https://shop.test", Feature.API)
    sm.endpoints += [
        Endpoint(method="GET", path="/api/report/{id}", host="shop.test", query_params=["q"], api=True),
        Endpoint(method="GET", path="/api/export/delete", host="shop.test", query_params=["q"], api=True,
                 examples=["https://shop.test/api/export/delete?q=1"]),
        Endpoint(method="GET", path="/api/search", host="shop.test", query_params=["q"], api=True,
                 examples=["https://shop.test/api/search?q=1"]),
    ]  # fmt: skip
    rc = SimpleNamespace(scope=make_scope(), sitemap=sm)
    labels = {t.label for t in expensive_targets(rc)}
    assert "GET /api/search" in labels
    assert not any("report" in label or "delete" in label for label in labels)


def test_paginated_targets_finds_page_params(ctx_factory):
    rc = SimpleNamespace(scope=make_scope(), sitemap=paginated_map(param="page_size"))
    targets = paginated_targets(rc)
    assert len(targets) == 1 and targets[0].param == "page_size"


# -- C6.3 large payloads (JSON nesting depth) -------------------------------------------------


def payload_map(path: str = "/api/orders") -> SiteMap:
    sm = site_map("https://shop.test", Feature.API)
    sm.endpoints = [e for e in sm.endpoints if e.method != "POST"]  # drop the default login POST
    sm.endpoints.append(Endpoint(method="POST", path=path, host="shop.test", api=True))
    return sm


def _depth(obj) -> int:
    d = 0
    while isinstance(obj, dict) and obj:
        obj = next(iter(obj.values()))
        d += 1
    return d


def payload_site(*, limited: bool):
    """A POST endpoint that either bounds nesting depth (413) or chokes on it (500)."""
    def handle(request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(404)
        try:
            body = json.loads(request.content)
        except ValueError:
            return httpx.Response(400, json={"error": "bad json"})
        if _depth(body) > 100:
            return httpx.Response(413 if limited else 500, text="deep")
        return httpx.Response(200, json={"ok": True})

    return handle


def test_c6_3_flags_missing_depth_limit(ctx_factory):
    out, _, _, seen = drive(ctx_factory, payload_site(limited=False), payload_map(), "C6.3", approver=APPROVE)
    assert len(out) == 1 and out[0].title.startswith("No limit on JSON nesting depth")
    assert out[0].severity.value == "medium" and "large_payload" in out[0].tags
    posts = [r for r in seen if r.method == "POST"]
    assert len(posts) == 2, "one shallow and one deep body"
    deepest = max(_depth(json.loads(r.content)) for r in posts)
    assert deepest == 600 and all(len(r.content) < 20_000 for r in posts), "deep body is bounded and small"


def test_c6_3_quiet_when_depth_is_bounded(ctx_factory):
    out, _, _, _ = drive(ctx_factory, payload_site(limited=True), payload_map(), "C6.3", approver=APPROVE)
    assert out == []


def test_c6_3_not_applicable_without_json_post(ctx_factory):
    sm = search_map()
    sm.endpoints = [e for e in sm.endpoints if e.method != "POST"]  # only GET endpoints remain
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, payload_site(limited=False), sm, "C6.3", approver=APPROVE)


def test_c6_3_skipped_without_approval(ctx_factory):
    out, _, _, seen = drive(ctx_factory, payload_site(limited=False), payload_map(), "C6.3")
    assert out == [] and not any(r.method == "POST" for r in seen), "no write without gate approval"


# -- C6.6 slow-endpoint baseline --------------------------------------------------------------


def timing_map(target: str = "https://shop.test") -> SiteMap:
    sm = site_map(target, Feature.API)
    for path in ("/a", "/b", "/slow"):
        sm.pages.append(Page(url=target + path, status=200, title=path))
    return sm


def ok_site():
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok")

    return handle


def test_c6_6_flags_slow_endpoint(ctx_factory):
    # fetch order: GET / , /a , /b , /slow  -> only /slow is over the floor and far above the median
    timer = scripted_timer([0.01, 0.02, 0.01, 3.0])
    out, _, rc, seen = drive(ctx_factory, ok_site(), timing_map(), "C6.6", timer=timer)
    assert len(out) == 1 and out[0].title == "Unusually slow endpoint: GET /slow"
    assert out[0].severity.value == "low"
    assert any("timing map" in n for n in rc.notes.get("C6.6", []))
    assert all(r.method == "GET" for r in seen)


def test_c6_6_quiet_on_fast_site(ctx_factory):
    timer = scripted_timer([0.01, 0.02, 0.01, 0.03])
    out, _, rc, _ = drive(ctx_factory, ok_site(), timing_map(), "C6.6", timer=timer)
    assert out == []  # nothing over the 1s floor
    assert any("timing map" in n for n in rc.notes.get("C6.6", [])), "the map is recorded even with no outlier"


def test_c6_6_slow_but_below_floor_not_flagged(ctx_factory):
    # a 0.5s endpoint is 25x the median but under the 1s absolute floor, so it isn't flagged
    timer = scripted_timer([0.01, 0.02, 0.01, 0.5])
    out, _, _, _ = drive(ctx_factory, ok_site(), timing_map(), "C6.6", timer=timer)
    assert out == []


# -- C6.7 cache bypass / origin exposure ------------------------------------------------------


def home_map(target: str = "https://shop.test") -> SiteMap:
    return site_map(target)


def cache_site(*, bypassable: bool):
    def handle(request: httpx.Request) -> httpx.Response:
        busting = "_cb" in request.url.params
        status = "MISS" if (busting and bypassable) else "HIT"
        return httpx.Response(200, text="home", headers={"cf-cache-status": status})

    return handle


def test_c6_7_flags_cache_bypass(ctx_factory):
    out, _, _, seen = drive(ctx_factory, cache_site(bypassable=True), home_map(), "C6.7")
    assert any(f.title == "CDN cache bypassed by a query-string parameter" for f in out)
    assert all(r.method == "GET" for r in seen)


def test_c6_7_quiet_when_cache_not_bypassable(ctx_factory):
    out, _, _, _ = drive(ctx_factory, cache_site(bypassable=False), home_map(), "C6.7")
    assert not any("cache bypassed" in f.title.lower() for f in out)


def ip_site(ip: str):
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="home", headers={"x-served-by": f"cache-lax 1234, {ip}"})

    return handle


def test_c6_7_flags_leaked_public_origin_ip(ctx_factory):
    out, _, _, _ = drive(ctx_factory, ip_site("93.184.216.34"), home_map(), "C6.7")
    hits = [f for f in out if f.title == "Origin/backend address exposed in a response header"]
    assert len(hits) == 1 and "93.184.216.34" in hits[0].description
    assert "header:x-served-by" in hits[0].tags


def test_c6_7_ignores_private_ip(ctx_factory):
    out, _, _, _ = drive(ctx_factory, ip_site("10.0.0.5"), home_map(), "C6.7")
    assert not any("Origin/backend" in f.title for f in out)


def test_c6_7_notes_when_no_cache(ctx_factory):
    out, _, rc, _ = drive(ctx_factory, ok_site(), home_map(), "C6.7")
    assert out == []
    assert any("no CDN/cache headers" in n for n in rc.notes.get("C6.7", []))


# -- C6.9 scraping resistance -----------------------------------------------------------------


def bulk_map(target: str = "https://shop.test", path: str = "/api/products") -> SiteMap:
    sm = site_map(target, Feature.API)
    sm.endpoints.append(Endpoint(method="GET", path=path, host="shop.test", api=True,
                                 examples=[target + path]))  # fmt: skip
    return sm


def bulk_site(*, count: int, throttle: bool = False):
    def handle(request: httpx.Request) -> httpx.Response:
        headers = {"X-RateLimit-Remaining": "9"} if throttle else {}
        return httpx.Response(200, json={"data": [{"id": i} for i in range(count)]}, headers=headers)

    return handle


def test_c6_9_flags_bulk_dataset(ctx_factory):
    out, _, _, seen = drive(ctx_factory, bulk_site(count=50), bulk_map(), "C6.9")
    assert len(out) == 1 and out[0].title.startswith("Bulk dataset retrievable with no friction")
    assert "50 records" in out[0].description and "scraping" in out[0].tags
    assert all(r.method == "GET" for r in seen)


def test_c6_9_quiet_on_small_dataset(ctx_factory):
    out, _, _, _ = drive(ctx_factory, bulk_site(count=SCRAPE_MIN - 1), bulk_map(), "C6.9")
    assert out == []


def test_c6_9_notes_friction_when_throttled(ctx_factory):
    out, _, _, _ = drive(ctx_factory, bulk_site(count=50, throttle=True), bulk_map(), "C6.9")
    assert len(out) == 1 and "some friction" in out[0].description


def test_c6_9_recognises_user_directory(ctx_factory):
    out, _, _, _ = drive(ctx_factory, bulk_site(count=30), bulk_map(path="/api/users"), "C6.9")
    assert len(out) == 1


def test_c6_9_not_applicable_without_dataset_endpoint(ctx_factory):
    sm = site_map("https://shop.test", Feature.API)
    sm.endpoints.append(Endpoint(method="GET", path="/api/profile", host="shop.test", api=True,
                                 examples=["https://shop.test/api/profile"]))  # fmt: skip
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, bulk_site(count=50), sm, "C6.9")


def test_c6_9_verify_reproduces(ctx_factory):
    out, _, _, _ = drive(ctx_factory, bulk_site(count=50), bulk_map(), "C6.9")
    finding = out[0]

    async def go():
        ctx = ctx_factory(make_scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(bulk_site(count=50))) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=bulk_map(), http=client,
                                 gate=HarmGate(ctx, NoApprover()),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda *a: None, partial=lambda *a: None)  # fmt: skip
            f = SimpleNamespace(url=finding.url, title=finding.title, tags=finding.tags)
            return await AvailabilityModule().verify("C6.9", f, rc)

    res = run(go())
    assert res is not None and res.reproduced


# -- sampling ---------------------------------------------------------------------------------


def test_sample_urls_homepage_first_and_deduped(ctx_factory):
    rc = SimpleNamespace(scope=make_scope(), sitemap=timing_map())
    urls = sample_urls(rc, 10)
    assert urls[0].label == "GET /"
    paths = [httpx.URL(u.url).path for u in urls]
    assert len(paths) == len(set(paths)), "no path appears twice"


# -- lab ---------------------------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_no_rate_limit(ctx_factory):
    """Juice Shop does not rate-limit its product search, so C6.1 flags it. Only GETs are sent."""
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
    orch = Orchestrator(ctx, registry=ModuleRegistry([AvailabilityModule()]), env={})
    res = run(orch.run(sm))
    assert res.outcome("C6.1").status.value == "ran"
    assert any(f.check_id == "C6.1" for f in res.findings), res.outcome("C6.1").reason
    reqs = ctx.audit.events(ctx.run_id, kind="request")
    assert reqs and all(e["method"] == "GET" for e in reqs), "C6 only reads"
