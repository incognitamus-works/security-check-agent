"""The read-only rest of C8 (B14): C8.1 PII in API responses, C8.2 export/share-link leaks,
C8.6 search-engine exposure, against mock sites.

C8.1 logs in as the run's own user test account and reads its API; C8.2 fetches
export/share resources logged out; C8.6 reads robots.txt and checks indexability.
All three only read, and sensitive values are never put in a finding.
"""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError
from seccheck.checks.data_exposure import DataExposureModule, blocks_everyone, scan_sensitive
from seccheck.recon.sitemap import Endpoint, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

USER, PW = "alice@lab.test", "pw-Alice-77"
ENV = {"U1": USER, "P1": PW}
ACCOUNTS = [{"role": "user", "username_env": "U1", "password_env": "P1"}]
APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))


def drive(ctx_factory, site, sm, check, *, env=ENV, scope_kw=None):
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return site(request)

    async def go():
        ctx = ctx_factory(make_scope(test_accounts=ACCOUNTS, **(scope_kw or {})))
        async with make_http_client(ctx, inner=httpx.MockTransport(wrapped)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env=env, sitemap=sm, http=client, gate=HarmGate(ctx, APPROVE),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            return await DataExposureModule().run(check, rc), ctx, rc, seen

    return run(go())


# -- the scanner ------------------------------------------------------------------------------


def test_scanner_finds_secrets_and_pii_but_not_empty():
    secret, pii = scan_sensitive({"id": 1, "password": "x", "cardNumber": "4111", "cvv": "", "note": "hi"})
    assert secret == {"password"} and pii == {"cardNumber"}  # empty cvv ignored


def test_scanner_ignores_translation_files_only():
    labels = {f"LABEL_{i}": f"Text number {i} for people" for i in range(25)}
    assert scan_sensitive(labels | {"SECURITY_ANSWER": "Answer", "PASSWORD": "Password"}) == (set(), set())
    # Anything else in it, or no texts to speak of, and it is data again.
    assert scan_sensitive(labels | {"id": 7, "password": "x"})[0] == {"password"}
    config = {f"key{i}": f"value{i}" for i in range(25)} | {"password": "x"}
    assert scan_sensitive(config)[0] == {"password"}


def test_scanner_allows_a_two_factor_secret_only_during_setup():
    secret = {"secret": "JBSWY3DPEHPK3PXP", "email": USER}
    assert scan_sensitive({"setup": False, **secret}, "/account/2fa") == (set(), set())
    assert scan_sensitive({"data": {"enabled": False, "totpSecret": "JBSWY3DP"}}) == (set(), set())
    assert scan_sensitive({"setup": True, **secret}, "/account/2fa")[0] == {"secret"}  # already on: a leak
    assert scan_sensitive(secret, "/account/2fa")[0] == {"secret"}  # nothing says it is still off
    assert scan_sensitive({"enabled": False, **secret}, "/api/webhooks")[0] == {"secret"}  # another kind of secret
    assert scan_sensitive({"enabled": False, "password": "x"}, "/account/2fa")[0] == {"password"}


def test_scanner_walks_nested_and_lists():
    secret, pii = scan_sensitive({"users": [{"profile": {"ssn": "123"}}, {"passwordHash": "h"}]})
    assert pii == {"ssn"} and secret == {"passwordHash"}


# -- C8.1 PII in API responses ----------------------------------------------------------------


def api_map(path: str = "/rest/user/whoami") -> SiteMap:
    sm = site_map("https://shop.test", Feature.API)
    sm.endpoints.append(Endpoint(method="GET", path=path, host="shop.test", api=True,
                                 examples=["https://shop.test" + path]))  # fmt: skip
    return sm


def pii_shop(*, user_data, login_ok=True):
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/user/login" and request.method == "POST":
            if not login_ok:
                return httpx.Response(401, json={"error": "bad"})
            return httpx.Response(200, json={"authentication": {"token": "tok-abc", "umail": USER}})
        if request.url.path == "/rest/user/whoami":
            return httpx.Response(200, json={"user": user_data})
        return httpx.Response(404, json={})

    return handle


def test_c8_1_flags_secret_field(ctx_factory):
    shop = pii_shop(user_data={"id": 1, "email": USER, "password": "$2a$10$abcdefghijklmnop"})
    out, _, _, seen = drive(ctx_factory, shop, api_map(), "C8.1")
    assert len(out) == 1 and out[0].title == "Sensitive fields in an API response: GET /rest/user/whoami"
    assert out[0].severity.value == "high" and {"pii_exposure", "secret_exposure"} <= set(out[0].tags)
    assert "password" in out[0].description
    assert "$2a$" not in out[0].description, "the secret value must never appear in the finding"
    assert all(r.method in ("GET", "POST") for r in seen)


def test_c8_1_pii_only_is_medium(ctx_factory):
    shop = pii_shop(user_data={"id": 1, "email": USER, "cardNumber": "4111111111111111"})
    out, _, _, _ = drive(ctx_factory, shop, api_map(), "C8.1")
    assert len(out) == 1 and out[0].severity.value == "medium"
    assert "pii_exposure" in out[0].tags and "secret_exposure" not in out[0].tags
    assert "4111" not in out[0].description


def test_c8_1_quiet_when_response_is_clean(ctx_factory):
    out, _, _, _ = drive(ctx_factory, pii_shop(user_data={"id": 1, "email": USER}), api_map(), "C8.1")
    assert out == []


def test_c8_1_not_applicable_without_user_account(ctx_factory):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, pii_shop(user_data={"id": 1}), api_map(), "C8.1", env={})


def test_c8_1_not_applicable_when_login_fails(ctx_factory):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, pii_shop(user_data={"id": 1, "password": "x"}, login_ok=False), api_map(), "C8.1")


def test_c8_1_verify_reproduces(ctx_factory):
    shop = pii_shop(user_data={"id": 1, "email": USER, "password": "$2a$10$abcdefghijklmnop"})
    out, _, _, _ = drive(ctx_factory, shop, api_map(), "C8.1")
    finding = out[0]

    async def go():
        ctx = ctx_factory(make_scope(test_accounts=ACCOUNTS))
        async with make_http_client(ctx, inner=httpx.MockTransport(shop)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env=ENV, sitemap=api_map(), http=client, gate=HarmGate(ctx, APPROVE),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda *a: None, partial=lambda *a: None)  # fmt: skip
            f = SimpleNamespace(url=finding.url, title=finding.title, tags=finding.tags)
            return await DataExposureModule().verify("C8.1", f, rc)

    res = run(go())
    assert res is not None and res.reproduced


# -- C8.2 export / share-link leaks -----------------------------------------------------------


def export_map(path: str = "/api/export/orders") -> SiteMap:
    sm = site_map("https://shop.test", Feature.EXPORTS)
    sm.endpoints.append(Endpoint(method="GET", path=path, host="shop.test", api=True,
                                 examples=["https://shop.test" + path]))  # fmt: skip
    return sm


def export_shop(*, anon_ok, body=None, ctype="application/json", text=None):
    def handle(request: httpx.Request) -> httpx.Response:
        if not anon_ok:
            return httpx.Response(401, json={"error": "login required"})
        if text is not None:
            return httpx.Response(200, text=text, headers={"content-type": ctype})
        return httpx.Response(200, json=body, headers={"content-type": ctype})

    return handle


def test_c8_2_flags_unauthenticated_record_list(ctx_factory):
    shop = export_shop(anon_ok=True, body=[{"order": 1, "email": "a@b"}, {"order": 2}])
    out, _, _, _ = drive(ctx_factory, shop, export_map(), "C8.2")
    assert len(out) == 1 and out[0].title.startswith("Export/share resource readable without signing in")
    assert out[0].severity.value == "medium" and "data_exposure" in out[0].tags


def test_c8_2_secret_in_export_is_high(ctx_factory):
    shop = export_shop(anon_ok=True, body={"orders": [{"id": 1, "apiKey": "live_abc"}]})
    out, _, _, _ = drive(ctx_factory, shop, export_map(), "C8.2")
    assert len(out) == 1 and out[0].severity.value == "high" and "pii_exposure" in out[0].tags
    assert "live_abc" not in out[0].description


def test_c8_2_flags_csv_document(ctx_factory):
    shop = export_shop(anon_ok=True, text="id,email\n1,a@b\n", ctype="text/csv")
    out, _, _, _ = drive(ctx_factory, shop, export_map(), "C8.2")
    assert len(out) == 1 and "text/csv" in out[0].description


def test_c8_2_quiet_when_auth_required(ctx_factory):
    out, _, _, _ = drive(ctx_factory, export_shop(anon_ok=False), export_map(), "C8.2")
    assert out == []


def test_c8_2_not_applicable_without_export(ctx_factory):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, export_shop(anon_ok=True, body=[]), api_map(), "C8.2")


# -- C8.6 search-engine exposure --------------------------------------------------------------


def seo_shop(*, robots=None, home_noindex=True, pages=None):
    pages = pages or {}

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/robots.txt":
            if robots is None:
                return httpx.Response(404, text="nope")
            return httpx.Response(200, text=robots, headers={"content-type": "text/plain"})
        if path == "/":
            meta = "" if home_noindex is False else '<meta name="robots" content="noindex">'
            return httpx.Response(200, text=f"<html><head>{meta}</head><body>home</body></html>",
                                  headers={"content-type": "text/html"})  # fmt: skip
        if path in pages:
            noindex, status = pages[path]
            meta = '<meta name="robots" content="noindex">' if noindex else ""
            return httpx.Response(status, text=f"<html><head>{meta}</head>admin</html>",
                                  headers={"content-type": "text/html"})  # fmt: skip
        return httpx.Response(404, text="x", headers={"content-type": "text/html"})

    return handle


def seo_map(*paths: str) -> SiteMap:
    sm = site_map("https://shop.test")
    for p in paths:
        sm.pages.append(Page(url="https://shop.test" + p, status=200, title=p))
    return sm


def test_c8_6_flags_sensitive_robots_path(ctx_factory):
    shop = seo_shop(robots="User-agent: *\nDisallow: /admin\nDisallow: /backups/\n")
    out, _, _, _ = drive(ctx_factory, shop, seo_map(), "C8.6")
    titles = [f.title for f in out]
    assert "robots.txt advertises sensitive paths" in titles
    robots = next(f for f in out if f.title == "robots.txt advertises sensitive paths")
    assert "/admin" in robots.description


def test_c8_6_benign_robots_is_quiet(ctx_factory):
    shop = seo_shop(robots="User-agent: *\nDisallow: /cart\n")
    out, _, rc, _ = drive(ctx_factory, shop, seo_map(), "C8.6")
    assert not any("robots.txt" in f.title for f in out)
    assert any("none name a sensitive path" in n for n in rc.notes.get("C8.6", []))


def test_c8_6_flags_indexable_sensitive_page(ctx_factory):
    shop = seo_shop(pages={"/admin": (False, 200)})
    out, _, _, _ = drive(ctx_factory, shop, seo_map("/admin"), "C8.6")
    assert any(f.title == "Sensitive page is indexable by search engines" for f in out)


def test_c8_6_noindex_sensitive_page_quiet(ctx_factory):
    shop = seo_shop(pages={"/admin": (True, 200)})
    out, _, _, _ = drive(ctx_factory, shop, seo_map("/admin"), "C8.6")
    assert not any("Sensitive page" in f.title for f in out)


def test_c8_6_flags_indexable_staging_home(ctx_factory):
    shop = seo_shop(home_noindex=False)
    out, _, _, _ = drive(ctx_factory, shop, seo_map(), "C8.6")
    assert any(f.title == "Staging site is indexable by search engines" for f in out)


def test_c8_6_production_home_not_flagged_as_staging(ctx_factory):
    shop = seo_shop(home_noindex=False)
    out, _, _, _ = drive(ctx_factory, shop, seo_map(), "C8.6", scope_kw={"environment": "production"})
    assert not any("Staging" in f.title for f in out)


# -- C8.8 account data export (export side only) ----------------------------------------------


def export_account_map(path: str = "/account/export") -> SiteMap:
    sm = site_map("https://shop.test", Feature.ACCOUNT_DELETION)
    sm.endpoints.append(Endpoint(method="GET", path=path, host="shop.test", api=True,
                                 examples=["https://shop.test" + path]))  # fmt: skip
    return sm


def export_account_shop(*, status=200, body=None):
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/user/login" and request.method == "POST":
            return httpx.Response(200, json={"authentication": {"token": "tok-abc", "umail": USER}})
        if request.url.path == "/account/export":
            if status >= 400:
                return httpx.Response(status, json={"error": "nope"})
            return httpx.Response(200, json=body)
        return httpx.Response(404, json={})

    return handle


def test_c8_8_quiet_when_export_returns_data(ctx_factory):
    shop = export_account_shop(body={"email": USER, "orders": [1, 2, 3], "address": "1 Test St"})
    out, _, rc, _ = drive(ctx_factory, shop, export_account_map(), "C8.8")
    assert out == []
    assert any("returned the logged-in account's data" in n for n in rc.notes.get("C8.8", []))
    assert any("deletion is not exercised" in n for n in rc.notes.get("C8.8", []))


def test_c8_8_flags_broken_export(ctx_factory):
    out, _, _, _ = drive(ctx_factory, export_account_shop(status=404), export_account_map(), "C8.8")
    assert len(out) == 1 and out[0].title == "Account data export does not return the account's data"
    assert out[0].severity.value == "low" and "account_export" in out[0].tags


def test_c8_8_flags_empty_export(ctx_factory):
    out, _, _, _ = drive(ctx_factory, export_account_shop(body={}), export_account_map(), "C8.8")
    assert len(out) == 1 and out[0].title == "Account data export does not return the account's data"


def test_c8_8_flags_oversharing_export(ctx_factory):
    shop = export_account_shop(body={"email": USER, "passwordHash": "$2a$10$abcdefghijklmnop", "orders": [1]})
    out, _, _, _ = drive(ctx_factory, shop, export_account_map(), "C8.8")
    assert len(out) == 1 and out[0].title == "Account data export includes secret fields"
    assert out[0].severity.value == "medium" and "secret_exposure" in out[0].tags
    assert "$2a$" not in out[0].description


def test_c8_8_not_applicable_without_export_endpoint(ctx_factory):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, export_account_shop(body={"email": USER}), api_map(), "C8.8")


def test_c8_8_not_applicable_without_user_account(ctx_factory):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, export_account_shop(body={"email": USER}), export_account_map(), "C8.8", env={})


@pytest.mark.parametrize("target", ["http://127.0.0.1:3000", "http://localhost:3000", "http://10.0.0.5"])
def test_c8_6_does_not_judge_an_address_search_engines_cannot_reach(ctx_factory, target):
    host = target.split("//")[1].split(":")[0]
    out, _, rc, _ = drive(ctx_factory, seo_shop(home_noindex=False), site_map(target), "C8.6",
                          scope_kw={"target": target, "allowed_hosts": [host], "allow_internal_addresses": True})  # fmt: skip
    assert out == [] and "judged on the deployed site" in rc.notes["C8.6"][0]


def test_c8_6_quiet_when_robots_keeps_everyone_out(ctx_factory):
    shop = seo_shop(robots="User-agent: *\nDisallow: /\n", home_noindex=False)
    out, _, rc, _ = drive(ctx_factory, shop, seo_map(), "C8.6")
    assert out == [] and any("Disallow: /" in n for n in rc.notes["C8.6"])


@pytest.mark.parametrize(
    "robots, everyone",
    [
        ("User-agent: *\nDisallow: / # all\n", True),
        ("User-agent: a\nUser-agent: *\nDisallow: /\n", True),
        ("User-agent: *\nDisallow: /cart\n", False),
        ("User-agent: *\nDisallow: /\nAllow: /public\n", False),
        ("User-agent: Googlebot\nDisallow:\n\nUser-agent: *\nDisallow: /\n", False),
        ("User-agent: badbot\nDisallow: /\n", False),
        ("", False),
    ],
)
def test_blocks_everyone(robots, everyone):
    assert blocks_everyone(robots) is everyone
