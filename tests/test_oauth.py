"""C2.8 OAuth / single sign-on (B17c part 1), and how recon finds where a sign-in starts."""

from __future__ import annotations

import itertools

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError, RunContext
from seccheck.checks.oauth import ATTACKER, OAuthModule, redirect_variants
from seccheck.evidence import EvidenceStore
from seccheck.models.findings import Finding
from seccheck.recon.crawler import Recon
from seccheck.recon.parse import is_oauth_start, js_oauth_links
from seccheck.recon.sitemap import Endpoint, OAuthLink
from seccheck.safety import HarmGate
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

PROVIDER = "https://accounts.example.com/o/oauth2/auth"
GOOD = f"{PROVIDER}?client_id=abc&response_type=code&redirect_uri=https://shop.test/cb&state="


def drive(ctx_factory, site, sm):
    hosts = []

    def handler(request):
        hosts.append(request.url.host)
        return site(request)

    async def go():
        ctx = ctx_factory(make_scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(handler)) as client:
            evidence = EvidenceStore.for_run(ctx, {})
            rc = RunContext(ctx, {}, sm, client, HarmGate(ctx), evidence)
            try:
                out = await OAuthModule().run("C2.8", rc)
                for d in out:
                    f = Finding(id="F1", check_id="C2.8", title=d.title, severity=d.severity, description="d", business_impact="b",
                                recommendation="r", found_at="2026-12-25T00:00:00Z")  # fmt: skip
                    assert (await OAuthModule().verify("C2.8", f, rc)).reproduced
                return out, rc
            finally:
                evidence.close()

    out, rc = run(go())
    assert all(h.startswith("93.184.") for h in hosts)  # only ever the shop itself (pinned address)
    return out, rc


def starts_at(path="/auth/google", source="redirect"):
    sm = site_map("https://shop.test", Feature.OAUTH)
    sm.oauth_links.append(OAuthLink(url="https://shop.test" + path, source=source))
    return sm


def redirecting(*locations):
    each = itertools.cycle(locations)
    return lambda r: httpx.Response(302, headers={"location": next(each)}) if r.url.path == "/auth/google" else httpx.Response(404)


def test_good_sign_in(ctx_factory):
    n = itertools.count()
    out, rc = drive(ctx_factory, lambda r: httpx.Response(302, headers={"location": f"{GOOD}s{next(n)}"}), starts_at())
    assert out == [] and "looked at 1 sign-in" in rc.notes["C2.8"][-1]


@pytest.mark.parametrize(("location", "title"), [
    (GOOD.removesuffix("&state="), "Sign-in with another service has no state parameter"),
    (GOOD + "always-the-same", "Sign-in with another service always uses the same state"),
    (f"{PROVIDER}?client_id=abc&response_type=token&redirect_uri=https://shop.test/cb&code_challenge=x",
     "Sign-in uses the implicit flow (the access token is put in the address)"),
    (f"{PROVIDER}?client_id=abc&response_type=code&redirect_uri=http://shop.test/cb&code_challenge=x",
     "Sign-in codes are sent back over unencrypted HTTP"),
])  # fmt: skip
def test_weak_sign_ins(ctx_factory, location, title):
    out, _ = drive(ctx_factory, redirecting(location), starts_at())
    assert [d.title for d in out] == [title]


def test_pkce_stands_in_for_state(ctx_factory):
    out, _ = drive(ctx_factory, redirecting(GOOD.removesuffix("&state=") + "&code_challenge=abc"), starts_at())
    assert out == []


def test_a_link_in_a_script_is_not_blamed_for_what_it_may_add_later(ctx_factory):
    sm = site_map("https://shop.test", Feature.OAUTH)
    sm.oauth_links.append(OAuthLink(url=GOOD.removesuffix("&state="), source="js"))
    assert drive(ctx_factory, lambda r: httpx.Response(404), sm)[0] == []


def own_server(check):
    """The shop's own authorization server; ``check`` decides whether a redirect_uri is accepted."""

    def site(r: httpx.Request) -> httpx.Response:
        if r.url.path != "/oauth/authorize":
            return httpx.Response(404)
        uri = r.url.params.get("redirect_uri", "")
        if not check(uri):
            return httpx.Response(400, text="redirect_uri is not registered")
        return httpx.Response(302, headers={"location": f"{uri}?code=c0de&state={r.url.params.get('state', '')}"})

    return site


AUTHORIZE = "/oauth/authorize?client_id=app&response_type=code&redirect_uri=https://app.example.com/cb&state=s1"


@pytest.mark.parametrize("check", [
    lambda u: True,
    lambda u: u.startswith("https://app.example.com"),  # beaten by app.example.com.attacker... and app.example.com@attacker...
])  # fmt: skip
def test_own_server_redirects_anywhere(ctx_factory, check):
    out, _ = drive(ctx_factory, own_server(check), starts_at(AUTHORIZE, "link"))
    found = [d for d in out if "never registered" in d.title]
    assert found and found[0].severity.value == "high" and ATTACKER in found[0].reproduction[0]


def test_own_server_compares_whole_addresses(ctx_factory):
    out, rc = drive(ctx_factory, own_server(lambda u: u == "https://app.example.com/cb"), starts_at(AUTHORIZE, "link"))
    assert not [d for d in out if "never registered" in d.title] and "C2.8" not in rc.unjudged


def test_own_server_behind_a_login_is_not_called_safe(ctx_factory):
    site = lambda r: httpx.Response(302, headers={"location": "https://shop.test/login"})  # noqa: E731
    _, rc = drive(ctx_factory, site, starts_at(AUTHORIZE, "link"))
    assert "C2.8" in rc.unjudged


def test_no_start_address(ctx_factory):
    sm = site_map("https://shop.test", Feature.OAUTH)
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, lambda r: httpx.Response(404), sm)
    sm.endpoints.append(Endpoint(method="GET", path="/login/google", host="shop.test"))
    _, rc = drive(ctx_factory, lambda r: httpx.Response(200, text="a page with a button"), sm)
    assert "C2.8" in rc.unjudged


def test_variants_all_belong_to_the_attacker():
    assert all(httpx.URL(u).host.endswith(ATTACKER) for u, _ in redirect_variants("https://app.example.com/cb"))


def test_recon_finds_where_sign_ins_start(ctx_factory):
    pages = {
        "/": f'<a href="/auth/google">Google</a><a href="{GOOD}x&nonce=n-0S6_WzA2Mj&prompt=login">Other</a><script src="/app.js"></script>',
        "/app.js": f"const u='{PROVIDER}?client_id=1&response_type=token&redirect_uri=';go(u+x)",
    }

    def site(r: httpx.Request) -> httpx.Response:
        if r.url.path == "/auth/google":
            return httpx.Response(302, headers={"location": GOOD + "x"})
        body = pages.get(r.url.path)
        return httpx.Response(200, html=body) if body else httpx.Response(404)

    sm = run(Recon(ctx_factory(make_scope()), transport=httpx.MockTransport(site)).run())
    by = {x.source: x.url for x in sm.oauth_links}
    assert by["redirect"] == "https://shop.test/auth/google" and "response_type=token" in by["js"]
    assert is_oauth_start(by["link"]) and "#" not in by["link"] and "prompt=login" in by["link"]  # nothing cut off
    assert "OAUTH" in sm.features


def test_js_links_need_a_client():
    assert js_oauth_links("'https://x.example/auth?response_type=code'") == []
