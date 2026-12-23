"""C7.2 CSRF (B13a): report a state-changing form with no token when the session cookie isn't SameSite.

The module is observational, so these tests drive it against site maps (forms +
cookies) rather than a live server. It must not fire when a token is present,
when the cookie is SameSite, or when there is no cookie-based session at all.
"""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError
from seccheck.checks.request_forgery import RequestForgeryModule
from seccheck.recon.sitemap import CookieInfo, Form, FormField, SiteMap
from seccheck.safety import HarmGate
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map


def form(action="/account/update", method="POST", fields=(("name", "text"),), page="https://shop.test/account", kinds=()):
    return Form(page=page, action=f"https://shop.test{action}" if action.startswith("/") else action,
                method=method, fields=[FormField(name=n, type=t) for n, t in fields], kinds=list(kinds))  # fmt: skip


def sm_with(forms, cookies=()):
    base = site_map("https://shop.test", Feature.FORMS)
    base.forms = list(forms)
    base.cookies = list(cookies)
    return base


def session_cookie(same_site=""):
    return CookieInfo(name="session", same_site=same_site, http_only=True)


def drive(ctx_factory, sm, *, env=None):
    async def go():
        ctx = ctx_factory(make_scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(lambda r: httpx.Response(404))) as client:
            rc = SimpleNamespace(scope=ctx.scope, env=env or {}, sitemap=sm, http=client,
                                 gate=HarmGate(ctx), evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"),
                                 scratch={}, notes={}, note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            return await RequestForgeryModule().run("C7.2", rc), rc

    return run(go())


def test_flags_tokenless_form_with_unprotected_cookie(ctx_factory):
    out, _ = drive(ctx_factory, sm_with([form(action="/account/email")], [session_cookie(same_site="")]))
    assert len(out) == 1 and "no CSRF protection" in out[0].title
    assert out[0].severity.value == "high" and "csrf" in out[0].tags  # "email" => sensitive => high


def test_quiet_when_form_has_a_csrf_token(ctx_factory):
    f = form(fields=(("name", "text"), ("user_token", "hidden")))
    out, rc = drive(ctx_factory, sm_with([f], [session_cookie()]))
    assert out == [] and "anti-CSRF token" in rc.notes["C7.2"][0]


def test_quiet_when_cookie_is_samesite(ctx_factory):
    out, rc = drive(ctx_factory, sm_with([form()], [session_cookie(same_site="Strict")]))
    assert out == [] and "blocks the cross-site request" in rc.notes["C7.2"][0]


def test_quiet_when_no_session_cookie(ctx_factory):
    out, rc = drive(ctx_factory, sm_with([form()], []))  # bearer-token site: CSRF can't reach it
    assert out == [] and "no session cookie" in rc.notes["C7.2"][0]


def test_search_form_is_ignored_but_a_real_form_is_flagged(ctx_factory):
    search = form(action="/search", method="GET", kinds=("search",))
    real = form(action="/account/update")
    out, _ = drive(ctx_factory, sm_with([search, real], [session_cookie()]))
    assert [d.url for d in out] == ["https://shop.test/account"]  # the GET search form is not state-changing


def test_not_applicable_without_state_changing_forms(ctx_factory):
    only_search = form(action="/search", method="POST", kinds=("search",))
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, sm_with([only_search], [session_cookie()]))
