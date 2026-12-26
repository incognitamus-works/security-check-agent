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


@pytest.mark.parametrize(("action", "button", "reported"), [
    ("/tools/number", "Generate", False), ("/tools/number", "", False),  # may do anything or nothing: a person has to look
    ("/tools/number", "Delete my data", True), ("/tools/number", "Obriši", True), ("/account/reset", "Go", True),
])  # fmt: skip
def test_lone_button(ctx_factory, action, button, reported):
    f = form(action=action, fields=())
    f.button = button
    out, rc = drive(ctx_factory, sm_with([f], [session_cookie()]))
    assert bool(out) == reported
    assert reported or "check by hand: /account" in rc.notes["C7.2"][0]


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


def get_form(action="/account", fields=(("new", "password"), ("again", "password")), explicit=True, **kw):
    f = form(action=action, method="GET", fields=fields, **kw)
    f.explicit_method = explicit
    return f


@pytest.mark.parametrize("same_site, reported", [("", True), ("Lax", True), ("Strict", False)])
def test_get_form_that_sets_a_password(ctx_factory, same_site, reported):
    # Browsers send a Lax cookie when another site navigates here with GET, so only Strict protects it.
    out, _ = drive(ctx_factory, sm_with([get_form()], [session_cookie(same_site=same_site)]))
    assert [d.severity.value for d in out] == (["high"] if reported else [])


def test_lax_protects_post_but_not_get(ctx_factory):
    out, rc = drive(ctx_factory, sm_with([form(), get_form(action="/profile/update", fields=(("nick", "text"),))],
                                         [session_cookie(same_site="Lax")]))  # fmt: skip
    assert len(out) == 1 and "(GET /profile/update)" in out[0].title
    assert "blocks the cross-site request" in rc.notes["C7.2"][0]


@pytest.mark.parametrize(
    "f",
    [
        get_form(action="/products", fields=(("id", "text"),)),  # looks something up
        get_form(action="/login", fields=(("user", "text"), ("pw", "password"))),  # a login changes nothing for the visitor
        get_form(explicit=False),  # no method written out: a script sends it
        get_form(action="/updates", fields=(("page", "text"),)),  # "updates" is a list, not a change
    ],
)
def test_get_forms_that_change_nothing(ctx_factory, f):
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, sm_with([f], [session_cookie()]))
