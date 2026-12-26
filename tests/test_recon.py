"""Recon (A2), build step B6: parsing, classification, the crawler's safety rules, and the lab targets.

Done when: Juice Shop's site map lists its login, basket and API endpoints
(``test_juice_shop_site_map_*``, marked ``lab``).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from seccheck.checks.applicability import Feature, plan_checks
from seccheck.models.findings import OutcomeStatus
from seccheck.recon import ReconLimits, SiteMap, run_recon
from seccheck.recon import parse
from seccheck.recon.features import FEATURE_WORDS, form_kinds, words
from seccheck.recon.sitemap import Form, FormField, template_path
from tests.conftest import make_scope

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXZhbHVl"


def run(coro):
    return asyncio.run(coro)


# -- parsing ------------------------------------------------------------------------


def test_parse_html_links_forms_scripts():
    html = """<html><head><title> Shop  home </title><meta name="generator" content="WordPress 6.4">
      <script src="/static/app.js"></script><script>var cfg = {api: "/api/v2/config"};</script></head>
      <body ng-version="17.0.0">
        <a href="/products?page=2">p</a> <a href="javascript:void(0)">x</a> <a href="mailto:a@b.test">m</a>
        <button routerlink="/basket">basket</button> <a href="#/login">login</a>
        <form action="/session" method="post">
          <input name="email" type="email" required><input name="password" type="password" value="hunter22">
          <input type="hidden" name="csrf" value="TOKENVALUE123"><input type="submit" value="Go">
        </form>
        <input placeholder="Search..." id="q"> <input type="file" accept=".xml,.pdf">
      </body></html>"""
    p = parse.parse_html(html, "https://shop.test/home")
    assert p.title == "Shop home" and p.meta_generator == "WordPress 6.4" and "ng-version" in p.attributes_seen
    # routerLink on a button isn't a link; client-side routes come from the JS bundle instead
    assert p.links == ["https://shop.test/products?page=2", "https://shop.test/home#/login"]
    assert p.scripts == ["https://shop.test/static/app.js"] and "/api/v2/config" in p.inline_scripts[0]
    form, loose = p.forms
    assert (form.action, form.method) == ("https://shop.test/session", "POST")
    assert [(f.name, f.type, f.required) for f in form.fields] == [
        ("email", "email", True), ("password", "password", False), ("csrf", "hidden", False)
    ]  # fmt: skip
    assert "hunter22" not in repr(p) and "TOKENVALUE123" not in repr(p)  # values are never kept
    assert loose.action is None and [f.type for f in loose.fields] == ["text", "file"] and loose.accept == [".xml", ".pdf"]


JS = r"""
class P{constructor(h){this.http=h;this.hostServer=env.hostServer;this.host=this.hostServer+"/api/Products"}
find(e){return this.http.get(`${this.hostServer}/rest/basket/${e}`)}
checkout(e){return this.http.post(`${this.hostServer}/rest/basket/${e}/checkout`,{})}
login(e){return this.http.post(this.hostServer+"/rest/user/login",e)}
get(e){return this.http.get(this.host+"/"+e)}
rel(e){return this.http.put(`${this.host}/${e}/reviews`,{})}
}
fetch("/api/cart/items"); var logo="/assets/logo.png"; var x="/not/an/api";
const routes=[{path:"login",component:A},{path:"basket"},{path:"order/:id"},{path:"**",redirectTo:""},{path:"/engine.io"}];
RouterModule.forRoot(routes,{useHash:!0}); new WebSocket(url); var d=jwtDecode(t);
"""


def test_js_endpoints():
    found = {(e.method, e.path) for e in parse.js_endpoints(JS)}
    assert found == {
        (None, "/api/Products"),
        ("GET", "/rest/basket/{param}"),
        ("POST", "/rest/basket/{param}/checkout"),
        ("POST", "/rest/user/login"),
        (None, "/api/cart/items"),
        ("GET", "/api/Products/{param}"),  # this.host + "/" + e, with this.host set in the same class
        ("PUT", "/api/Products/{param}/reviews"),
    }  # assets and non-API strings are dropped


def test_js_paths_joined_onto_a_class_field():
    js = """
    (()=>{class n{http;hostServer=a.b.hostServer;host=this.hostServer+"/rest/help";constructor(e){this.http=e}
      ask(e,o){return this.http.post(this.host+"/reply",{kind:e,text:o}).pipe(x)}all(){return this.http.get(this.host)}}})();
    (()=>{class m{host=this.hostServer+"/api/Members";add(e){return this.http.post(this.host+"/",e)}
      one(e){return this.http.get(`${this.host}/${e}`)}}})();
    (()=>{class k{x(e){return this.http.put(this.host+"/lost",e)}y(){return this.cache.get(this.cacheKey)}}})();
    """
    found = {(e.method, e.path): e.body for e in parse.js_endpoints(js)}
    assert found[("POST", "/rest/help/reply")] == ("kind", "text")
    assert ("GET", "/rest/help") in found and ("POST", "/api/Members") in found and ("GET", "/api/Members/{param}") in found
    # A field set in another class is not this one's; a cache lookup is not a request.
    assert not any("lost" in p or "cache" in p.lower() for _, p in found)


def test_js_values_the_script_fixes():
    """The page sends {kind: ..., text: ...}; "kind" is a word from a table, handed over as an argument."""
    js = """
    (()=>{class n{hostServer=a.b.hostServer;host=this.hostServer+"/rest/help";
      askBot(e,o){return this.http.post(this.host+"/reply",{kind:e,text:o,lang:"en",apiKey:k.key})}}})();
    (()=>{class m{kinds={first:"question",named:"setname"};kind=this.kinds.first;
      go(){const e=this.box.value;this.api.askBot(this.kind,e)}later(e){this.kind=this.kinds[e.kind]}}})();
    (()=>{class z{kind="other"}})();
    """
    found = {(e.method, e.path): e for e in parse.js_endpoints(js)}[("POST", "/rest/help/reply")]
    assert found.body == ("kind", "text", "lang", "apiKey") and dict(found.values) == {"kind": "question", "lang": "en"}


def test_js_values_never_loop_or_guess():
    js = 'class a{x=this.y;y=this.x;send(q){return this.http.post("/api/ask",{x:this.x,q:q,n:unknown,s:"two words"})}}'
    (e,) = [e for e in parse.js_endpoints(js) if e.method == "POST"]
    assert e.values == ()


def test_form_button_label():
    p = parse.parse_html("""<form method=post><input type=submit value="Delete all"></form>
      <form method=post><input name=a><button><b>Save</b> it</button><button>Other</button></form>
      <form method=post><button type=button>Show</button></form><form method=post><input type=text name=q></form>""", "https://shop.test/")
    assert [f.button for f in p.forms] == ["Delete all", "Save it", "", ""]


def test_js_routes_and_markers():
    assert parse.js_routes(JS) == ["login", "basket", "order/:id"]
    assert parse.uses_hash_routing(JS) and parse.js_mentions_websocket(JS) and parse.js_mentions_jwt(JS)
    assert not parse.uses_hash_routing("RouterModule.forRoot(routes)")


def test_robots_and_sitemap():
    disallow, maps = parse.parse_robots("User-agent: *\nDisallow: /ftp # files\nDisallow:\nSitemap: https://shop.test/s.xml\n")
    assert disallow == ["/ftp"] and maps == ["https://shop.test/s.xml"]
    assert parse.parse_sitemap("<urlset><url><loc> https://shop.test/a </loc></url></urlset>") == ["https://shop.test/a"]


def test_template_path():
    assert template_path("/api/Products/42") == "/api/Products/{id}"
    assert template_path("/api/Cards/null") == "/api/Cards/{param}"
    assert template_path("/o/123e4567-e89b-12d3-a456-426614174000/x") == "/o/{uuid}/x"
    assert template_path("/share/a8F3kL9qPz2Xw7Yt") == "/share/{token}"
    assert template_path("/api/Challenges/") == "/api/Challenges" and template_path("/") == "/"


# -- classification -------------------------------------------------------------------


def test_words_match_whole_words_and_camel_case():
    assert words("/api/BasketItems") == " api basket items "
    assert FEATURE_WORDS[Feature.CHECKOUT].search(words("/api/BasketItems"))
    assert not FEATURE_WORDS[Feature.LOGIN].search(words("/blogroll"))
    assert FEATURE_WORDS[Feature.PASSWORD_RESET].search(words("#/forgot-password"))


def _form(page: str, *fields: tuple[str, str], action: str | None = None) -> Form:
    return Form(page=page, action=action, method="POST", fields=[FormField(name=n, type=t) for n, t in fields])


@pytest.mark.parametrize(
    "form, kinds",
    [
        (_form("https://s.test/#/login", ("email", "email"), ("password", "password")), ["login"]),
        (_form("https://s.test/#/register", ("email", "text"), ("password", "password"), ("passwordRepeat", "password")), ["registration"]),
        (_form("https://s.test/#/forgot-password", ("email", "email"), ("answer", "password"), ("new", "password"), ("repeat", "password")), ["password_reset"]),
        (_form("https://s.test/account", ("old", "password"), ("new", "password"), action="https://s.test/change-password"), ["password_change"]),
        (_form("https://s.test/", ("q", "text")), ["search"]),
        (_form("https://s.test/complain", ("message", "textarea"), ("file", "file")), ["upload", "free_text"]),
        (_form("https://s.test/#/2fa/enter", ("token", "text")), ["otp"]),
    ],
)
def test_form_kinds(form, kinds):
    assert form_kinds(form) == kinds


# -- crawler against a fake shop --------------------------------------------------------

PAGES = {
    "/": (
        "text/html",
        """<html><head><title>Shop</title><script src="/app.js"></script>
        <script src="https://cdn.other.test/lib.js"></script></head><body>
        <a href="/login">Log in</a> <a href="/products?page=2">More</a> <a href="/account/delete">Delete account</a>
        <a href="/logout">Log out</a> <a href="/static/logo.png">logo</a> <a href="https://elsewhere.test/">ext</a>
        <a href="/redirect?to=https://evil.test/">out</a> <a href="/moved">moved</a> <a href="/api/info">api</a>
        <form action="/search" method="get"><input name="q" type="search"></form></body></html>""",
    ),
    "/login": (
        "text/html",
        """<html><title>Log in</title><form action="/session" method="post"><input name="email" type="email">
        <input name="password" type="password"><input type="hidden" name="csrf_token" value="SECRETCSRF123"></form></html>""",
    ),
    "/products": ("text/html", "<html><title>Products</title><a href='/products/7'>Juice</a></html>"),
    "/products/7": ("text/html", "<html><title>Juice</title><a href='/basket'>Add</a></html>"),
    "/basket": ("text/html", "<html><title>Basket</title></html>"),
    "/about": ("text/html", "<html><title>About</title></html>"),
    "/app.js": (
        "application/javascript",
        'fetch("/api/cart/items");http.post(baseUrl+"/api/checkout",d);var r=[{path:"orders"}];',
    ),
    "/api/info": ("application/json", '{"version": "1.2"}'),
    "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /admin\nSitemap: https://shop.test/sitemap.xml\n"),
    "/sitemap.xml": ("application/xml", "<urlset><url><loc>https://shop.test/about</loc></url></urlset>"),
}


class FakeShop:
    def __init__(self):
        self.requests: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, str(request.url)))
        path = request.url.path
        if path == "/moved":
            return httpx.Response(302, headers={"Location": "https://evil.test/landing"})
        if path not in PAGES:
            return httpx.Response(404, text="not found")
        ctype, body = PAGES[path]
        headers = [("Content-Type", ctype), ("Server", "nginx/1.25"), ("X-Powered-By", "Express")]
        if path == "/":
            headers += [("Set-Cookie", "session=s3ss10nvalue99; Path=/; HttpOnly; SameSite=Lax"), ("Set-Cookie", f"token={JWT}; Path=/")]
        return httpx.Response(200, headers=headers, text=body)


def _recon(ctx, shop, **kw):
    kw.setdefault("limits", ReconLimits(max_pages=20))
    return run(run_recon(ctx, transport=httpx.MockTransport(shop), **kw))


def test_http_crawl_builds_site_map(ctx_factory):
    ctx = ctx_factory()
    shop = FakeShop()
    sm = _recon(ctx, shop)

    urls = {p.url for p in sm.pages}
    assert {"https://shop.test/", "https://shop.test/login", "https://shop.test/products/7", "https://shop.test/about"} <= urls
    labels = {e.label() for e in sm.endpoints}
    assert {"POST /session", "GET /search", "* /api/cart/items", "POST /api/checkout", "GET /api/info", "* /admin"} <= labels
    assert {e.path for e in sm.api_endpoints()} >= {"/api/cart/items", "/api/checkout", "/api/info"}
    assert next(e for e in sm.endpoints if e.path == "/search").query_params == ["q"]
    assert sm.robots_disallow == ["/admin"] and sm.routes == ["https://shop.test/orders"]

    login = next(f for f in sm.forms if f.action == "https://shop.test/session")
    assert login.kinds == ["login"] and [x.name for x in login.fields] == ["email", "password", "csrf_token"]
    assert next(e for e in sm.endpoints if e.label() == "POST /session").body_params == ["email", "password", "csrf_token"]
    assert sm.flow("login").endpoints == ["POST /session"]
    assert "* /api/cart/items" in sm.flow("basket").endpoints and "POST /api/checkout" in sm.flow("checkout").endpoints

    facts = sm.facts()
    for f in (Feature.LOGIN, Feature.CHECKOUT, Feature.API, Feature.SEARCH, Feature.FORMS, Feature.JWT):
        assert facts.has(f), f
    assert not facts.has(Feature.CHATBOT)
    assert sm.features["JWT"] == ["cookie token holds a JWT"]

    cookies = {c.name: c for c in sm.cookies}
    assert cookies["session"].http_only and cookies["session"].same_site == "Lax" and not cookies["session"].secure
    assert {t.name for t in sm.tech} >= {"nginx", "Express", "Express (Node.js)"} - {"Express (Node.js)"}
    assert "cdn.other.test" in sm.external_hosts and "elsewhere.test" in sm.external_hosts


def test_http_crawl_safety(ctx_factory):
    ctx = ctx_factory()
    shop = FakeShop()
    sm = _recon(ctx, shop)

    sent = [u for _, u in shop.requests]
    assert all(m == "GET" for m, _ in shop.requests)
    for never in ("/account/delete", "/logout", "/static/logo.png", "/admin", "/redirect"):
        assert not any(urlpath(u).startswith(never) for u in sent), never
    assert not any("elsewhere.test" in u or "evil.test" in u or "cdn.other.test" in u for u in sent)

    reasons = {s.url: s.reason for s in sm.skipped}
    assert "state-changing" in reasons["https://shop.test/account/delete"]
    assert "excluded by scope" in reasons["https://shop.test/logout"]  # scope.excluded_paths has /logout
    assert "off-scope URL" in reasons["https://shop.test/redirect?to=https://evil.test/"]
    assert "evil.test" in reasons["https://shop.test/moved"]  # the redirect hop was refused by the guard

    blocked = ctx.audit.events(ctx.run_id, "blocked")
    assert [b["target"] for b in blocked] == ["https://evil.test/landing"]
    kinds = [e["kind"] for e in ctx.audit.events(ctx.run_id)]
    assert "recon_start" in kinds and "recon_end" in kinds


def urlpath(u: str) -> str:
    return httpx.URL(u).path


def test_site_map_file_has_no_secrets(ctx_factory):
    ctx = ctx_factory()
    _recon(ctx, FakeShop())
    raw = (ctx.run_dir / "sitemap.json").read_text(encoding="utf-8")
    for secret in ("SECRETCSRF123", "s3ss10nvalue99", JWT):
        assert secret not in raw
    sm = SiteMap.load(ctx.run_dir / "sitemap.json")
    assert sm.run_id == ctx.run_id and sm.finished_at is not None


def test_recon_stops_cleanly_on_budget(ctx_factory):
    ctx = ctx_factory(make_scope(limits={"rps": 50, "max_requests": 4, "max_runtime_min": 60}))
    sm = _recon(ctx, FakeShop())
    assert any("stopped early" in n for n in sm.notes)
    assert len(ctx.audit.events(ctx.run_id, "request")) == 4


def test_page_limit_is_noted(ctx_factory):
    ctx = ctx_factory()
    sm = _recon(ctx, FakeShop(), limits=ReconLimits(max_pages=2))
    assert len(sm.pages) == 2 and any("page limit (2)" in n for n in sm.notes)


def test_planner_uses_recon_facts(ctx_factory):
    scope = make_scope(test_accounts=[
        {"role": "user", "username_env": "U1", "password_env": "P1"},
        {"role": "user", "username_env": "U2", "password_env": "P2"},
    ])  # fmt: skip
    ctx = ctx_factory(scope)
    sm = _recon(ctx, FakeShop())
    plan = plan_checks(scope, sm.facts(), env={"U1": "a", "P1": "b", "U2": "c", "P2": "d"})
    assert {"C2.1", "C3.1", "C4.1", "C2.10"} <= set(plan.to_run)  # login, 2 users, checkout, JWT
    na = {o.check_id: o.reason for o in plan.by_status(OutcomeStatus.NOT_APPLICABLE)}
    assert "chatbot" in na["C10.1"]


# -- against the running lab ---------------------------------------------------------------


def _lab_up() -> bool:
    from seccheck.lab import setup as lab

    try:
        return all(s.up for s in run(lab.status()))
    except Exception:  # noqa: BLE001
        return False


lab_only = pytest.mark.skipif(not _lab_up(), reason="lab not running (seccheck lab up)")


def _lab_secrets() -> list[str]:
    from seccheck.lab.setup import load_env_file

    env = load_env_file(LAB / ".env.lab")
    # Juice Shop's own test users have random passwords; DVWA's and Juice Shop's built-in ones are
    # common words that legitimately appear in a site map ("password" is a field name).
    return [env[k] for k in ("SC_JS_PASS1", "SC_JS_PASS2") if env.get(k)]


def _check_juice_site_map(sm: SiteMap) -> None:
    login, basket = sm.flow("login"), sm.flow("basket")
    assert "POST /rest/user/login" in login.endpoints
    assert any(r.endswith("#/login") for r in login.routes)
    assert {"GET /rest/basket/{param}", "POST /rest/basket/{param}/checkout"} <= set(basket.endpoints)
    assert any(r.endswith("#/basket") for r in basket.routes)
    api = {e.path for e in sm.api_endpoints()}
    assert {"/api/Products", "/api/BasketItems", "/api/Users", "/rest/products/search"} <= api
    facts = sm.facts()
    for f in (Feature.LOGIN, Feature.REGISTRATION, Feature.PASSWORD_RESET, Feature.CHECKOUT, Feature.COUPONS, Feature.API):
        assert facts.has(f), f


@pytest.mark.lab
@lab_only
def test_juice_shop_site_map_http(ctx_factory):
    from seccheck.models.scope import load_scope

    ctx = ctx_factory(load_scope(LAB / "scope.juiceshop.yaml"), resolver=None)
    sm = run(run_recon(ctx, browser=False))
    _check_juice_site_map(sm)
    raw = (ctx.run_dir / "sitemap.json").read_text(encoding="utf-8")
    assert not any(s in raw for s in _lab_secrets())


@pytest.mark.lab
@pytest.mark.browser
@lab_only
def test_juice_shop_site_map_browser(ctx_factory):
    from seccheck.models.scope import load_scope

    ctx = ctx_factory(load_scope(LAB / "scope.juiceshop.yaml"), resolver=None)
    sm = run(run_recon(ctx, browser=True, limits=ReconLimits(max_pages=30, settle_s=1.5)))
    _check_juice_site_map(sm)
    assert len(sm.pages) >= 20  # client-side routes were visited
    assert any("xhr" in e.sources for e in sm.endpoints)
    kinds = {k for f in sm.forms for k in f.kinds}
    assert {"login", "registration", "password_reset", "upload"} <= kinds
    assert sm.facts().has(Feature.FILE_UPLOAD) and any(t.name == "Angular" for t in sm.tech)
    # Recon only reads: nothing but GET/HEAD/OPTIONS went out; anything else the page tried was refused.
    sent = ctx.audit.events(ctx.run_id, "request")
    assert sent and all(e["method"] in ("GET", "HEAD", "OPTIONS") for e in sent)
    raw = (ctx.run_dir / "sitemap.json").read_text(encoding="utf-8")
    assert not any(s in raw for s in _lab_secrets())


@pytest.mark.lab
@lab_only
def test_dvwa_site_map_http(ctx_factory):
    from seccheck.models.scope import load_scope

    ctx = ctx_factory(load_scope(LAB / "scope.dvwa.yaml"), resolver=None)
    sm = run(run_recon(ctx, browser=False))
    login = next(f for f in sm.forms if "login" in f.kinds)
    assert [x.name for x in login.fields] == ["username", "password", "user_token"]
    assert sm.facts().has(Feature.LOGIN) and {"PHP", "Apache"} <= {t.name for t in sm.tech}
    assert {c.name for c in sm.cookies} >= {"PHPSESSID", "security"}


def test_links_that_redirect_and_written_out_form_methods_are_kept(ctx_factory):
    page = """<a href="/away?to=https://partner.test/x">p</a> <a href="/list?page=2">l</a>
      <form action="/profile" method="get"><input name="a"></form><form action="/script-form"><input name="b"></form>"""

    def site(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/away":
            return httpx.Response(302, headers={"location": request.url.params["to"]})
        return httpx.Response(200, headers={"content-type": "text/html"}, text=page if request.url.path == "/" else "<p>x</p>")

    sm = run(run_recon(ctx_factory(make_scope()), browser=False, transport=httpx.MockTransport(site)))
    away = next(e for e in sm.endpoints if e.path == "/away")
    assert away.query_params == ["to"] and away.examples == ["https://shop.test/away?to=https://partner.test/x"]
    assert {f.action: f.explicit_method for f in sm.forms} == {
        "https://shop.test/profile": True, "https://shop.test/script-form": False}  # fmt: skip
