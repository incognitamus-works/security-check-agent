"""The logged-in crawl (B13a): signing in, what it finds, and what it must never do.

Done when: the site map includes pages found only after login. Checked offline
in HTTP mode (a mock shop) and in Chromium (a local server), and on the lab
(Juice Shop's token login, DVWA's classic form with a CSRF token).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from seccheck.recon import ReconLimits, SiteMap, run_recon
from seccheck.recon.login import asks_second_factor, shows_logout
from seccheck.safety import HarmGate
from tests.conftest import FakeResolver, make_scope
from tests.test_recon import lab_only, run

LAB = Path(__file__).resolve().parents[1] / "lab"
USER, PASSWORD = "alice@shop.test", "pw-Alice-77"
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXZhbHVl"
ENV = {"U1": USER, "P1": PASSWORD, "AU": "root@shop.test", "AP": "pw-Root-99"}
USER_ACCOUNT = {"role": "user", "username_env": "U1", "password_env": "P1"}
ADMIN_ACCOUNT = {"role": "admin", "username_env": "AU", "password_env": "AP"}

LOGIN_FORM = """<form action="/session/login" method="post"><input name="email" type="email">
<input name="password" type="password"><button>Log in</button></form>"""


class Shop:
    """Logged out: a home page and a login. Logged in: orders, settings, and links that must not be followed."""

    def __init__(self, *, token: bool = True, accept: bool = True, otp: bool = False):
        self.token, self.accept, self.otp = token, accept, otp
        self.requests: list[tuple[str, str, bool]] = []  # method, path, signed in
        self.auth_hosts: set[str] = set()

    def respond(self, method: str, path: str, headers, body: str) -> tuple[int, dict[str, str], str]:
        cookie, auth = headers.get("cookie", ""), headers.get("authorization", "")
        signed_in = "session=signed-in-1" in cookie or auth == f"Bearer {TOKEN}"
        self.requests.append((method, path, signed_in))
        if auth:
            self.auth_hosts.add(headers.get("host", ""))
        html = {"Content-Type": "text/html"}
        if path == "/session/login" and method == "POST":
            data = json.loads(body) if body.startswith("{") else {k: v[0] for k, v in parse_qs(body).items()}
            if not self.accept or (data.get("email"), data.get("password")) != (USER, PASSWORD):
                return 401, html, LOGIN_FORM
            if self.otp:
                return 200, html, '<form action="/x" method="post"><input name="otp_code"></form>'
            out = {**html, "Set-Cookie": "session=signed-in-1; Path=/; HttpOnly"}
            if self.token:
                return 200, {**out, "Content-Type": "application/json"}, json.dumps({"token": TOKEN})
            return 200, out, '<a href="/">home</a> <a href="/bye/sign-out">Sign out</a>'
        if path == "/":
            links = ' <a href="/orders">Orders</a> <a href="/bye/sign-out">Sign out</a>' if signed_in else ""
            return 200, html, f'<title>Shop</title><a href="/login">Log in</a> <a href="/settings">Settings</a>{links}'
        if path == "/login":
            return 200, html, "<title>Log in</title>" + ("" if signed_in else LOGIN_FORM)
        if path in ("/orders", "/settings", "/orders/7"):
            if not signed_in:
                return 403, html, "log in first"
            return 200, html, {
                "/orders": f'<title>Orders of {USER}</title><a href="/orders/7">7</a> <a href="/orders/7/cancel">x</a>',
                "/orders/7": "<title>Order</title><script>fetch('/api/invoices')</script>",
                "/settings": '<title>Settings</title><a href="/newsletter/enable">Get mail</a>',
            }[path]
        return 404, html, "not found"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        status, headers, body = self.respond(
            request.method, request.url.path, request.headers, request.content.decode())  # fmt: skip
        return httpx.Response(status, headers=headers, text=body)

    def paths(self, signed_in: bool | None = None) -> set[str]:
        return {p for _, p, s in self.requests if signed_in is None or s is signed_in}


def crawl(ctx_factory, shop, *, accounts=(USER_ACCOUNT,), env=ENV, **kw) -> tuple[SiteMap, object]:
    ctx = ctx_factory(make_scope(test_accounts=list(accounts)))
    sm = run(run_recon(ctx, transport=httpx.MockTransport(shop), env=env, gate=HarmGate(ctx), **kw))
    return sm, ctx


def posts(shop) -> list[str]:
    return [p for m, p, _ in shop.requests if m != "GET"]


def assert_no_secrets(ctx) -> None:
    raw = (ctx.run_dir / "sitemap.json").read_text(encoding="utf-8")
    raw += "".join(str(dict(e)) for e in ctx.audit.events(ctx.run_id, "recon_login"))
    for secret in (USER, PASSWORD, TOKEN, "signed-in-1"):
        assert secret not in raw


@pytest.mark.parametrize("token", [True, False], ids=["token", "cookie"])
def test_finds_pages_only_after_login(ctx_factory, token):
    shop = Shop(token=token)
    sm, ctx = crawl(ctx_factory, shop)
    assert sm.logged_in
    by_path = {httpx.URL(p.url).path: p for p in sm.pages}
    assert {httpx.URL(p.url).path for p in sm.login_only_pages()} == {"/orders", "/orders/7", "/settings"}
    assert by_path["/orders"].logged_in and by_path["/orders"].status == 200
    assert (by_path["/settings"].status, by_path["/settings"].status_logged_in) == (403, 200)  # refused, then opened
    assert not by_path["/"].logged_in and len(by_path) == len(sm.pages)  # no page listed twice
    assert next(e for e in sm.endpoints if e.path == "/api/invoices").logged_in
    assert posts(shop) == ["/session/login"]
    assert_no_secrets(ctx)


def test_logged_in_crawl_follows_nothing_that_acts(ctx_factory):
    shop = Shop()
    sm, _ = crawl(ctx_factory, shop)
    assert not shop.paths() & {"/bye/sign-out", "/orders/7/cancel", "/newsletter/enable"}
    reasons = {httpx.URL(s.url).path: s.reason for s in sm.skipped}
    assert "logout" in reasons["/bye/sign-out"] and "state-changing" in reasons["/orders/7/cancel"]
    assert "may change the test account" in reasons["/newsletter/enable"]
    assert len(sm.skipped) == len({(s.url, s.reason) for s in sm.skipped})


def test_token_stays_on_the_target_origin(ctx_factory):
    shop = Shop()
    respond = shop.respond

    def with_api_link(method, path, headers, body):
        status, out, text = respond(method, path, headers, body)
        return status, out, text + ('<a href="https://api.shop.test/docs">docs</a>' if path == "/" else "")

    shop.respond = with_api_link
    crawl(ctx_factory, shop)
    assert "/docs" in shop.paths() and shop.auth_hosts == {"shop.test"}


@pytest.mark.parametrize(
    "shop, kw, note",
    [
        (Shop(accept=False), {}, "login failed"),
        (Shop(), {"login": False}, None),
        (Shop(), {"env": {}}, "no user test account"),
        (Shop(), {"accounts": (ADMIN_ACCOUNT,)}, "no user test account"),  # never crawls as admin
    ],
    ids=["refused", "switched-off", "no-credentials", "admin-only"],
)
def test_stays_logged_out(ctx_factory, shop, kw, note):
    sm, ctx = crawl(ctx_factory, shop, **kw)
    assert not sm.logged_in and not any(p.logged_in for p in sm.pages) and shop.paths(signed_in=True) == set()
    assert any(note in n for n in sm.notes) if note else not any("logged out only" in n for n in sm.notes)
    assert posts(shop) == (["/session/login"] if note == "login failed" else [])  # one attempt, no retries
    assert_no_secrets(ctx)


def test_anonymous_cookie_is_not_a_login(ctx_factory):
    shop = Shop(accept=False)
    respond = shop.respond

    def cookie_for_everyone(method, path, headers, body):
        status, out, text = respond(method, path, headers, body)
        return (200 if method == "POST" else status), {**out, "Set-Cookie": "session=anon-visitor-9; Path=/"}, text

    shop.respond = cookie_for_everyone
    sm, _ = crawl(ctx_factory, shop)
    assert not sm.logged_in and any("still shows its login form" in n for n in sm.notes)


def test_budget_ends_the_logged_in_crawl(ctx_factory):
    shop = Shop()
    ctx = ctx_factory(make_scope(test_accounts=[USER_ACCOUNT], limits={"rps": 50, "max_requests": 8, "max_runtime_min": 60}))
    sm = run(run_recon(ctx, transport=httpx.MockTransport(shop), env=ENV, gate=HarmGate(ctx)))
    assert len(shop.requests) == 8 and any("stopped early" in n for n in sm.notes)


def test_page_signals():
    assert shows_logout('<a href="/logout.php">x</a>', "https://s.test/") and shows_logout(
        '<form action="/users/sign_out" method="post"></form>', "https://s.test/")  # fmt: skip
    assert not shows_logout('<a href="/blogout-news">x</a>', "https://s.test/")
    assert asks_second_factor("", "https://s.test/#/2fa/enter")
    assert not asks_second_factor('<input name="q" type="search">', "https://s.test/home")


# -- in Chromium, against a local server --------------------------------------------------

SPA_LOGIN = """<title>Log in</title><input type="search" name="q"><div><input id="email" type="text">
<input id="pw" type="password"><button onclick="go()">Log in</button></div><script>
fetch('/api/track', {method: 'POST', body: 'hello'}).catch(() => {});
async function go() {
  const r = await fetch('/session/login', {method: 'POST', body: JSON.stringify({email: email.value, password: pw.value})});
  if (!r.ok) return;
  localStorage.setItem('token', (await r.json()).token); location.href = '/';
}</script>"""
GET_LOGIN = """<title>Log in</title><form action="/session/check"><input name="email"><input name="password" type="password">
<button>Log in</button></form>"""


async def _serve(shop: Shop, login_html: str | None):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
            headers = {k.lower(): v for k, v in (ln.split(": ", 1) for ln in head[1:] if ": " in ln)}
            body = (await reader.readexactly(int(headers.get("content-length", 0)))).decode()
            method, path, _ = head[0].split(" ", 2)
            status, out, text = shop.respond(method, path, headers, body)
            if path == "/login" and login_html and LOGIN_FORM in text:
                text = login_html
            data = text.encode()
            lines = [f"HTTP/1.1 {status} X", f"Content-Length: {len(data)}", "Connection: close", *(f"{k}: {v}" for k, v in out.items())]
            writer.write("\r\n".join(lines).encode() + b"\r\n\r\n" + data)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


def browser_crawl(ctx_factory, shop, login_html=None):
    async def go():
        server = await _serve(shop, login_html)
        async with server:
            port = server.sockets[0].getsockname()[1]
            ctx = ctx_factory(make_scope(f"http://127.0.0.1:{port}", test_accounts=[USER_ACCOUNT]), resolver=FakeResolver())
            limits = ReconLimits(max_pages=10, settle_s=0.5, page_timeout_s=10)
            return await run_recon(ctx, browser=True, limits=limits, env=ENV, gate=HarmGate(ctx)), ctx

    return asyncio.run(go())


@pytest.mark.browser
@pytest.mark.parametrize("login_html", [None, SPA_LOGIN], ids=["form", "script"])
def test_browser_logs_in_through_the_sites_own_form(ctx_factory, login_html):
    shop = Shop(token=login_html is not None)
    sm, ctx = browser_crawl(ctx_factory, shop, login_html)
    assert sm.logged_in, sm.notes
    assert {httpx.URL(p.url).path for p in sm.login_only_pages()} == {"/orders", "/orders/7", "/settings"}
    assert any(e.path == "/api/invoices" and "xhr" in e.sources and e.logged_in for e in sm.endpoints)
    assert posts(shop) == ["/session/login"]  # the page's own tracking POST never got a permit
    assert not shop.paths() & {"/bye/sign-out", "/orders/7/cancel", "/newsletter/enable"}
    assert_no_secrets(ctx)


@pytest.mark.browser
@pytest.mark.parametrize(
    "shop, login_html, note",
    [
        (Shop(token=False, accept=False), None, "HTTP 401"),
        (Shop(token=False, otp=True), None, "second factor"),
        (Shop(token=False), GET_LOGIN, "password in the URL"),
    ],
    ids=["refused", "2fa", "get-form"],
)
def test_browser_login_that_does_not_work(ctx_factory, shop, login_html, note):
    sm, ctx = browser_crawl(ctx_factory, shop, login_html)
    assert not sm.logged_in and any(note in n for n in sm.notes), sm.notes
    assert len(posts(shop)) <= 1 and not any(PASSWORD in p for p in shop.paths())
    assert_no_secrets(ctx)


# -- against the running lab ---------------------------------------------------------------


def _lab_crawl(ctx_factory, name: str, max_pages: int):
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope

    env = load_env_file(LAB / ".env.lab")
    ctx = ctx_factory(load_scope(LAB / name), resolver=None)
    limits = ReconLimits(max_pages=max_pages, settle_s=1.0)
    sm = run(run_recon(ctx, browser=True, limits=limits, env=env, gate=HarmGate(ctx)))
    sent = [e for e in ctx.audit.events(ctx.run_id, "request") if e["method"] not in ("GET", "HEAD", "OPTIONS")]
    assert sm.logged_in, sm.notes
    assert len(sent) == 1 and "login" in sent[0]["target"]  # the login is the only write
    return sm, ctx, env


@pytest.mark.lab
@pytest.mark.browser
@lab_only
def test_juice_shop_logged_in(ctx_factory):
    sm, ctx, env = _lab_crawl(ctx_factory, "scope.juiceshop.yaml", 15)
    own_basket = next(e for e in sm.endpoints if e.path == "/rest/basket/{id}")
    assert own_basket.logged_in and 200 in own_basket.statuses  # the account's real basket id, seen in an XHR
    raw = (ctx.run_dir / "sitemap.json").read_text(encoding="utf-8")
    assert env["SC_JS_USER1"] not in raw and env["SC_JS_PASS1"] not in raw


@pytest.mark.lab
@pytest.mark.browser
@lab_only
def test_dvwa_logged_in(ctx_factory):
    sm, _, _ = _lab_crawl(ctx_factory, "scope.dvwa.yaml", 30)
    paths = {httpx.URL(p.url).path for p in sm.login_only_pages()}
    assert any(p.startswith("/vulnerabilities/sqli") for p in paths), paths
