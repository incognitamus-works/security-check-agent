"""Recon crawler (A2): walk the site, read its JS, and build the site map.

Two modes:

* **http**: fetch pages with the scoped httpx client and parse the HTML. Fast,
  no browser needed, but sees nothing a single-page app renders with JS.
* **browser**: load pages in the scoped headless Chromium (B2) through the
  scoping proxy, parse the *rendered* DOM, record the XHR/fetch/WebSocket
  requests the page makes, and visit the client-side routes found in its JS
  bundles (``#/login``, ``#/basket``...).

In both modes robots.txt, sitemap.xml and every in-scope script are fetched
with the scoped httpx client and scripts are scanned for API endpoints and
routes.

Recon only reads. It navigates with GET and never clicks or submits. Links are
checked before they are requested, and these are not followed:

* off-scope URLs (their hosts are listed as external),
* URLs that look state-changing (``looks_destructive``: delete, cancel, ...),
  logout links (both also in the languages of ``seccheck.language``), and anything the do-no-harm gate would need a permit for,
* static assets (images, fonts, styles),
* route templates with parameters (``order/:id``).

Requests a page makes on its own still go through the proxy, which refuses any
state-changing one without a gate permit (B3), so a page can't make recon
change anything.

If the scope has a user test account with its credentials set, and the site has
a login, the crawl is then repeated signed in (B13a, ``recon/login.py``). The
login itself is the one exception to "never submits", and goes through the
gate. While signed in, links whose words suggest that a GET does something
(``/newsletter/enable``) aren't followed either. Pages and endpoints first seen
in that second crawl are marked ``logged_in``.

Every URL, field name and title saved in the site map goes through the B5
redactor (token, key and PII patterns, plus each cookie value seen).
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from seccheck.evidence.redact import PLACEHOLDER_RE, Redactor, is_sensitive_name
from seccheck.language import coverage_note, page_language
from seccheck.recon import features as feat
from seccheck.recon import login as signin
from seccheck.recon import parse
from seccheck.recon.sitemap import (
    CookieInfo,
    Endpoint,
    Form,
    FormField,
    OAuthLink,
    Page,
    Script,
    SiteMap,
    Skipped,
    split_url,
)
from seccheck.safety.context import SafetyContext
from seccheck.safety.errors import BudgetExceededError, OutOfScopeError, RunStoppedError, UngatedActionError
from seccheck.safety.harm import looks_destructive, url_words
from seccheck.safety.net import make_http_client, tag
from seccheck.safety.permits import needs_permit

if TYPE_CHECKING:
    from seccheck.safety.gate import HarmGate

TOOL = "recon"

_ASSET_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|css|woff2?|ttf|eot|otf|map|mp4|webm|mp3|wav|ogg|pdf|zip|gz|tgz|rar|7z|exe|dmg|iso)$",
    re.I,
)
# Words in a link that suggest following it does something. Only matters while signed in, where a
# careless GET could change the test account; client-side routes (#/x) only render a view.
_ACTION_WORDS = frozenset({
    "save", "apply", "enable", "disable", "activate", "approve", "confirm", "subscribe", "redeem", "claim",
    "send", "resend", "add", "buy", "pay", "submit", "accept", "reject", "update", "toggle", "generate", "revoke",
    "transfer", "withdraw", "publish", "unpublish", "install", "vote",
})  # fmt: skip
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*$")
_XHR_TYPES = {"xhr", "fetch", "websocket", "eventsource"}


@dataclass
class ReconLimits:
    max_pages: int = 60  # per crawl: the logged-in crawl gets the same number again
    max_depth: int = 4
    max_scripts: int = 25
    max_script_bytes: int = 8 * 1024 * 1024
    page_timeout_s: float = 20.0
    settle_s: float = 2.5  # extra wait per page for client-side rendering and XHRs


@dataclass
class _State:
    sm: SiteMap
    redactor: Redactor
    seen: set[str] = field(default_factory=set)
    queue: deque[tuple[str, int, str]] = field(default_factory=deque)
    endpoints: dict[tuple[str | None, str, str], Endpoint] = field(default_factory=dict)
    scripts_done: set[str] = field(default_factory=set)
    routes_raw: list[str] = field(default_factory=list)
    hash_routing: bool = False
    js_websocket: bool = False
    js_jwt: bool = False
    jwt_cookies: set[str] = field(default_factory=set)
    platforms: set[str] = field(default_factory=set)
    cookies: dict[tuple[str, str, str], CookieInfo] = field(default_factory=dict)
    external: set[str] = field(default_factory=set)
    stopped: str | None = None
    visits: int = 0  # pages loaded in the current crawl
    tried: list[tuple[str, int, str]] = field(default_factory=list)  # everything taken from the queue
    later: deque[tuple[str, int, str]] = field(default_factory=deque)  # known URLs, once new ones run out
    logged_in: bool = False  # in the logged-in crawl


def _norm(url: str, keep_route_fragment: bool) -> str:
    """Key for 'already seen': drop the fragment unless it's a client-side route (#/x)."""
    p = urlsplit(url)
    frag = p.fragment if keep_route_fragment and p.fragment.startswith("/") else ""
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query, frag))


class Recon:
    def __init__(
        self,
        ctx: SafetyContext,
        *,
        browser: bool = False,
        limits: ReconLimits | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        redactor: Redactor | None = None,
        env: Mapping[str, str] | None = None,
        gate: HarmGate | None = None,
        login: bool = True,
    ):
        self.ctx = ctx
        self.browser = browser
        self.limits = limits or ReconLimits()
        self._transport = transport  # tests only: a mock behind the guarded transport
        # Pattern rules plus every cookie value seen. The test account's credentials are added at
        # login, unless they are a plain word: a common-word password (DVWA's admin uses
        # "password") would otherwise wipe that word out of field names and paths.
        self.redactor = redactor or Redactor()
        self.env = dict(env or {})
        self.gate = gate
        self.login = login
        self._auth_headers: dict[str, str] = {}  # HTTP mode, signed in; sent to the target's origin only

    # -- public -----------------------------------------------------------------------

    async def run(self) -> SiteMap:
        ctx = self.ctx
        sm = SiteMap(
            target=self.redactor.url(ctx.scope.target),
            run_id=ctx.run_id,
            started_at=datetime.now(UTC),
            mode="browser" if self.browser else "http",
        )
        st = _State(sm=sm, redactor=self.redactor)
        ctx.audit.event(ctx.run_id, "recon_start", tool=TOOL, detail={"mode": sm.mode, **self.limits.__dict__})
        async with make_http_client(ctx, inner=self._transport, tool=TOOL) as client:
            await self._robots_and_sitemap(client, st)
            self._enqueue(st, ctx.scope.target, 0, "start")
            if self.browser:
                await self._crawl_browser(client, st)
            else:
                await self._crawl_http(client, st)
        self._finish(st)
        if self._can_log_in(st):
            await self._logged_in_crawl(st)
            self._finish(st)
        ctx.audit.event(
            ctx.run_id, "recon_end", tool=TOOL,
            detail={"pages": len(sm.pages), "endpoints": len(sm.endpoints), "stopped": st.stopped,
                    "logged_in": sm.logged_in, "login_only_pages": len(sm.login_only_pages())},
        )  # fmt: skip
        return sm

    # -- logged-in crawl (B13a) ---------------------------------------------------------

    def _can_log_in(self, st: _State) -> bool:
        if not self.login or self.gate is None or st.stopped or not self.ctx.scope.test_accounts:
            return False
        if st.sm.flow("login") is None:
            return False
        if signin.pick_account(self.ctx.scope, self.env) is None:
            st.sm.notes.append("crawled logged out only: no user test account has its credentials set")
            return False
        return True

    async def _logged_in_crawl(self, st: _State) -> None:
        cred = signin.pick_account(self.ctx.scope, self.env)
        gate = self.gate
        assert cred is not None and gate is not None  # _can_log_in
        for secret in (cred.username, cred.password):
            if not secret.isalpha():
                self.redactor.learn(secret)

        def begin(result: signin.LoginResult) -> bool:
            self.ctx.audit.event(self.ctx.run_id, "recon_login", tool=TOOL, detail={"ok": result.ok, "reason": result.reason})
            if not result.ok:
                st.sm.notes.append(f"crawled logged out only: login failed ({self.redactor.text(result.reason)})")
                return False
            st.sm.logged_in = st.logged_in = True
            st.visits = 0
            st.seen.clear()
            st.queue.clear()
            st.later = deque(st.tried)
            self._enqueue(st, self.ctx.scope.target, 0, "start")
            return True

        # A new client (empty cookie jar), and in browser mode a new browser: nothing carries over
        # from the anonymous session.
        async with make_http_client(self.ctx, inner=self._transport, tool=TOOL) as client:
            if self.browser:
                url = signin.login_page(st.sm)
                if url is None:
                    st.sm.notes.append("crawled logged out only: found no login form to fill in")
                    return

                async def sign_in(page: Any) -> signin.LoginResult:
                    return await signin.browser_login(
                        self.ctx, gate, page, url, cred,
                        timeout_s=self.limits.page_timeout_s, settle_s=self.limits.settle_s,
                    )  # fmt: skip

                await self._crawl_browser(client, st, sign_in=sign_in, begin=begin)
                return
            try:
                result = await signin.http_login(self.ctx, gate, client, st.sm, self.env, cred)
            except (BudgetExceededError, RunStoppedError) as e:
                st.stopped = f"{type(e).__name__}: {e}"
                st.sm.notes.append(f"recon stopped early: {e}")
                return
            except (OutOfScopeError, UngatedActionError, httpx.HTTPError) as e:
                result = signin.LoginResult(False, type(e).__name__)
            for name, value in result.headers.items():
                self.redactor.learn(value.removeprefix("Bearer "))
                self._auth_headers[name] = value
            for c in client.cookies.jar:
                self.redactor.learn(c.value or "")
            if begin(result):
                await self._crawl_http(client, st)
            self._auth_headers = {}

    # -- queue ------------------------------------------------------------------------

    def _next(self, st: _State) -> tuple[str, int, str] | None:
        while not st.queue and st.later:
            self._enqueue(st, *st.later.popleft())
        if not st.queue or st.visits >= self.limits.max_pages or st.stopped:
            return None
        item = st.queue.popleft()
        st.tried.append(item)
        return item

    def _add_page(self, st: _State, page: Page) -> None:
        st.visits += 1
        if st.logged_in:
            page.status_logged_in = page.status
            known = next((p for p in st.sm.pages if p.url == page.url), None)
            if known is not None:
                known.status_logged_in = page.status
                return
            page.logged_in = True
        st.sm.pages.append(page)

    def _skip_reason(self, url: str, logged_in: bool = False) -> str | None:
        p = urlsplit(url)
        if p.scheme not in ("http", "https"):
            return "not http(s)"
        route = p.fragment if p.fragment.startswith("/") else ""
        target = f"{p.path} {route}"
        if signin.is_logout(target):
            return "logout link: not followed"
        if looks_destructive(url) or looks_destructive(f"http://x{route}"):
            return "looks state-changing: not followed (R8)"
        if needs_permit("GET", url):
            return "would need a do-no-harm permit: not followed"
        if logged_in and url_words(f"{p.path} {p.query}") & _ACTION_WORDS:
            return "may change the test account: not followed while logged in"
        if _ASSET_RE.search(p.path):
            return "static asset"
        for _, v in parse_qsl(p.query):
            if v.lower().startswith(("http://", "https://", "//")) and not self.ctx.guard.check_url(
                v if not v.startswith("//") else f"{p.scheme}:{v}"
            ):
                return "points to an off-scope URL (redirect): not followed"
        return None

    def _enqueue(self, st: _State, url: str, depth: int, via: str) -> None:
        url = url.strip()
        if not url:
            return
        p = urlsplit(url)
        if p.scheme in ("http", "https") and not p.path:
            url = urlunsplit((p.scheme, p.netloc, "/", p.query, p.fragment))  # https://x.test -> https://x.test/
        decision = self.ctx.guard.check_url(url)
        if not decision:
            self._out_of_scope(st, url, decision.reason or "out of scope")
            return
        key = _norm(url, keep_route_fragment=self.browser)
        if key in st.seen:
            return
        st.seen.add(key)
        reason = self._skip_reason(url, st.logged_in)
        if reason:
            if reason not in ("static asset", "not http(s)"):
                st.sm.skipped.append(Skipped(url=self.redactor.url(url), reason=reason))
            return
        if depth > self.limits.max_depth:
            return
        st.queue.append((url, depth, via))

    def _out_of_scope(self, st: _State, url: str, reason: str) -> None:
        """An off-scope host goes on the external list; an excluded path on an allowed host is a skip."""
        p = urlsplit(url)
        if p.scheme not in ("http", "https", "ws", "wss") or not p.hostname:
            return
        scheme = {"ws": "http", "wss": "https"}.get(p.scheme, p.scheme)
        try:
            port = p.port
        except ValueError:
            port = None
        if self.ctx.guard.check_parts(scheme, p.hostname, port, "/"):
            key = _norm(url, keep_route_fragment=False)
            if key not in st.seen:
                st.seen.add(key)
                st.sm.skipped.append(Skipped(url=self.redactor.url(url), reason=f"excluded by scope: {reason}"))
        else:
            st.external.add(p.hostname.lower())

    # -- robots / sitemap -------------------------------------------------------------

    async def _robots_and_sitemap(self, client: httpx.AsyncClient, st: _State) -> None:
        origin = self._origin()
        sitemaps = [f"{origin}/sitemap.xml"]
        r = await self._get(client, st, f"{origin}/robots.txt")
        if r is not None and r.status_code == 200 and "html" not in r.headers.get("content-type", ""):
            disallow, extra = parse.parse_robots(r.text)
            st.sm.robots_disallow = [self.redactor.text(d) for d in disallow][:200]
            for d in disallow:
                if d.startswith("/") and "*" not in d:
                    self._endpoint(st, None, urljoin(origin, d), "robots")
            sitemaps += [s for s in extra if self.ctx.guard.check_url(s)]
        for sm_url in dict.fromkeys(sitemaps):
            r = await self._get(client, st, sm_url)
            if r is not None and r.status_code == 200 and "xml" in r.headers.get("content-type", ""):
                for loc in parse.parse_sitemap(r.text)[: self.limits.max_pages]:
                    self._enqueue(st, loc, 1, "sitemap")

    def _origin(self) -> str:
        p = urlsplit(self.ctx.scope.target)
        return f"{p.scheme}://{p.netloc}"

    # -- HTTP mode ---------------------------------------------------------------------

    async def _get(self, client: httpx.AsyncClient, st: _State, url: str) -> httpx.Response | None:
        if st.stopped:
            return None
        try:
            same_origin = url.lower().startswith(self._origin().lower() + "/")
            r = await client.get(url, headers=self._auth_headers if same_origin else {}, extensions=tag(None))
        except (BudgetExceededError, RunStoppedError) as e:
            st.stopped = f"{type(e).__name__}: {e}"
            st.sm.notes.append(f"recon stopped early: {e}")
            return None
        except (OutOfScopeError, UngatedActionError) as e:
            st.sm.skipped.append(Skipped(url=self.redactor.url(url), reason=self.redactor.text(str(e))[:300]))
            if "client_id=" in str(e):  # it sent us on to a sign-in service, which is off scope
                self._oauth(st, url, "redirect")
            return None
        except httpx.HTTPError as e:
            st.sm.notes.append(f"{self.redactor.url(url)}: {type(e).__name__}")
            return None
        for hop in [*r.history, r]:
            self._cookies_from_headers(st, hop)
            feat.tech_from_headers(hop.headers, lambda n, ev: feat.merge_tech(st.sm.tech, n, ev))
        return r

    def _cookies_from_headers(self, st: _State, r: httpx.Response) -> None:
        for raw in r.headers.get_list("set-cookie"):
            first, *attrs = [a.strip() for a in raw.split(";")]
            name, _, value = first.partition("=")
            a = {k.lower(): v for k, _, v in (x.partition("=") for x in attrs)}
            info = CookieInfo(
                name=name, domain=a.get("domain", r.url.host), path=a.get("path", "/"),
                secure="secure" in a, http_only="httponly" in a, same_site=a.get("samesite", ""),
                seen_on=self.redactor.url(str(r.url)),
            )  # fmt: skip
            self._add_cookie(st, info, value)

    def _add_cookie(self, st: _State, info: CookieInfo, value: str) -> None:
        if value:
            self.redactor.learn(value)  # never stored, but scrubbed wherever else it shows up
            if _JWT_RE.match(value):
                st.jwt_cookies.add(info.name)
        st.cookies.setdefault((info.name, info.domain, info.path), info)

    async def _crawl_http(self, client: httpx.AsyncClient, st: _State) -> None:
        while (item := self._next(st)) is not None:
            url, depth, via = item
            r = await self._get(client, st, url)
            if r is None:
                continue
            ctype = r.headers.get("content-type", "")
            final = str(r.url)
            title = self.redactor.text(parse.parse_html(r.text, final).title) if "html" in ctype else ""
            self._add_page(st, Page(
                url=self.redactor.url(final), status=r.status_code, title=title, content_type=ctype.split(";")[0],
                depth=depth, via="redirect" if r.history else via,
            ))  # fmt: skip
            if "html" in ctype:
                await self._handle_html(client, st, r.text, final, depth)
            else:
                self._endpoint(st, "GET", final, "html", status=r.status_code, ctype=ctype)

    # -- shared page handling ------------------------------------------------------------

    async def _handle_html(self, client: httpx.AsyncClient, st: _State, html: str, url: str, depth: int) -> None:
        page = parse.parse_html(html, url)
        if not st.logged_in and (lang := page_language(page.text, page.lang)):  # the second crawl sees the same pages again
            st.sm.languages[lang] = st.sm.languages.get(lang, 0) + 1
        if page.meta_generator:
            feat.merge_tech(st.sm.tech, page.meta_generator.split(" ")[0], f"meta generator: {page.meta_generator}")
        st.platforms |= feat.tech_from_text(
            " ".join([*page.attributes_seen, *page.scripts, html[:200_000]]), lambda n, ev: feat.merge_tech(st.sm.tech, n, ev), "HTML"
        )
        for pf in page.forms:
            self._form(st, pf, url)
        for js in page.inline_scripts:
            self._scan_js(st, js)
        for src in page.scripts:
            await self._script(client, st, src)
        for link in page.links:
            if parse.is_oauth_start(link):
                self._oauth(st, link, "link")
            if parse.names_redirect(link) and self.ctx.guard.check_url(link):
                self._endpoint(st, "GET", link, "html")  # visiting it only records where it leads, not the link itself
            self._enqueue(st, link, depth + 1, "link")
        self._enqueue_routes(st)

    def _oauth(self, st: _State, url: str, source: str) -> None:
        # A placeholder holds a "#", which would cut off every parameter after it.
        link = OAuthLink(url=PLACEHOLDER_RE.sub("redacted", self.redactor.url(url)), source=source)
        if link not in st.sm.oauth_links and len(st.sm.oauth_links) < 20:
            st.sm.oauth_links.append(link)

    def _form(self, st: _State, pf: parse.ParsedForm, page_url: str) -> None:
        form = Form(
            page=self.redactor.url(page_url),
            action=self.redactor.url(pf.action) if pf.action else None,
            method=pf.method,
            enctype=pf.enctype,
            explicit_method=pf.explicit_method,
            button=self.redactor.text(pf.button)[:80],
            fields=[FormField(name=self.redactor.text(f.name), type=f.type, required=f.required, hint=self.redactor.text(f.hint))
                    for f in pf.fields],
        )  # fmt: skip
        sig = (form.page.split("#")[0], form.action, form.method, tuple((f.name, f.type) for f in form.fields))
        if any((f.page.split("#")[0], f.action, f.method, tuple((x.name, x.type) for x in f.fields)) == sig for f in st.sm.forms):
            return  # the same form on every page or route (a header search box, ...)
        st.sm.forms.append(form)
        if pf.action and self.ctx.guard.check_url(pf.action):
            e = self._endpoint(st, pf.method, pf.action, "form")
            names = [f.name for f in form.fields if f.name]
            target = e.query_params if pf.method == "GET" else e.body_params
            target += [n for n in names if n not in target]

    async def _script(self, client: httpx.AsyncClient, st: _State, src: str) -> None:
        key = _norm(src, keep_route_fragment=False)
        if key in st.scripts_done:
            return
        st.scripts_done.add(key)
        decision = self.ctx.guard.check_url(src)
        if not decision:
            self._out_of_scope(st, src, decision.reason or "out of scope")
            return
        if len(st.sm.scripts) >= self.limits.max_scripts:
            st.sm.notes.append(f"script limit ({self.limits.max_scripts}) reached; later scripts not scanned")
            return
        r = await self._get(client, st, src)
        if r is None or r.status_code != 200:
            return
        body = r.content[: self.limits.max_script_bytes]
        js = body.decode("utf-8", errors="replace")
        n_endpoints, n_routes = self._scan_js(st, js)
        st.sm.scripts.append(
            Script(url=self.redactor.url(str(r.url)), bytes=len(r.content), sha256=hashlib.sha256(r.content).hexdigest(),
                   endpoints=n_endpoints, routes=n_routes)
        )  # fmt: skip
        st.platforms |= feat.tech_from_text(js[:2_000_000], lambda n, ev: feat.merge_tech(st.sm.tech, n, ev), "JS bundle")

    def _scan_js(self, st: _State, js: str) -> tuple[int, int]:
        origin = self._origin()
        eps = parse.js_endpoints(js)
        for e in eps:
            ep = self._endpoint(st, e.method, origin + e.path.replace("{param}", "%7Bparam%7D"), "js")
            ep.body_params += [b for b in e.body if b not in ep.body_params]
            for name, value in e.values:
                if not is_sensitive_name(name):
                    ep.body_values.setdefault(name, self.redactor.text(value))
        for url in parse.js_oauth_links(js):
            self._oauth(st, url, "js")
        routes = parse.js_routes(js)
        for r in routes:
            if r not in st.routes_raw:
                st.routes_raw.append(r)
        st.hash_routing |= parse.uses_hash_routing(js)
        st.js_websocket |= parse.js_mentions_websocket(js)
        st.js_jwt |= parse.js_mentions_jwt(js)
        return len(eps), len(routes)

    def _route_url(self, st: _State, route: str) -> str:
        origin = self._origin()
        return f"{origin}/#/{route}" if st.hash_routing else f"{origin}/{route}"

    def _enqueue_routes(self, st: _State) -> None:
        if not self.browser:
            return
        for r in st.routes_raw:
            if ":" not in r:
                self._enqueue(st, self._route_url(st, r), 1, "route")

    # -- endpoints ----------------------------------------------------------------------

    def _endpoint(
        self, st: _State, method: str | None, url: str, source: str, *, status: int | None = None, ctype: str = ""
    ) -> Endpoint:
        red = self.redactor.url(url).replace("%7Bparam%7D", "{param}")
        host, path, params = split_url(red)
        key = (method, host, path)
        e = st.endpoints.get(key)
        if e is None:
            e = st.endpoints[key] = Endpoint(method=method, path=path, host=host, logged_in=st.logged_in)
        for q in params:
            if q not in e.query_params:
                e.query_params.append(q)
        if source not in e.sources:
            e.sources.append(source)
        if status is not None and status not in e.statuses:
            e.statuses.append(status)
        ct = ctype.split(";")[0].strip().lower()
        if ct and ct not in e.content_types:
            e.content_types.append(ct)
        if "{param}" not in red and red not in e.examples and len(e.examples) < 3:
            e.examples.append(red)
        e.api = e.api or bool(parse.API_PREFIX_RE.match(path)) or any(
            x in ct for x in ("json", "xml", "graphql")
        ) or source in ("websocket",)
        return e

    # -- browser mode ---------------------------------------------------------------------

    async def _crawl_browser(
        self, client: httpx.AsyncClient, st: _State, *,
        sign_in: Callable[[Any], Awaitable[signin.LoginResult]] | None = None,
        begin: Callable[[signin.LoginResult], bool] | None = None,
    ) -> None:
        """One crawl in a fresh browser. With ``sign_in``, log in first and only go on if ``begin`` says so."""
        from seccheck.safety.proxy import ScopingProxy
        from seccheck.tools.browser import scoped_browser

        seen_requests: list[tuple[str, str, str]] = []
        statuses: dict[tuple[str, str], tuple[int, str]] = {}

        def on_request(req: Any) -> None:
            if req.resource_type in _XHR_TYPES:
                seen_requests.append((req.method, req.url, req.resource_type))

        def on_response(resp: Any) -> None:
            req = resp.request
            if req.resource_type in _XHR_TYPES:
                statuses[(req.method, req.url)] = (resp.status, resp.headers.get("content-type", ""))

        def on_websocket(ws: Any) -> None:
            seen_requests.append(("GET", ws.url, "websocket"))

        async def fresh_page(old: Any = None) -> Any:
            if old is not None:
                try:
                    await old.close()
                except Exception:  # noqa: BLE001
                    pass
            p = await bctx.new_page()
            p.on("request", on_request)
            p.on("response", on_response)
            p.on("websocket", on_websocket)
            return p

        before = list(st.endpoints.values())

        def drain_requests(just_logged_in: bool = False) -> None:
            for method, rurl, rtype in seen_requests:
                decision = self.ctx.guard.check_url(rurl.replace("ws", "http", 1) if rurl.startswith("ws") else rurl)
                if not decision:
                    self._out_of_scope(st, rurl, decision.reason or "out of scope")
                    continue
                status, ctype = statuses.get((method, rurl), (None, ""))
                src = "websocket" if rtype == "websocket" else "xhr"
                e = self._endpoint(st, method, rurl, src, status=status, ctype=ctype)
                if just_logged_in and method == "GET" and e not in before:
                    e.logged_in = True  # what the app loads right after login; the login POST itself is public
            seen_requests.clear()
            statuses.clear()

        async with ScopingProxy(self.ctx, default_tool=TOOL) as proxy, scoped_browser(self.ctx, proxy) as bctx:
            page = await fresh_page()
            doc_status: int | None = None
            if sign_in is not None and begin is not None:
                result = await sign_in(page)
                for secret in [c.get("value", "") for c in await bctx.cookies()] + await signin.stored_tokens(page):
                    self.redactor.learn(secret)  # before anything this session shows is saved
                drain_requests(just_logged_in=result.ok)
                if not begin(result):
                    return
            while (item := self._next(st)) is not None:
                url, depth, via = item
                if self.ctx.kill.reason:
                    st.stopped = f"kill switch: {self.ctx.kill.reason}"
                    break
                try:
                    resp = await page.goto(url, wait_until="load", timeout=self.limits.page_timeout_s * 1000)
                except Exception as e:  # noqa: BLE001 - timeouts, aborted (blocked) navigations
                    first_line = str(e).strip().splitlines()[0] if str(e).strip() else ""
                    st.sm.notes.append(f"{self.redactor.url(url)}: {type(e).__name__}: {self.redactor.text(first_line)[:200]}")
                    resp = None
                    if "Timeout" not in type(e).__name__:
                        # An error page would interrupt every later hash-route navigation: start over.
                        page = await fresh_page(page)
                        doc_status = None
                        continue
                # Give the app time to render the route and fire its XHRs. Not "networkidle":
                # apps that poll (socket.io) never go idle.
                await asyncio.sleep(0.3)
                try:
                    await page.wait_for_load_state("networkidle", timeout=self.limits.settle_s * 1000)
                except Exception:  # noqa: BLE001
                    pass
                if resp is not None:
                    doc_status = resp.status
                    feat.tech_from_headers(resp.headers, lambda n, ev: feat.merge_tech(st.sm.tech, n, ev))
                final = page.url
                if not self.ctx.guard.check_url(final):
                    if parse.is_oauth_start(final):
                        self._oauth(st, url, "redirect")
                    st.sm.skipped.append(Skipped(url=self.redactor.url(url), reason="navigated off scope"))
                    continue
                html = await page.content()
                title = await page.title()
                self._add_page(st, Page(
                    url=self.redactor.url(final), status=doc_status, title=self.redactor.text(title)[:200],
                    content_type="text/html", depth=depth, via=via,
                ))  # fmt: skip
                await self._handle_html(client, st, html, final, depth)
                drain_requests()
            for c in await bctx.cookies():
                info = CookieInfo(
                    name=c["name"], domain=c.get("domain", ""), path=c.get("path", "/"), secure=bool(c.get("secure")),
                    http_only=bool(c.get("httpOnly")), same_site=str(c.get("sameSite", "")), seen_on="browser",
                )  # fmt: skip
                self._add_cookie(st, info, c.get("value", ""))

    # -- finish -----------------------------------------------------------------------------

    def _finish(self, st: _State) -> None:
        sm = st.sm
        # A path known only from JS (no method) is folded into the same path seen with a method.
        eps = list(st.endpoints.values())
        with_method = {(e.host, e.path): e for e in eps if e.method}
        merged = []
        for e in eps:
            if e.method is None and (e.host, e.path) in with_method:
                target = with_method[(e.host, e.path)]
                target.sources = list(dict.fromkeys([*target.sources, *e.sources]))
                target.query_params = list(dict.fromkeys([*target.query_params, *e.query_params]))
                target.api = target.api or e.api
                target.logged_in = target.logged_in and e.logged_in
                continue
            merged.append(e)
        sm.endpoints = sorted(merged, key=lambda e: (e.host, e.path, e.method or ""))
        sm.routes = [self.redactor.url(self._route_url(st, r)) for r in st.routes_raw]
        sm.cookies = list(st.cookies.values())
        feat.tech_from_cookies(sm.cookies, lambda n, ev: feat.merge_tech(sm.tech, n, ev))
        sm.platforms = sorted(st.platforms)
        sm.external_hosts = sorted(st.external)
        sm.skipped = list({(s.url, s.reason): s for s in sm.skipped}.values())  # both crawls skip the same links
        if st.queue and not st.stopped:
            which = " in the logged-in crawl" if st.logged_in else ""
            sm.notes.append(f"page limit ({self.limits.max_pages}) reached{which}; {len(st.queue)} queued URLs not visited")
        if (note := coverage_note(sm.languages)) and note not in sm.notes:
            sm.notes.insert(0, note)
        feat.classify(sm, js_websocket=st.js_websocket, js_jwt=st.js_jwt, jwt_cookies=sorted(st.jwt_cookies))
        sm.finished_at = datetime.now(UTC)


async def run_recon(ctx: SafetyContext, **kw: Any) -> SiteMap:
    """Run recon for this context's run and save ``sitemap.json`` in the run folder."""
    sm = await Recon(ctx, **kw).run()
    sm.save(ctx.run_dir / "sitemap.json")
    return sm
