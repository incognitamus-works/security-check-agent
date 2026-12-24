"""The console's web server: this machine only, and only for the browser that was given the link.

Any website open in the same browser can send requests to a local server, so being on localhost protects nothing
by itself. Every request is checked before anything else happens:

* The server listens on 127.0.0.1, on a random port. There is no option for another address.
* The ``Host`` header must be exactly ours, which stops DNS rebinding. The console has a name of its own
  (``seccheck.localhost``; browsers send ``*.localhost`` to this machine) because cookies ignore the port: on plain
  127.0.0.1 a tested site in the lab would be sent the console's cookie.
* The link in the terminal holds a key that works once. It is swapped for an HttpOnly, SameSite=Strict cookie that
  every page needs.
* A change needs a POST with our own ``Origin`` and the token from our own page.
* No CORS headers, and a Content-Security-Policy without any script.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Callable
from datetime import date
from functools import partial
from pathlib import Path
from typing import Any

from tornado.httpserver import HTTPServer
from tornado.netutil import bind_sockets
from tornado.web import Application, RequestHandler

from seccheck.console import pages
from seccheck.console.history import History

HOST = "seccheck.localhost"
COOKIE = "seccheck_console"
CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; "
       "base-uri 'none'")  # fmt: skip
MAX_BODY = 64 * 1024


def _same(given: str | None, wanted: str) -> bool:
    return secrets.compare_digest((given or "").encode("utf-8", "replace"), wanted.encode())


class Console:
    """The state of one running console. Its secrets live in memory only."""

    def __init__(self, history: History):
        self.history = history
        self.port = 0
        self.key: str | None = secrets.token_urlsafe(32)  # None once used
        self.session = secrets.token_urlsafe(32)
        self.form_token = secrets.token_urlsafe(32)
        self.closing = asyncio.Event()

    @property
    def host(self) -> str:
        return f"{HOST}:{self.port}"

    @property
    def link(self) -> str:
        return f"http://{self.host}/open?key={self.key}"


class Base(RequestHandler):
    needs_session = True

    def initialize(self, console: Console) -> None:
        self.console = console

    def set_default_headers(self) -> None:
        self.clear_header("Server")
        for name, value in {
            "Content-Security-Policy": CSP,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "same-origin",  # with no-referrer, browsers send "Origin: null" on our own forms
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cache-Control": "no-store",
        }.items():
            self.set_header(name, value)

    def refuse(self, status: int, title: str, text: str) -> None:
        self.set_status(status)
        self.finish(pages.message(title, text))

    def prepare(self) -> None:
        c = self.console
        if self.request.headers.get_list("Host") != [c.host]:
            return self.refuse(403, "Wrong address", "Open the console with the link shown in the terminal.")
        if self.needs_session and not _same(self.get_cookie(COOKIE), c.session):
            return self.refuse(403, "Not signed in", "Open the console with the link shown in the terminal. If that link was "
                                                     "used already, close the console and start it again.")  # fmt: skip
        if self.request.method not in ("GET", "HEAD"):
            tokens = self.get_body_arguments("token")
            if self.request.headers.get_list("Origin") != [f"http://{c.host}"] or len(tokens) != 1 \
                    or not _same(tokens[0], c.form_token):  # fmt: skip
                return self.refuse(403, "Request refused", "It did not come from a page of this console. Reload the page and "
                                                           "try again.")  # fmt: skip
        return None

    async def off_loop(self, fn: Callable[..., Any], *args: Any) -> Any:
        """Reading run folders can take a moment; keep the server answering meanwhile."""
        return await asyncio.get_running_loop().run_in_executor(None, partial(fn, *args))

    def write_error(self, status_code: int, **kwargs: Any) -> None:
        known = {404: ("Not found", "There is no such page. The run may have been moved or deleted."),
                 405: ("Not possible", "This page can't be used that way.")}  # fmt: skip
        title, text = known.get(status_code, ("Something went wrong", "The console could not show this page. The terminal has "
                                                                      "the details."))  # fmt: skip
        self.finish(pages.message(title, text))


class NotFound(Base):
    def prepare(self) -> None:
        super().prepare()
        if not self._finished:
            self.send_error(404)


class Open(Base):
    """Swaps the key from the terminal for the cookie."""

    needs_session = False

    def get(self) -> None:
        c = self.console
        keys = self.get_query_arguments("key")
        if c.key is None or len(keys) != 1 or not _same(keys[0], c.key):
            self.refuse(403, "This link doesn't work any more", "A link works once. Close the console and start it again to "
                                                                "get a new one.")  # fmt: skip
            return
        c.key = None
        self.set_cookie(COOKIE, c.session, expires_days=None, httponly=True, samesite="Strict", path="/")
        # Move on from a page of our own: after a direct redirect the browser may count the visit as coming from
        # wherever the link was clicked, and hold back the Strict cookie. It also takes the key out of the address bar.
        self.set_header("Refresh", "0; url=/")
        self.finish(pages.page("Opening", '<p><a href="/">Continue to the console</a></p>'))


class Style(Base):
    needs_session = False  # so that refusals are readable; it holds nothing private

    def get(self) -> None:
        self.set_header("Content-Type", "text/css; charset=utf-8")
        self.finish(pages.CSS)


class Dashboard(Base):
    async def get(self) -> None:
        def build() -> str:
            h = self.console.history
            sites, lost = h.sites()
            rows = [(s, h.changes(s, s.last) if s.last else None) for s in sites]
            return pages.dashboard(rows, lost, str(h.runs_dir), date.today(), self.console.form_token)

        self.finish(await self.off_loop(build))


class SitePage(Base):
    async def get(self, site_id: str) -> None:
        def build() -> str | None:
            h = self.console.history
            site = next((s for s in h.sites()[0] if s.id == site_id), None)  # looked up, never used as a path
            if site is None:
                return None
            return pages.site(site, {r.id: h.changes(site, r) for r in site.runs}, date.today(), self.console.form_token)

        body = await self.off_loop(build)
        if body is None:
            self.send_error(404)
        else:
            self.finish(body)


class Quit(Base):
    def post(self) -> None:
        self.finish(pages.message("Console closed", "You can close this tab."))
        self.console.closing.set()


def make_app(console: Console) -> Application:
    args = {"console": console}
    return Application(
        [(r"/", Dashboard, args), (r"/site/([0-9a-f]{12})", SitePage, args), (r"/open", Open, args),
         (r"/quit", Quit, args), (r"/style\.css", Style, args)],
        default_handler_class=NotFound, default_handler_args=args,
        log_function=lambda handler: None,  # request lines would put the key in the terminal's history
    )  # fmt: skip


async def serve(runs_dir: Path, scopes_dir: Path, ready: Callable[[str], None]) -> None:
    """Serve until the page's button is pressed or the task is cancelled (Ctrl+C)."""
    console = Console(History(runs_dir, scopes_dir))
    sockets = bind_sockets(0, "127.0.0.1")
    console.port = sockets[0].getsockname()[1]
    server = HTTPServer(make_app(console), max_body_size=MAX_BODY, max_buffer_size=2 * MAX_BODY)
    server.add_sockets(sockets)
    try:
        ready(console.link)
        await console.closing.wait()
    finally:
        server.stop()
        await server.close_all_connections()
