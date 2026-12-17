"""Scoping proxy (B2). A local HTTP server stands in for the target; a plain httpx
client pointed at the proxy stands in for an external tool such as nuclei."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import httpx
import pytest

from seccheck.safety.proxy import BLOCKED_HEADER, CHECK_HEADER, TOOL_HEADER, ScopingProxy
from seccheck.tools.external import nuclei_args
from tests.conftest import FakeResolver, make_scope

PAGES = {
    "/": (
        b"<html><body><h1>lab</h1>"
        b'<img src="http://evil.test/pixel.png">'
        b'<script src="/app.js"></script></body></html>',
        "text/html",
    ),
    "/app.js": (
        b"fetch('/api/data')"
        b".then(() => fetch('/logout'))"
        b".then(() => { document.title = 'done'; }, () => { document.title = 'done'; });",
        "application/javascript",
    ),
}


class LabServer:
    def __init__(self) -> None:
        self.seen: list[tuple[str, str, dict[str, str]]] = []
        self.port = 0

    @property
    def paths(self) -> list[str]:
        return [p for _m, p, _h in self.seen]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        lines = head.decode("latin-1").split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        headers = {k.lower(): v for k, v in (ln.split(": ", 1) for ln in lines[1:] if ": " in ln)}
        self.seen.append((method, path, headers))
        body, ctype = PAGES.get(path.split("?")[0], (b"ok", "text/plain"))
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
            % (ctype.encode(), len(body), body)
        )
        await writer.drain()
        writer.close()

    @asynccontextmanager
    async def running(self):
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]
        async with server:
            yield self


@asynccontextmanager
async def setup(ctx_factory, **scope_kw):
    """Lab server + SafetyContext scoped to it + running proxy + an 'external tool' client."""
    lab = LabServer()
    async with lab.running():
        kw = {"allowed_hosts": ["127.0.0.1", "rebind.test", "shop.test"], **scope_kw}
        ctx = ctx_factory(make_scope(f"http://127.0.0.1:{lab.port}", **kw), resolver=FakeResolver())
        async with ScopingProxy(ctx) as proxy:
            async with httpx.AsyncClient(proxy=proxy.url, trust_env=False, timeout=10) as tool:
                yield lab, ctx, proxy, tool


def kinds(ctx):
    return [e["kind"] for e in ctx.audit.events(ctx.run_id) if e["kind"] not in ("run_start", "proxy_start")]


def test_allowed_request_passes_and_is_attributed(ctx_factory):
    async def go():
        async with setup(ctx_factory) as (lab, ctx, _proxy, tool):
            r = await tool.get(
                f"http://127.0.0.1:{lab.port}/hello", headers={TOOL_HEADER: "nuclei", CHECK_HEADER: "C1.1"}
            )
            return r, lab, ctx

    r, lab, ctx = asyncio.run(go())
    assert r.status_code == 200 and r.text == "ok"
    assert lab.paths == ["/hello"]
    _m, _p, headers = lab.seen[0]
    assert TOOL_HEADER.lower() not in headers and CHECK_HEADER.lower() not in headers  # stripped
    req, resp = [e for e in ctx.audit.events(ctx.run_id) if e["kind"] in ("request", "response")]
    assert (req["tool"], req["check_id"], req["method"]) == ("nuclei", "C1.1", "GET")
    assert (resp["status"], resp["ref_id"], resp["bytes"]) == (200, req["id"], 2)
    assert ctx.budget.used == 1


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://evil.test/", "not in allowed_hosts"),
        ("http://127.0.0.1:{port}/logout", "excluded"),
        ("http://127.0.0.1:{port}/LOGOUT/../logout", "excluded"),
        ("http://127.0.0.1:22/", "port 22"),
        ("http://rebind.test:{port}/", "internal address"),
    ],
)
def test_refused_requests_never_reach_the_target(ctx_factory, url, reason):
    async def go():
        async with setup(ctx_factory) as (lab, ctx, _proxy, tool):
            r = await tool.get(url.format(port=lab.port))
            return r, lab, ctx

    r, lab, ctx = asyncio.run(go())
    assert r.status_code == 403
    assert r.headers[BLOCKED_HEADER] == "blocked"
    assert reason in r.text
    assert lab.seen == []
    assert kinds(ctx) == ["blocked"]
    assert ctx.budget.used == 0


def test_spoofed_host_header_refused(ctx_factory):
    async def go():
        async with setup(ctx_factory) as (lab, ctx, _proxy, tool):
            return await tool.get(f"http://127.0.0.1:{lab.port}/", headers={"Host": "evil.test"}), lab

    r, lab = asyncio.run(go())
    assert r.status_code == 403 and "Host header" in r.text
    assert lab.seen == []


def test_https_tunnel_to_offscope_host_refused(ctx_factory):
    async def go():
        async with setup(ctx_factory) as (_lab, ctx, _proxy, tool):
            with pytest.raises(httpx.ProxyError):
                await tool.get("https://evil.test/")
            return ctx

    ctx = asyncio.run(go())
    (ev,) = [e for e in ctx.audit.events(ctx.run_id) if e["kind"] == "blocked"]
    assert (ev["method"], ev["target"]) == ("CONNECT", "evil.test:443")


def test_kill_switch_refuses(ctx_factory):
    async def go():
        async with setup(ctx_factory) as (lab, ctx, _proxy, tool):
            ok = await tool.get(f"http://127.0.0.1:{lab.port}/a")
            (ctx.run_dir / "STOP").touch()
            stopped = await tool.get(f"http://127.0.0.1:{lab.port}/b")
            return ok, stopped, lab

    ok, stopped, lab = asyncio.run(go())
    assert ok.status_code == 200
    assert stopped.status_code == 403 and stopped.headers[BLOCKED_HEADER] == "refused_stopped"
    assert lab.paths == ["/a"]


def test_budget_refuses(ctx_factory):
    async def go():
        async with setup(ctx_factory, limits={"rps": 50, "max_requests": 2, "max_runtime_min": 60}) as (
            lab,
            _ctx,
            _proxy,
            tool,
        ):
            codes = [(await tool.get(f"http://127.0.0.1:{lab.port}/{i}")).status_code for i in range(3)]
            return codes, lab

    codes, lab = asyncio.run(go())
    assert codes == [200, 200, 403]
    assert lab.paths == ["/0", "/1"]


def test_nuclei_args_force_proxy_and_disable_side_channels(ctx_factory):
    async def go():
        async with setup(ctx_factory) as (_lab, ctx, proxy, _tool):
            return nuclei_args(ctx, proxy, check_id="C1.2"), proxy.url

    args, url = asyncio.run(go())
    assert args[args.index("-proxy") + 1] == url
    assert "-no-interactsh" in args and "-disable-update-check" in args
    assert args[args.index("-pt") + 1] == "http"
    assert f"{TOOL_HEADER}: nuclei" in args and f"{CHECK_HEADER}: C1.2" in args


# --- Playwright, end to end -------------------------------------------------------


@pytest.mark.browser
def test_browser_is_confined_to_scope(ctx_factory):
    from seccheck.tools.browser import scoped_browser

    async def go():
        async with setup(ctx_factory) as (lab, ctx, proxy, _tool):
            async with scoped_browser(ctx, proxy) as browser:
                page = await browser.new_page()
                await page.goto(f"http://127.0.0.1:{lab.port}/")
                await page.wait_for_function("document.title === 'done'", timeout=15_000)
            return lab, ctx

    lab, ctx = asyncio.run(go())
    # In-scope page, script and API call loaded; the excluded path and the third party did not.
    assert "/" in lab.paths and "/app.js" in lab.paths and "/api/data" in lab.paths
    assert "/logout" not in lab.paths
    assert all(TOOL_HEADER.lower() not in h for _m, _p, h in lab.seen)

    events = ctx.audit.events(ctx.run_id)
    proxied = {e["target"] for e in events if e["kind"] == "request" and e["tool"] == "playwright"}
    assert f"http://127.0.0.1:{lab.port}/" in proxied  # loopback really went through the proxy
    blocked = {e["target"] for e in events if e["kind"] == "blocked"}
    assert "http://evil.test/pixel.png" in blocked  # third party: blocked and inventoried
    assert f"http://127.0.0.1:{lab.port}/logout" in blocked


def test_state_changing_request_through_proxy_needs_a_gate_permit(ctx_factory):
    from seccheck.safety import ActionIntent, HarmGate

    async def go():
        async with setup(ctx_factory) as (lab, ctx, proxy, tool):
            url = f"http://127.0.0.1:{lab.port}/api/basket"
            refused = await tool.post(url, json={"item": 1})
            d = await HarmGate(ctx).authorize(
                ActionIntent("C4.2", "POST", url, what="Add an item to our test basket", own_test_data=True, reversible=True)
            )
            allowed = await tool.post(url, json={"item": 1})
            again = await tool.post(url, json={"item": 1})
            return lab, ctx, d, refused, allowed, again

    lab, ctx, d, refused, allowed, again = asyncio.run(go())
    assert refused.status_code == 403 and refused.headers[BLOCKED_HEADER] == "refused_ungated"
    assert allowed.status_code == 200
    assert again.status_code == 403
    assert [m for m, _p, _h in lab.seen] == ["POST"]
    req = ctx.audit.events(ctx.run_id, "request")[0]
    assert f'"gate_event": {d.gate_event_id}' in req["detail"]
