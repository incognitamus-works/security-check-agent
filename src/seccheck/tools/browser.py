"""Headless Chromium (Playwright) that can only reach the target through the scoping proxy.

Two layers:

1. All browser traffic goes to the scoping proxy, *including localhost*
   (Chromium bypasses proxies for loopback unless told ``<-loopback>``).
2. A Playwright route checks every request URL first and aborts off-scope
   ones inside the browser, so they never even reach the proxy. Both layers log
   to the audit log; the blocked rows also serve as the third-party inventory
   for C7.6.

Background traffic Chromium makes on its own (updates, safe browsing, DNS
prefetch, QUIC, WebRTC UDP) is switched off: it would bypass or pollute the
proxy. Service workers are blocked because their requests skip page routing.

``ignore_https_errors`` is on because the proxy re-signs TLS with its per-run
CA; the proxy itself verifies the target's real certificate, and C8.5 checks
TLS directly.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from playwright.async_api import BrowserContext, Route, WebSocketRoute, async_playwright

from seccheck.safety.audit import redact_url
from seccheck.safety.context import SafetyContext
from seccheck.safety.proxy import TOOL_HEADER, ScopingProxy

TOOL = "playwright"

CHROMIUM_ARGS = [
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-domain-reliability",
    "--disable-sync",
    "--disable-quic",
    "--dns-prefetch-disable",
    "--no-pings",
    "--metrics-recording-only",
    "--safebrowsing-disable-auto-update",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-features=NetworkPrediction,OptimizationHints,MediaRouter,DialMediaRouteProvider",
]

_PASS_SCHEMES = ("data:", "blob:", "about:")


def _check_url(ctx: SafetyContext, url: str):  # noqa: ANN202
    if url.startswith(("ws://", "wss://")):
        url = "http" + url[2:]  # ws -> http, wss -> https for the scope check
    return ctx.guard.check_url(url)


async def _guard_route(ctx: SafetyContext, route: Route) -> None:
    req = route.request
    if req.url.startswith(_PASS_SCHEMES):
        await route.continue_()
        return
    decision = _check_url(ctx, req.url)
    if not decision:
        ctx.audit.event(
            ctx.run_id, "blocked", tool=TOOL, method=req.method, target=redact_url(req.url),
            detail={"reason": decision.reason, "resource_type": req.resource_type},
        )  # fmt: skip
        await route.abort("blockedbyclient")
        return
    await route.continue_()


async def _guard_websocket(ctx: SafetyContext, ws: WebSocketRoute) -> None:
    decision = _check_url(ctx, ws.url)
    if not decision:
        ctx.audit.event(ctx.run_id, "blocked", tool=TOOL, method="WEBSOCKET", target=redact_url(ws.url), detail=decision.reason)
        await ws.close(code=1008, reason="blocked by SecurityCheck agent")
        return
    server = ws.connect_to_server()
    said = False

    async def from_page(message: str | bytes) -> None:
        """What the page's own script sends. No check writes these; they stop with the run and are on record."""
        nonlocal said
        if ctx.kill.stopped:
            await ws.close(code=1001, reason="run stopped")
            return
        if not said:
            said = True
            ctx.audit.event(ctx.run_id, "page_websocket", tool=TOOL, method="WEBSOCKET", target=redact_url(ws.url),
                            detail="the page's own script sends messages here")  # fmt: skip
        server.send(message)

    ws.on_message(from_page)


@asynccontextmanager
async def scoped_browser(
    ctx: SafetyContext, proxy: ScopingProxy, *, headless: bool = True
) -> AsyncIterator[BrowserContext]:
    """Yield a Playwright BrowserContext whose every request is scope-checked, proxied and logged."""
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=headless,
            proxy={"server": proxy.url, "bypass": "<-loopback>"},
            args=CHROMIUM_ARGS,
        )
        try:
            context = await browser.new_context(
                ignore_https_errors=True,
                service_workers="block",
                user_agent=ctx.user_agent,
                extra_http_headers={TOOL_HEADER: TOOL},
            )
            await context.route("**/*", lambda route: _guard_route(ctx, route))
            await context.route_web_socket("**/*", lambda ws: _guard_websocket(ctx, ws))
            try:
                yield context
            finally:
                await context.close()
        finally:
            await browser.close()
