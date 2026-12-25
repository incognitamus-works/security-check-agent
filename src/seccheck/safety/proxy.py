"""Scoping proxy (R10): puts external tools under the same rules as the agent's own HTTP client.

Playwright, nuclei and ZAP send their own requests, so they are pointed at this
local proxy (mitmproxy, run in-process, on 127.0.0.1 and a random port). It
intercepts HTTPS with a per-run CA, so it sees full URLs and can enforce
excluded paths and log each request, not just each host.

For every request, in order:

    kill switch -> scope guard (+ Host header) -> DNS pin -> gate permit -> budget -> rate limit -> audit -> send

State-changing requests (a browser form submit, a scanner's POST) need a
permit from the do-no-harm gate (R8) for that exact method and URL.

A refused request gets a 403 from the proxy and never reaches the target.
Connections go to the pinned IP only (``server_connect``); a connection to a
host that has not passed a scope-checked request is killed. Raw TCP tunnelled
through CONNECT is refused.

Tools identify themselves with the ``X-SecCheck-Tool`` / ``X-SecCheck-Check``
request headers, which the proxy strips before forwarding.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any
from urllib.parse import urlsplit

from mitmproxy import http, options, tcp
from mitmproxy.connection import Server
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.tools.dump import DumpMaster

from seccheck.models.checks import CATALOG
from seccheck.safety.audit import redact_url
from seccheck.safety.context import SafetyContext
from seccheck.safety.errors import BudgetExceededError, OutOfScopeError, RunStoppedError
from seccheck.safety.permits import needs_permit

TOOL_HEADER = "X-SecCheck-Tool"
CHECK_HEADER = "X-SecCheck-Check"
BLOCKED_HEADER = "X-SecCheck-Blocked"

REQ_ID_META = "seccheck_req_id"  # audit "request" event id; the evidence store links to it
_META_REQ = REQ_ID_META
_META_T0 = "seccheck_t0"
_META_WHERE = "seccheck_where"


class ScopeAddon:
    def __init__(self, ctx: SafetyContext, default_tool: str = "proxy"):
        self._ctx = ctx
        self._default_tool = default_tool

    # -- helpers ---------------------------------------------------------------

    def _refuse(self, flow: http.HTTPFlow, kind: str, where: dict[str, Any], reason: str) -> None:
        self._ctx.audit.event(self._ctx.run_id, kind, **where, detail=reason)
        flow.response = http.Response.make(
            403,
            f"Refused by SecurityCheck agent ({kind}): {reason}\n".encode(),
            {"Content-Type": "text/plain; charset=utf-8", BLOCKED_HEADER: kind},
        )

    # -- hooks -----------------------------------------------------------------

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """CONNECT host:port, before any TLS. Refuse the tunnel itself if the endpoint is off-scope."""
        req = flow.request
        where = dict(tool=self._default_tool, check_id=None, method="CONNECT", target=f"{req.host}:{req.port}")
        if self._ctx.kill.stopped:
            return self._refuse(flow, "refused_stopped", where, self._ctx.kill.reason or "run stopped")
        decision = self._ctx.guard.check_tcp(req.host, req.port)
        if not decision:
            return self._refuse(flow, "blocked", where, decision.reason or "out of scope")

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None:
            return
        ctx = self._ctx
        req = flow.request
        tool = req.headers.pop(TOOL_HEADER, None) or self._default_tool
        check_id = req.headers.pop(CHECK_HEADER, None)
        if check_id not in CATALOG:
            check_id = None
        where = dict(tool=tool, check_id=check_id, method=req.method, target=redact_url(req.url))
        flow.metadata[_META_WHERE] = where

        if ctx.kill.stopped:  # the proxy never carries cleanup traffic; that goes through the httpx client
            return self._refuse(flow, "refused_stopped", where, ctx.kill.reason or "run stopped")

        decision = ctx.guard.check_parts(req.scheme, req.host, req.port, req.path)
        if not decision:
            return self._refuse(flow, "blocked", where, decision.reason or "out of scope")

        host_header = req.host_header
        if host_header:
            hh = (urlsplit("//" + host_header).hostname or "").rstrip(".")
            if hh and hh != req.host.lower().rstrip(".") and hh not in ctx.guard.allowed_hosts:
                return self._refuse(flow, "blocked", where, f"Host header {hh!r} is not in allowed_hosts")

        try:
            ip = await ctx.pinner.pin(req.host)
        except OutOfScopeError as e:
            return self._refuse(flow, "blocked", where, str(e))

        gate_ref: dict[str, Any] = {}
        if needs_permit(req.method, req.url, req.headers):
            permit = ctx.permits.consume(req.method, req.url)
            if permit is None:
                return self._refuse(
                    flow, "refused_ungated", where,
                    "state-changing request without a permit from the do-no-harm gate (R8)",
                )  # fmt: skip
            gate_ref = {"gate_event": permit.gate_event_id}

        try:
            ctx.budget.acquire()
        except BudgetExceededError as e:
            return self._refuse(flow, "refused_budget", where, str(e))

        await ctx.limiter.wait()
        if ctx.kill.stopped:
            return self._refuse(flow, "refused_stopped", where, ctx.kill.reason or "run stopped")

        flow.metadata[_META_REQ] = ctx.audit.event(ctx.run_id, "request", **where, detail={"ip": ip, **gate_ref})
        flow.metadata[_META_T0] = time.perf_counter()

    def server_connect(self, data: ServerConnectionHookData) -> None:
        """Connect only to the pinned IP of a host that already passed a scope-checked request."""
        server: Server = data.server
        if server.address is None:
            server.error = "no server address"
            return
        host, port = server.address
        ip = self._ctx.pinner.pinned(host)
        if ip is None:
            self._ctx.audit.event(
                self._ctx.run_id, "blocked", tool=self._default_tool, method="CONNECT",
                target=f"{host}:{port}", detail="connection to a host with no scope-checked request",
            )  # fmt: skip
            server.error = "SecurityCheck agent: host not pinned"
            return
        if server.sni is None and ip != host:
            server.sni = host  # keep TLS name checks on the host name, not the IP
        server.address = (ip, port)

    def response(self, flow: http.HTTPFlow) -> None:
        req_id = flow.metadata.get(_META_REQ)
        if req_id is None or flow.response is None:
            return
        body = flow.response.raw_content
        self._ctx.audit.event(
            self._ctx.run_id, "response", **flow.metadata[_META_WHERE], ref_id=req_id,
            status=flow.response.status_code,
            duration_ms=(time.perf_counter() - flow.metadata[_META_T0]) * 1000,
            nbytes=len(body) if body is not None else None,
        )  # fmt: skip

    def error(self, flow: http.HTTPFlow) -> None:
        req_id = flow.metadata.get(_META_REQ)
        if req_id is None:
            return
        self._ctx.audit.event(
            self._ctx.run_id, "error", **flow.metadata[_META_WHERE], ref_id=req_id,
            duration_ms=(time.perf_counter() - flow.metadata[_META_T0]) * 1000,
            detail=str(flow.error),
        )  # fmt: skip

    def tcp_start(self, flow: tcp.TCPFlow) -> None:
        addr = flow.server_conn.address
        self._ctx.audit.event(
            self._ctx.run_id, "blocked", tool=self._default_tool, method="TCP",
            target=f"tcp://{addr[0]}:{addr[1]}" if addr else None,
            detail="raw TCP through the proxy is not allowed",
        )  # fmt: skip
        flow.kill()


class ScopingProxy:
    """Runs the proxy in the current event loop. Use as ``async with ScopingProxy(ctx) as proxy:``."""

    def __init__(self, ctx: SafetyContext, *, default_tool: str = "proxy", listen_host: str = "127.0.0.1"):
        self._ctx = ctx
        self._default_tool = default_tool
        self._listen_host = listen_host
        self._master: DumpMaster | None = None
        self._task: asyncio.Task | None = None
        self.port: int | None = None
        self.confdir = ctx.run_dir / "proxy"

    @property
    def url(self) -> str:
        if self.port is None:
            raise RuntimeError("proxy not started")
        return f"http://{self._listen_host}:{self.port}"

    @property
    def ca_cert(self):  # noqa: ANN201
        """Per-run CA certificate (PEM). Tools that verify TLS must trust this, not ignore errors globally."""
        return self.confdir / "mitmproxy-ca-cert.pem"

    async def start(self, timeout: float = 15.0) -> None:
        self.confdir.mkdir(parents=True, exist_ok=True)
        opts = options.Options(listen_host=self._listen_host, listen_port=0, confdir=str(self.confdir))
        self._master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        opts.update(
            connection_strategy="lazy",  # no upstream connection before the request hook has checked scope
            upstream_cert=False,  # don't connect upstream just to copy its certificate
            ssl_insecure=False,  # verify the real target's certificate
        )
        self._master.addons.add(ScopeAddon(self._ctx, self._default_tool))
        self._task = asyncio.create_task(self._master.run())
        server = self._master.addons.get("proxyserver")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._task.done():
                self._task.result()  # surface startup errors
            addrs = server.listen_addrs()
            if addrs:
                self.port = addrs[0][1]
                self._ctx.audit.event(self._ctx.run_id, "proxy_start", tool="proxy", detail={"port": self.port})
                return
            await asyncio.sleep(0.05)
        await self.stop()
        raise RuntimeError("scoping proxy did not start")

    async def stop(self) -> None:
        if self._master is not None:
            self._master.shutdown()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, 10)
            except (TimeoutError, asyncio.CancelledError):
                pass
        self._master = self._task = None

    async def __aenter__(self) -> ScopingProxy:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()
