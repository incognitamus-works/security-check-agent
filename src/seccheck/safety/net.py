"""The only ways the agent's own code reaches the network: HTTP and raw TCP.

Enforcement lives in ``GuardedTransport``, an httpx transport, not in a wrapper
around the client. Every request the client makes passes through it, including
each redirect hop, so a redirect to an out-of-scope host is refused like any
other request. Order for every request:

    kill switch -> scope guard -> DNS pin -> gate permit -> budget -> rate limit -> audit "request" -> send -> audit result

A request that could change something (not GET/HEAD/OPTIONS, or a
destructive-looking URL) needs a permit from the do-no-harm gate (R8, B3).

External tools (Playwright, nuclei, ZAP) are routed through the scoping proxy
in build step B2, which applies the same SafetyContext.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx

from seccheck.safety.audit import redact_url
from seccheck.safety.context import SafetyContext
from seccheck.safety.errors import BudgetExceededError, OutOfScopeError, RunStoppedError, UngatedActionError
from seccheck.safety.permits import needs_permit

EXT_CHECK_ID = "seccheck.check_id"
EXT_CLEANUP = "seccheck.cleanup"
EXT_AUDIT_ID = "seccheck.audit_id"  # on responses: the audit log's "request" event id

_FORBIDDEN_CLIENT_KWARGS = {"transport", "mounts", "proxy", "proxies", "trust_env", "app"}


def tag(check_id: str | None = None, *, cleanup: bool = False) -> dict[str, Any]:
    """Request extensions that attribute a request to a check, e.g. ``client.get(url, extensions=tag("C1.1"))``.

    ``cleanup=True`` is for R7.5 refunds/cancellations only: it still goes
    through the scope guard, rate limit and audit log, but is allowed after the
    kill switch and beyond the budget.
    """
    return {EXT_CHECK_ID: check_id, EXT_CLEANUP: cleanup}


class GuardedTransport(httpx.AsyncBaseTransport):
    def __init__(self, ctx: SafetyContext, inner: httpx.AsyncBaseTransport | None = None, tool: str = "httpx"):
        self._ctx = ctx
        self._inner = inner or httpx.AsyncHTTPTransport(retries=0)
        self._tool = tool

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        ctx = self._ctx
        check_id = request.extensions.get(EXT_CHECK_ID)
        cleanup = bool(request.extensions.get(EXT_CLEANUP, False))
        url = str(request.url)
        where = dict(tool=self._tool, check_id=check_id, method=request.method, target=redact_url(url))

        try:
            ctx.kill.check(cleanup=cleanup)
        except RunStoppedError as e:
            ctx.audit.event(ctx.run_id, "refused_stopped", **where, detail=str(e))
            raise

        u = request.url  # judge httpx's own parse: the host/port it will actually connect to
        decision = ctx.guard.check_parts(
            u.scheme, u.host, u.port, u.raw_path.decode("ascii", "replace"), has_userinfo=bool(u.userinfo)
        )
        if not decision:
            ctx.audit.event(ctx.run_id, "blocked", **where, detail=decision.reason)
            raise OutOfScopeError(f"{request.method} {redact_url(url)}: {decision.reason}")

        host = u.host
        try:
            ip = await ctx.pinner.pin(host)
        except OutOfScopeError as e:
            ctx.audit.event(ctx.run_id, "blocked", **where, detail=str(e))
            raise

        gate_ref: dict[str, Any] = {}
        if needs_permit(request.method, url):
            permit = ctx.permits.consume(request.method, url)
            if permit is None:
                reason = "state-changing request without a permit from the do-no-harm gate (R8)"
                ctx.audit.event(ctx.run_id, "refused_ungated", **where, detail=reason)
                raise UngatedActionError(f"{request.method} {redact_url(url)}: {reason}")
            gate_ref = {"gate_event": permit.gate_event_id}

        # Connect to the pinned IP; Host header and TLS SNI/certificate checks stay on the name.
        # A copy goes to the network so httpx still resolves relative redirects against the name.
        outgoing = request
        if ip != host:
            ext = dict(request.extensions)
            if u.scheme == "https":
                ext["sni_hostname"] = host
            outgoing = httpx.Request(
                request.method, u.copy_with(host=ip), headers=request.headers, stream=request.stream, extensions=ext
            )

        try:
            ctx.budget.acquire(cleanup=cleanup)
        except BudgetExceededError as e:
            ctx.audit.event(ctx.run_id, "refused_budget", **where, detail=str(e))
            raise

        await ctx.limiter.wait()
        try:  # the kill switch may have been hit while we waited
            ctx.kill.check(cleanup=cleanup)
        except RunStoppedError as e:
            ctx.audit.event(ctx.run_id, "refused_stopped", **where, detail=str(e))
            raise

        req_id = ctx.audit.event(
            ctx.run_id, "request", **where, detail={"ip": ip, **gate_ref, **({"cleanup": True} if cleanup else {})}
        )
        t0 = time.perf_counter()
        try:
            response = await self._inner.handle_async_request(outgoing)
        except Exception as e:
            ctx.audit.event(
                ctx.run_id, "error", **where, ref_id=req_id,
                duration_ms=(time.perf_counter() - t0) * 1000, detail=f"{type(e).__name__}: {e}",
            )  # fmt: skip
            raise
        length = response.headers.get("content-length")
        ctx.audit.event(
            ctx.run_id, "response", **where, ref_id=req_id, status=response.status_code,
            duration_ms=(time.perf_counter() - t0) * 1000,
            nbytes=int(length) if length and length.isdigit() else None,
        )  # fmt: skip
        response.extensions[EXT_AUDIT_ID] = req_id
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()


def make_http_client(
    ctx: SafetyContext, *, inner: httpx.AsyncBaseTransport | None = None, tool: str = "httpx", **kwargs: Any
) -> httpx.AsyncClient:
    """An httpx client whose every request is scope-checked, rate-limited, budgeted and logged."""
    bad = _FORBIDDEN_CLIENT_KWARGS & kwargs.keys()
    if bad:
        raise TypeError(f"not allowed on a scoped client (would bypass the guard): {', '.join(sorted(bad))}")
    headers = {"User-Agent": ctx.user_agent, **kwargs.pop("headers", {})}
    return httpx.AsyncClient(
        transport=GuardedTransport(ctx, inner, tool),
        trust_env=False,  # ignore HTTP(S)_PROXY etc.; B2 sets the proxy explicitly
        follow_redirects=kwargs.pop("follow_redirects", True),
        max_redirects=kwargs.pop("max_redirects", 5),
        timeout=kwargs.pop("timeout", 20.0),
        headers=headers,
        **kwargs,
    )


class ScopedTcp:
    """Raw TCP for C1.8: connect, optionally send one fixed probe, read a little, close.

    It only proves a service answers. A probe that sends bytes needs a permit
    from the do-no-harm gate (R8) for ``TCP tcp://host:port``; a bare connect doesn't.
    """

    def __init__(self, ctx: SafetyContext, tool: str = "tcp"):
        self._ctx = ctx
        self._tool = tool

    async def probe(
        self,
        host: str,
        port: int,
        *,
        check_id: str,
        payload: bytes | None = None,
        max_read: int = 1024,
        timeout: float = 5.0,
    ) -> bytes:
        ctx = self._ctx
        where = dict(tool=self._tool, check_id=check_id, method="TCP", target=f"tcp://{host}:{port}")
        try:
            ctx.kill.check()
        except RunStoppedError as e:
            ctx.audit.event(ctx.run_id, "refused_stopped", **where, detail=str(e))
            raise
        decision = ctx.guard.check_tcp(host, port)
        if not decision:
            ctx.audit.event(ctx.run_id, "blocked", **where, detail=decision.reason)
            raise OutOfScopeError(f"tcp://{host}:{port}: {decision.reason}")
        try:
            ip = await ctx.pinner.pin(host)
        except OutOfScopeError as e:
            ctx.audit.event(ctx.run_id, "blocked", **where, detail=str(e))
            raise
        gate_ref: dict[str, Any] = {}
        if payload:
            permit = ctx.permits.consume("TCP", f"tcp://{host}:{port}")
            if permit is None:
                reason = "TCP probe with a payload but no permit from the do-no-harm gate (R8)"
                ctx.audit.event(ctx.run_id, "refused_ungated", **where, detail=reason)
                raise UngatedActionError(f"tcp://{host}:{port}: {reason}")
            gate_ref = {"gate_event": permit.gate_event_id}
        try:
            ctx.budget.acquire()
        except BudgetExceededError as e:
            ctx.audit.event(ctx.run_id, "refused_budget", **where, detail=str(e))
            raise
        await ctx.limiter.wait()

        req_id = ctx.audit.event(
            ctx.run_id, "request", **where, detail={"ip": ip, "payload_bytes": len(payload or b""), **gate_ref}
        )
        t0 = time.perf_counter()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            if payload:
                writer.write(payload)
                await writer.drain()
            try:
                data = await asyncio.wait_for(reader.read(max_read), timeout)
            except TimeoutError:
                data = b""  # connected but silent: still proves the port is open
        except Exception as e:
            ctx.audit.event(
                ctx.run_id, "error", **where, ref_id=req_id,
                duration_ms=(time.perf_counter() - t0) * 1000, detail=f"{type(e).__name__}: {e}",
            )  # fmt: skip
            raise
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass
        ctx.audit.event(
            ctx.run_id, "response", **where, ref_id=req_id,
            duration_ms=(time.perf_counter() - t0) * 1000, nbytes=len(data),
        )  # fmt: skip
        return data
