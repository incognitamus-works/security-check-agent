"""A scoped WebSocket client for C9.3 (B18), the third way the agent's own code
reaches the network (after HTTP in ``net.py`` and raw TCP in ``ScopedTcp``).

A WebSocket is one long connection, so the safety rules apply at two points:

* **Opening** is a GET upgrade. It goes through the same gate as any read: kill
  switch, scope guard (on the ``http``/``https`` equivalent of the ``ws``/``wss``
  host and port), DNS pin, one budget unit, the rate limiter, and the audit log.
  Opening changes nothing, so it needs no permit - a cross-site-hijack or
  no-auth-on-connect probe only opens a connection.
* **Each message sent** is a separate state-changing action. It needs a permit
  from the do-no-harm gate (R8) for ``WS <url>``, costs one budget unit and is
  logged on its own - this is the per-message budgeting the earlier note under
  B15 asked for. Receiving is passive and is not charged.

The connection speaks the protocol with ``wsproto`` (sans-I/O) over a plain or
TLS ``asyncio`` stream to the pinned IP. Everything the peer sends is site
content (R11): the checks match it, they never act on it.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from wsproto import ConnectionType, WSConnection
from wsproto.events import (
    AcceptConnection,
    BytesMessage,
    CloseConnection,
    Ping,
    Pong,
    RejectConnection,
    RejectData,
    Request,
    TextMessage,
)

from seccheck.safety.audit import redact_url
from seccheck.safety.context import SafetyContext
from seccheck.safety.errors import BudgetExceededError, OutOfScopeError, RunStoppedError, UngatedActionError

SEND_METHOD = "WS"  # the "method" a message send is gated and permitted under
_DEFAULT_PORT = {"ws": 80, "wss": 443}
_READ_BYTES = 65536


class WebSocketError(Exception):
    """The connection could not be opened or used (out of scope, refused, network error)."""


@dataclass
class Upgrade:
    """The result of the opening handshake."""

    accepted: bool
    status: int | None  # 101 when accepted, else the rejection's HTTP status
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""  # a short bit of any rejection body


def _split(url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORT:
        raise WebSocketError(f"not a WebSocket URL: {url!r}")
    host = (parts.hostname or "").rstrip(".")
    port = parts.port or _DEFAULT_PORT[scheme]
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    return scheme, host, port, target


class ScopedWebSocket:
    """One WebSocket connection. Open it, send gated messages, receive, close.

    Use it as ``async with ScopedWebSocket(ctx, url, check_id=...) as ws:`` - the
    context manager always closes the socket, even if a probe raises.
    """

    def __init__(self, ctx: SafetyContext, url: str, *, check_id: str, tool: str = "checks"):
        self._ctx = ctx
        self._url = url
        self._check_id = check_id
        self._tool = tool
        self._scheme, self._host, self._port, self._target = _split(url)
        self._ws = WSConnection(ConnectionType.CLIENT)
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._closed = False

    @property
    def url(self) -> str:
        return self._url

    def _where(self, method: str) -> dict[str, object]:
        return dict(tool=self._tool, check_id=self._check_id, method=method, target=redact_url(self._url))

    # -- opening -------------------------------------------------------------------------------

    async def open(
        self,
        *,
        origin: str | None = None,
        cookies: str | None = None,
        headers: list[tuple[str, str]] | None = None,
        timeout: float = 10.0,
    ) -> Upgrade:
        """Do the upgrade handshake. Raises ``WebSocketError`` if it can't even connect; returns
        an ``Upgrade`` with ``accepted=False`` if the server refused the upgrade."""
        ctx = self._ctx
        where = self._where("GET")
        try:
            ctx.kill.check()
        except RunStoppedError as e:
            ctx.audit.event(ctx.run_id, "refused_stopped", **where, detail=str(e))
            raise
        http_scheme = "https" if self._scheme == "wss" else "http"
        decision = ctx.guard.check_parts(http_scheme, self._host, self._port, self._target.split("?")[0])
        if not decision:
            ctx.audit.event(ctx.run_id, "blocked", **where, detail=decision.reason)
            raise OutOfScopeError(f"{self._url}: {decision.reason}")
        try:
            ip = await ctx.pinner.pin(self._host)
        except OutOfScopeError as e:
            ctx.audit.event(ctx.run_id, "blocked", **where, detail=str(e))
            raise
        try:
            ctx.budget.acquire()
        except BudgetExceededError as e:
            ctx.audit.event(ctx.run_id, "refused_budget", **where, detail=str(e))
            raise
        await ctx.limiter.wait()
        try:  # the kill switch may have been hit while we waited
            ctx.kill.check()
        except RunStoppedError as e:
            ctx.audit.event(ctx.run_id, "refused_stopped", **where, detail=str(e))
            raise

        extra = [(b"User-Agent", ctx.user_agent.encode())]
        if origin is not None:
            extra.append((b"Origin", origin.encode()))
        if cookies:
            extra.append((b"Cookie", cookies.encode()))
        extra += [(k.encode(), v.encode()) for k, v in (headers or [])]

        req_id = ctx.audit.event(ctx.run_id, "request", **where,
                                 detail={"ip": ip, "websocket": "upgrade", "origin": origin or ""})  # fmt: skip
        t0 = time.perf_counter()
        try:
            await self._connect(ip, timeout)
            up = await self._handshake(origin, extra, timeout)
        except Exception as e:
            ctx.audit.event(ctx.run_id, "error", **where, ref_id=req_id,
                            duration_ms=(time.perf_counter() - t0) * 1000, detail=f"{type(e).__name__}: {e}")  # fmt: skip
            await self._hard_close()
            if isinstance(e, (RunStoppedError, BudgetExceededError, OutOfScopeError)):
                raise
            raise WebSocketError(f"{self._url}: {type(e).__name__}: {e}") from e
        ctx.audit.event(ctx.run_id, "response", **where, ref_id=req_id,
                        duration_ms=(time.perf_counter() - t0) * 1000, status=up.status)  # fmt: skip
        if not up.accepted:
            await self._hard_close()
        return up

    async def _connect(self, ip: str, timeout: float) -> None:
        ssl_ctx = ssl.create_default_context() if self._scheme == "wss" else None
        server_hostname = self._host if ssl_ctx else None
        self._reader, self._writer = await asyncio.wait_for(
            asyncio.open_connection(ip, self._port, ssl=ssl_ctx, server_hostname=server_hostname), timeout
        )

    async def _handshake(self, origin: str | None, extra: list[tuple[bytes, bytes]], timeout: float) -> Upgrade:
        assert self._reader is not None and self._writer is not None
        data = self._ws.send(Request(host=self._host_header(), target=self._target, extra_headers=extra))
        self._writer.write(data)
        await self._writer.drain()
        body = b""
        reject_status: int | None = None
        reject_headers: list[tuple[str, str]] = []
        deadline = time.monotonic() + timeout
        while True:
            chunk = await asyncio.wait_for(self._reader.read(_READ_BYTES), max(0.1, deadline - time.monotonic()))
            if not chunk:
                raise WebSocketError("the server closed the connection during the handshake")
            self._ws.receive_data(chunk)
            for event in self._ws.events():
                if isinstance(event, AcceptConnection):
                    return Upgrade(True, 101, [(k.decode(), v.decode()) for k, v in (event.extra_headers or [])])
                if isinstance(event, RejectConnection):
                    reject_status = event.status_code
                    reject_headers = [(k.decode(), v.decode()) for k, v in (event.headers or [])]
                    if not event.has_body:
                        return Upgrade(False, reject_status, reject_headers)
                if isinstance(event, RejectData):
                    body += event.data
                    if event.body_finished:
                        return Upgrade(False, reject_status, reject_headers, body[:1000].decode("utf-8", "replace"))

    def _host_header(self) -> str:
        default = _DEFAULT_PORT[self._scheme]
        return self._host if self._port == default else f"{self._host}:{self._port}"

    # -- sending (gated + budgeted per message) ------------------------------------------------

    async def send_text(self, text: str) -> None:
        """Send one text message. Needs a permit the gate granted for ``WS <url>`` (one per message),
        costs one budget unit, and is logged. Raises if un-permitted, out of budget or stopped."""
        ctx = self._ctx
        where = self._where(SEND_METHOD)
        if self._writer is None or self._closed:
            raise WebSocketError("the WebSocket is not open")
        try:
            ctx.kill.check()
        except RunStoppedError as e:
            ctx.audit.event(ctx.run_id, "refused_stopped", **where, detail=str(e))
            raise
        permit = ctx.permits.consume(SEND_METHOD, self._url)
        if permit is None:
            reason = "WebSocket message without a permit from the do-no-harm gate (R8)"
            ctx.audit.event(ctx.run_id, "refused_ungated", **where, detail=reason)
            raise UngatedActionError(f"{self._url}: {reason}")
        try:
            ctx.budget.acquire()
        except BudgetExceededError as e:
            ctx.audit.event(ctx.run_id, "refused_budget", **where, detail=str(e))
            raise
        await ctx.limiter.wait()
        try:
            ctx.kill.check()
        except RunStoppedError as e:
            ctx.audit.event(ctx.run_id, "refused_stopped", **where, detail=str(e))
            raise
        req_id = ctx.audit.event(ctx.run_id, "request", **where,
                                 detail={"websocket": "message", "nbytes": len(text), "gate_event": permit.gate_event_id})  # fmt: skip
        t0 = time.perf_counter()
        try:
            data = self._ws.send(TextMessage(data=text))
            self._writer.write(data)
            await self._writer.drain()
        except Exception as e:
            ctx.audit.event(ctx.run_id, "error", **where, ref_id=req_id,
                            duration_ms=(time.perf_counter() - t0) * 1000, detail=f"{type(e).__name__}: {e}")  # fmt: skip
            raise
        ctx.audit.event(ctx.run_id, "response", **where, ref_id=req_id,
                        duration_ms=(time.perf_counter() - t0) * 1000)  # fmt: skip

    # -- receiving (passive, not charged) ------------------------------------------------------

    async def receive(self, timeout: float = 5.0) -> str | None:
        """The next text/binary message as text, or None on timeout or close. Answers pings itself."""
        if self._reader is None or self._closed:
            return None
        parts: list[str] = []
        deadline = time.monotonic() + timeout
        while True:
            for event in self._ws.events():
                if isinstance(event, (TextMessage, BytesMessage)):
                    piece = event.data if isinstance(event, TextMessage) else event.data.decode("utf-8", "replace")
                    parts.append(piece)
                    if event.message_finished:
                        return "".join(parts)
                elif isinstance(event, Ping):
                    await self._write(self._ws.send(event.response()))
                elif isinstance(event, (CloseConnection, Pong)):
                    if isinstance(event, CloseConnection):
                        self._closed = True
                        return "".join(parts) if parts else None
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            try:
                chunk = await asyncio.wait_for(self._reader.read(_READ_BYTES), left)
            except (TimeoutError, asyncio.TimeoutError):
                return None
            if not chunk:
                self._closed = True
                return "".join(parts) if parts else None
            self._ws.receive_data(chunk)

    # -- closing -------------------------------------------------------------------------------

    async def _write(self, data: bytes) -> None:
        if self._writer is not None and not self._closed:
            self._writer.write(data)
            await self._writer.drain()

    async def close(self) -> None:
        if self._closed or self._writer is None:
            await self._hard_close()
            return
        try:
            await self._write(self._ws.send(CloseConnection(code=1000)))
        except Exception:  # noqa: BLE001  closing is best-effort
            pass
        await self._hard_close()

    async def _hard_close(self) -> None:
        self._closed = True
        if self._writer is not None:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            self._writer = None

    async def __aenter__(self) -> ScopedWebSocket:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()
