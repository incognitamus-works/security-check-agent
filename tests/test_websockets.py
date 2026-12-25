"""C9.3 WebSocket checks and the scoped WebSocket client (C9, B18).

A real wsproto server runs on loopback for each test (``httpx.MockTransport`` can't
do upgrades), and the real ``ScopedWebSocket`` connects to it through a live
``SafetyContext``. Nothing leaves the machine. The safety tests check that the
upgrade is scope-checked and budgeted, and that a message can't be sent without a
gate permit.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from wsproto import ConnectionType, WSConnection
from wsproto.events import (
    AcceptConnection,
    CloseConnection,
    Ping,
    Request,
    RejectConnection,
    TextMessage,
)

from seccheck.checks.base import ModuleRegistry
from seccheck.checks.websockets import FOREIGN_ORIGIN, WebSocketModule
from seccheck.models.findings import OutcomeStatus, Severity
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Page, SiteMap
from seccheck.safety import (
    ActionIntent,
    CallbackApprover,
    ApprovalAnswer,
    Effect,
    NoApprover,
    ScopedWebSocket,
    UngatedActionError,
)
from tests.conftest import make_scope
from tests.test_orchestrator import run

APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))


@dataclass
class WsServer:
    """A tiny configurable WebSocket server for one test.

    check_origin: reject a foreign Origin. require_cookie: reject an upgrade with no Cookie.
    push: text sent unsolicited right after accept. reply: 'echo' | 'refuse' | None, how a client
    message is answered. idle_close: close right after accept (so a silent accept returns fast).
    """

    check_origin: bool = False
    require_cookie: bool = False
    push: str | None = None
    reply: str | None = None
    idle_close: bool = False
    allow_origin: str = "http://127.0.0.1"
    seen_origins: list[bytes | None] = None  # type: ignore[assignment]

    def __post_init__(self):
        self.seen_origins = []

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ws = WSConnection(ConnectionType.SERVER)
        try:
            if not await self._handshake(ws, reader, writer):
                return
            await self._messages(ws, reader, writer)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def _handshake(self, ws, reader, writer) -> bool:
        while True:
            data = await reader.read(65536)
            if not data:
                return False
            ws.receive_data(data)
            for event in ws.events():
                if isinstance(event, Request):
                    hdrs = {k.lower(): v for k, v in event.extra_headers}
                    origin = hdrs.get(b"origin")
                    self.seen_origins.append(origin)
                    if self.check_origin and origin is not None and origin != self.allow_origin.encode():
                        writer.write(ws.send(RejectConnection(status_code=403)))
                        await writer.drain()
                        return False
                    if self.require_cookie and b"cookie" not in hdrs:
                        writer.write(ws.send(RejectConnection(status_code=401)))
                        await writer.drain()
                        return False
                    writer.write(ws.send(AcceptConnection()))
                    if self.push is not None:
                        writer.write(ws.send(TextMessage(data=self.push)))
                    await writer.drain()
                    if self.idle_close:
                        writer.write(ws.send(CloseConnection(code=1000)))
                        await writer.drain()
                        return False
                    return True

    async def _messages(self, ws, reader, writer) -> None:
        while True:
            data = await reader.read(65536)
            if not data:
                return
            ws.receive_data(data)
            for event in ws.events():
                if isinstance(event, TextMessage):
                    if self.reply == "echo":
                        writer.write(ws.send(TextMessage(data="ok: " + event.data)))
                    elif self.reply == "refuse":
                        writer.write(ws.send(TextMessage(data="unauthorized: please log in")))
                    await writer.drain()
                elif isinstance(event, Ping):
                    writer.write(ws.send(event.response()))
                    await writer.drain()
                elif isinstance(event, CloseConnection):
                    writer.write(ws.send(event.response()))
                    await writer.drain()
                    return


async def _with_server(srv: WsServer, coro_of):
    server = await asyncio.start_server(srv.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        return await coro_of(port)
    finally:
        server.close()
        await server.wait_closed()


def go(ctx_factory, srv: WsServer, *, approver=APPROVE):
    async def inner(port):
        target = f"http://127.0.0.1:{port}"
        ws_url = f"ws://127.0.0.1:{port}/ws"
        scope = make_scope(target, checks={"enable": ["C9.3"]}, allowed_hosts=["127.0.0.1"])
        ctx = ctx_factory(scope)
        sm = SiteMap(target=target, run_id="r", started_at=datetime.now(UTC),
                     pages=[Page(url=target + "/", status=200, title="App")],
                     endpoints=[Endpoint(method=None, path="/ws", host="127.0.0.1", sources=["websocket"],
                                         examples=[ws_url])],
                     features={"WEBSOCKETS": ["ws /ws"]})  # fmt: skip
        orch = Orchestrator(ctx, registry=ModuleRegistry([WebSocketModule()]), env={}, approver=approver)
        return await orch.run(sm)

    return run(_with_server(srv, inner))


def _tags(res):
    return {t for f in res.findings for t in f.tags}


# -- cross-site (CSWSH) ------------------------------------------------------------------------


def test_foreign_origin_accepted_is_flagged(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=False, idle_close=True))
    assert res.outcome("C9.3").status is OutcomeStatus.RAN
    assert "cross_site_websocket" in _tags(res)
    f = next(f for f in res.findings if "cross_site_websocket" in f.tags)
    assert f.severity is Severity.HIGH


def test_origin_checked_is_not_flagged(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=True, idle_close=True))
    assert "cross_site_websocket" not in _tags(res)
    assert "checks Origin" in (res.outcome("C9.3").reason or "")


# -- auth on connect ---------------------------------------------------------------------------


def test_unsolicited_push_to_unauthenticated_client_is_flagged(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=True, push="live price: 42"))
    # Origin is checked (no CSWSH), but data is pushed to an unauthenticated client.
    assert "cross_site_websocket" not in _tags(res)
    assert "websocket_no_auth" in _tags(res)


def test_silent_accept_is_only_noted(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=True, idle_close=True))
    assert "websocket_no_auth" not in _tags(res)


def test_auth_required_on_connect_is_clean(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=True, require_cookie=True))
    assert res.findings == []
    assert res.outcome("C9.3").status is OutcomeStatus.RAN


# -- auth per message (gated) ------------------------------------------------------------------


def test_message_answered_without_auth_is_flagged(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=True, reply="echo"))
    assert "websocket_message_no_auth" in _tags(res)


def test_message_refused_is_not_flagged(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=True, reply="refuse"))
    assert "websocket_message_no_auth" not in _tags(res)


def test_per_message_probe_needs_approval(ctx_factory):
    res = go(ctx_factory, WsServer(check_origin=True, reply="echo"), approver=NoApprover())
    # Without approval the message is never sent, so no per-message finding.
    assert "websocket_message_no_auth" not in _tags(res)


# -- the scoped client's own safety ------------------------------------------------------------


def test_sending_without_a_permit_is_refused(ctx_factory):
    """A message send with no gate permit raises, even though the connection opened."""
    srv = WsServer(check_origin=False, reply="echo")

    async def inner(port):
        ws_url = f"ws://127.0.0.1:{port}/ws"
        scope = make_scope(f"http://127.0.0.1:{port}", allowed_hosts=["127.0.0.1"])
        ctx = ctx_factory(scope)
        async with ScopedWebSocket(ctx, ws_url, check_id="C9.3") as ws:
            up = await ws.open()
            assert up.accepted
            with pytest.raises(UngatedActionError):
                await ws.send_text("hello")  # no permit granted by the gate
        return ctx

    ctx = run(_with_server(srv, inner))
    assert list(ctx.audit.events(ctx.run_id, kind="refused_ungated"))


def test_open_and_send_are_budgeted_and_audited(ctx_factory):
    """Opening costs one budget unit; each sent message costs another and is logged."""
    srv = WsServer(check_origin=False, reply="echo")

    async def inner(port):
        ws_url = f"ws://127.0.0.1:{port}/ws"
        scope = make_scope(f"http://127.0.0.1:{port}", allowed_hosts=["127.0.0.1"])
        ctx = ctx_factory(scope)
        # Grant a permit for one WS message the way the gate would.
        from seccheck.safety import HarmGate
        gate = HarmGate(ctx, APPROVE)
        await gate.authorize(ActionIntent(check_id="C9.3", method="WS", url=ws_url,
                                          what="send one probe", effects=frozenset({Effect.READ}),
                                          own_test_data=False, reversible=True, repeat=1))
        before = ctx.budget.used
        async with ScopedWebSocket(ctx, ws_url, check_id="C9.3") as ws:
            assert (await ws.open()).accepted
            await ws.send_text("hi")
            assert await ws.receive(timeout=3.0) == "ok: hi"
        return ctx, before

    ctx, before = run(_with_server(srv, inner))
    assert ctx.budget.used - before == 2  # the upgrade + one message
    msgs = [e for e in ctx.audit.events(ctx.run_id, kind="request") if e.get("method") == "WS"]
    assert len(msgs) == 1


def test_out_of_scope_websocket_is_refused(ctx_factory):
    from seccheck.safety import OutOfScopeError

    async def inner(port):
        scope = make_scope(f"http://127.0.0.1:{port}", allowed_hosts=["127.0.0.1"])
        ctx = ctx_factory(scope)
        async with ScopedWebSocket(ctx, "ws://evil.invalid/ws", check_id="C9.3") as ws:
            with pytest.raises(OutOfScopeError):
                await ws.open()
        return ctx

    ctx = run(_with_server(WsServer(), inner))
    assert list(ctx.audit.events(ctx.run_id, kind="blocked"))
