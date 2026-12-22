import asyncio
import socket

import httpx
import pytest

from seccheck.safety import (
    BudgetExceededError,
    OutOfScopeError,
    RunStoppedError,
    ScopedTcp,
    make_http_client,
    tag,
)
from seccheck.safety import ActionIntent, HarmGate
from tests.conftest import make_scope


async def permit(ctx, check_id: str, url: str) -> None:
    """Cleanup (refund/cancel of our own test order) is a write, so it goes through the gate like any other."""
    d = await HarmGate(ctx).authorize(
        ActionIntent(check_id, "POST", url, what="Undo our own test order", own_test_data=True, reversible=True)
    )
    assert d.allowed


class Recorder:
    """Inner transport standing in for the network. Records what actually got 'sent'."""

    def __init__(self, handler=None):
        self.sent: list[httpx.Request] = []
        self._handler = handler or (lambda r: httpx.Response(200, text="ok"))

    def transport(self) -> httpx.MockTransport:
        def handle(request):
            self.sent.append(request)
            return self._handler(request)

        return httpx.MockTransport(handle)


def kinds(ctx):
    return [e["kind"] for e in ctx.audit.events(ctx.run_id) if e["kind"] not in ("run_start",)]


def run(coro):
    return asyncio.run(coro)


def test_in_scope_request_is_sent_and_logged(ctx_factory):
    ctx = ctx_factory()
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            return await c.get("https://shop.test/products", extensions=tag("C1.1"))

    r = run(go())
    assert r.status_code == 200
    assert len(rec.sent) == 1
    assert ctx.run_id in rec.sent[0].headers["user-agent"]
    req, resp = ctx.audit.events(ctx.run_id)[1:]
    assert (req["kind"], req["check_id"], req["method"], req["target"]) == ("request", "C1.1", "GET", "https://shop.test/products")
    assert (resp["kind"], resp["ref_id"], resp["status"]) == ("response", req["id"], 200)
    assert ctx.budget.used == 1


@pytest.mark.parametrize("url", ["https://evil.test/", "https://shop.test/logout", "https://shop.test:22/"])
def test_out_of_scope_never_reaches_the_network(ctx_factory, url):
    ctx = ctx_factory()
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get(url, extensions=tag("C1.4"))

    with pytest.raises(OutOfScopeError):
        run(go())
    assert rec.sent == []
    assert kinds(ctx) == ["blocked"]
    assert ctx.budget.used == 0


@pytest.mark.parametrize(
    "url",
    [
        "https://shop.test/ADMIN/delete-all",
        "https://shop.test/admin//delete-all",
        "https://shop.test/admin/%2e%2e/admin/delete-all",
        "https://shop.test/%2561dmin/delete-all",
        "https://shop.test/admin/delete-all;x",
        "https://shop.test\\admin\\delete-all",
        "https://shop.test\\@evil.test/",
        "https://evil.test\\@shop.test/",
        "https://shop.test%2eevil.test/",
        "https://shop.test%00.evil.test/",
        "https://shop.test:443@evil.test/",
        "https://SHOP.TEST.evil.test/",
    ],
)
def test_tricky_urls_through_httpx_never_sent(ctx_factory, url):
    """Whatever httpx makes of these, nothing excluded or off-scope reaches the network."""
    ctx = ctx_factory()
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get(url)

    try:
        run(go())
    except (OutOfScopeError, httpx.InvalidURL, httpx.UnsupportedProtocol):
        pass
    for r in rec.sent:  # if httpx did send something, it must be in scope and not excluded
        assert r.headers["host"] in ("shop.test", "api.shop.test")
        assert r.url.host in ("93.184.215.14", "93.184.215.15")  # and to the pinned IP
        assert "delete-all" not in r.url.path.lower()


def test_connects_to_pinned_ip_with_name_kept(ctx_factory):
    ctx = ctx_factory()
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            return await c.get("https://shop.test/a")

    r = run(go())
    sent = rec.sent[0]
    assert sent.url.host == "93.184.215.14"
    assert sent.headers["host"] == "shop.test"
    assert sent.extensions["sni_hostname"] == "shop.test"  # TLS still verifies the name
    assert r.request.url.host == "shop.test"  # caller still sees the name


def test_dns_rebinding_to_internal_address_blocked(ctx_factory):
    from tests.conftest import FakeResolver

    ctx = ctx_factory(make_scope(allowed_hosts=["shop.test"]), resolver=FakeResolver({"shop.test": ["10.0.0.5"]}))
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get("https://shop.test/")

    with pytest.raises(OutOfScopeError, match="internal address"):
        run(go())
    assert rec.sent == []
    assert kinds(ctx) == ["blocked"]


def test_pin_survives_dns_change(ctx_factory):
    from tests.conftest import FakeResolver

    res = FakeResolver()
    ctx = ctx_factory(resolver=res)
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get("https://shop.test/1")
            res.table["shop.test"] = ["169.254.169.254"]  # attacker re-points DNS mid-run
            await c.get("https://shop.test/2")

    run(go())
    assert [r.url.host for r in rec.sent] == ["93.184.215.14", "93.184.215.14"]
    assert res.calls == ["shop.test"]


def test_redirect_out_of_scope_is_blocked_at_the_hop(ctx_factory):
    ctx = ctx_factory()

    def handler(request):
        if request.headers["host"] == "shop.test":
            return httpx.Response(302, headers={"Location": "https://evil.test/steal"})
        return httpx.Response(200)

    rec = Recorder(handler)

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get("https://shop.test/go", extensions=tag("C7.5"))

    with pytest.raises(OutOfScopeError, match="evil.test"):
        run(go())
    assert [(r.headers["host"], r.url.path) for r in rec.sent] == [("shop.test", "/go")]
    events = ctx.audit.events(ctx.run_id)
    assert [e["kind"] for e in events[1:]] == ["request", "response", "blocked"]
    assert events[-1]["check_id"] == "C7.5"  # attribution survives the redirect hop


def test_in_scope_redirect_followed_and_each_hop_logged(ctx_factory):
    ctx = ctx_factory()

    def handler(request):
        if request.url.path == "/a":
            return httpx.Response(301, headers={"Location": "https://api.shop.test/b"})
        return httpx.Response(200)

    rec = Recorder(handler)

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            return await c.get("https://shop.test/a")

    assert run(go()).status_code == 200
    assert kinds(ctx) == ["request", "response", "request", "response"]
    assert ctx.budget.used == 2


def test_budget_refuses_then_cleanup_still_goes(ctx_factory):
    ctx = ctx_factory(make_scope(limits={"rps": 50, "max_requests": 2, "max_runtime_min": 60}))
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get("https://shop.test/1")
            await c.get("https://shop.test/2")
            with pytest.raises(BudgetExceededError):
                await c.get("https://shop.test/3")
            await permit(ctx, "C4.7", "https://shop.test/refund")
            await c.post("https://shop.test/refund", extensions=tag("C4.7", cleanup=True))

    run(go())
    assert [r.url.path for r in rec.sent] == ["/1", "/2", "/refund"]
    assert "refused_budget" in kinds(ctx)


def test_kill_switch_stops_requests_but_not_cleanup(ctx_factory):
    ctx = ctx_factory()
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get("https://shop.test/1")
            (ctx.run_dir / "STOP").touch()
            with pytest.raises(RunStoppedError):
                await c.get("https://shop.test/2")
            await permit(ctx, "C4.14", "https://shop.test/cancel")
            await c.post("https://shop.test/cancel", extensions=tag("C4.14", cleanup=True))
            await permit(ctx, "C4.14", "https://evil.test/cancel")
            with pytest.raises(OutOfScopeError):  # cleanup is still scope-checked
                await c.post("https://evil.test/cancel", extensions=tag("C4.14", cleanup=True))

    run(go())
    assert [r.url.path for r in rec.sent] == ["/1", "/cancel"]
    assert kinds(ctx).count("refused_stopped") == 1


def test_network_error_is_logged_after_request(ctx_factory):
    ctx = ctx_factory()

    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    async def go():
        async with make_http_client(ctx, inner=Recorder(handler).transport()) as c:
            await c.get("https://shop.test/")

    with pytest.raises(httpx.ConnectError):
        run(go())
    req, err = ctx.audit.events(ctx.run_id)[1:]
    assert req["kind"] == "request" and err["kind"] == "error" and err["ref_id"] == req["id"]


def test_secrets_in_query_are_not_logged(ctx_factory):
    ctx = ctx_factory()

    async def go():
        async with make_http_client(ctx, inner=Recorder().transport()) as c:
            await c.get("https://shop.test/reset", params={"token": "s3cr3t", "u": "1"})

    run(go())
    rows = ctx.audit.events(ctx.run_id)
    assert all("s3cr3t" not in str(r) for r in rows)


@pytest.mark.parametrize("kw", ["transport", "mounts", "proxy", "trust_env"])
def test_client_refuses_bypass_kwargs(ctx_factory, kw):
    with pytest.raises(TypeError, match="bypass"):
        make_http_client(ctx_factory(), **{kw: None})


# --- TCP -------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_tcp_probe_reads_banner_and_logs(ctx_factory):
    port = _free_port()
    ctx = ctx_factory(make_scope(f"http://127.0.0.1:{port}"))
    got: list[bytes] = []

    async def go():
        async def serve(reader, writer):
            writer.write(b"+OK banner\r\n")
            await writer.drain()
            got.append(await reader.read(100))
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", port)
        async with server:
            await HarmGate(ctx).authorize(ActionIntent("C1.8", "TCP", f"tcp://127.0.0.1:{port}", what="Send PING"))
            return await ScopedTcp(ctx).probe("127.0.0.1", port, check_id="C1.8", payload=b"PING\r\n")

    assert run(go()) == b"+OK banner\r\n"
    req, resp = [e for e in ctx.audit.events(ctx.run_id) if e["kind"] in ("request", "response")]
    assert (req["kind"], req["target"], resp["bytes"]) == ("request", f"tcp://127.0.0.1:{port}", 12)


def test_tcp_disallowed_port_never_connects(ctx_factory):
    ctx = ctx_factory()
    with pytest.raises(OutOfScopeError):
        run(ScopedTcp(ctx).probe("127.0.0.1", 22, check_id="C1.8"))
    with pytest.raises(OutOfScopeError):
        run(ScopedTcp(ctx).probe("evil.test", 6379, check_id="C1.8"))
    assert kinds(ctx) == ["blocked", "blocked"]
    assert ctx.budget.used == 0


def test_context_close_writes_run_end(ctx_factory):
    ctx = ctx_factory()
    ctx.close()
    # reopen to read: close() closed the connection
    from seccheck.safety import AuditLog

    log = AuditLog(ctx.run_dir / "audit.sqlite")
    assert log.events(ctx.run_id)[-1]["kind"] == "run_end"
    log.close()


def test_burst_skips_rate_limit_but_still_budgets_permits_and_logs(ctx_factory):
    """The C4.4 burst allowance: tag(burst=True) skips the rate limiter's even spacing, but the
    requests still consume the budget, need a permit, and are audited."""
    ctx = ctx_factory()
    rec = Recorder()
    waits = {"n": 0}
    original = ctx.limiter.wait

    async def counting_wait():
        waits["n"] += 1
        return await original()

    ctx.limiter.wait = counting_wait  # type: ignore[method-assign]
    url = "https://shop.test/rest/reward/claim"

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.get("https://shop.test/warm")  # a normal request: spaced by the limiter
            d = await HarmGate(ctx).authorize(ActionIntent(
                "C4.4", "POST", url, what="Race a one-time claim", own_test_data=True, reversible=True, repeat=3))
            assert d.allowed
            return await asyncio.gather(*(
                c.post(url, json={"i": i}, extensions=tag("C4.4", burst=True)) for i in range(3)
            ))

    responses = run(go())
    assert [r.status_code for r in responses] == [200, 200, 200]
    assert len([r for r in rec.sent if r.url.path.endswith("/claim")]) == 3
    assert waits["n"] == 1  # only the warm-up GET was spaced; the 3 burst requests were not
    assert ctx.budget.used == 4  # but all four still counted against the budget
    assert kinds(ctx).count("request") == 4


def test_burst_still_needs_a_permit(ctx_factory):
    """A burst-tagged POST with no gate permit is refused by the network layer, like any write."""
    from seccheck.safety import UngatedActionError

    ctx = ctx_factory()
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            with pytest.raises(UngatedActionError):
                await c.post("https://shop.test/rest/reward/claim", extensions=tag("C4.4", burst=True))

    run(go())
    assert rec.sent == []
    assert "refused_ungated" in kinds(ctx)
