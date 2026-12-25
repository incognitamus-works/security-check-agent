"""Regression tests for the problems the code review (B18a) found in the safety core."""

from __future__ import annotations

import asyncio
import builtins
import threading
import time
from decimal import Decimal

import httpx
import pytest

from seccheck.checks._common import fetch
from seccheck.checks.base import RunContext
from seccheck.safety import (
    ApprovalAnswer,
    CallbackApprover,
    ConsoleApprover,
    HarmGate,
    RunStoppedError,
    UngatedActionError,
    make_http_client,
)
from seccheck.safety.dns import is_internal
from seccheck.safety.gate import ApprovalRequest
from seccheck.safety.harm import classify, looks_destructive
from seccheck.safety.permits import needs_permit
from seccheck.safety.spend import OrderStatus, Placed, SpendLedger
from tests.conftest import make_scope
from tests.test_gate import intent, kinds

# -- URLs that do something ---------------------------------------------------


@pytest.mark.parametrize("path", [
    "/deleteAccount", "/api/removeItem?id=3", "/%64elete/7", "/%2564elete/7", "/cart?do=cancelOrder", "/XMLDelete",
    "/DELETE/7", "/orders/7/dEleTe",
])  # fmt: skip
def test_destructive_words_are_seen_in_any_spelling(path):
    url = "https://shop.test" + path
    assert looks_destructive(url) and needs_permit("GET", url)


@pytest.mark.parametrize("path", ["/undeleted-scenes", "/avoid", "/dropdown", "/cancellation-policy", "/removeable"])
def test_ordinary_words_are_not_destructive(path):
    assert not looks_destructive("https://shop.test" + path)


# -- internal addresses -------------------------------------------------------


@pytest.mark.parametrize("ip", ["100.64.0.1", "100.100.100.200", "64:ff9b::a9fe:a9fe", "2002:a00:1::1", "::ffff:100.64.0.1"])
def test_internal_addresses_in_disguise(ip):
    assert is_internal(ip)


@pytest.mark.parametrize("ip", ["100.63.255.255", "100.128.0.1", "64:ff9b::808:808", "2002:808:808::1"])
def test_public_addresses_next_to_them(ip):
    assert not is_internal(ip)


# -- a check that meets a destructive-looking redirect ------------------------


def test_fetch_survives_a_destructive_redirect(ctx_factory):
    seen = []

    def shop(request):
        seen.append(request.url.path)
        return httpx.Response(302, headers={"location": "/account/delete"})

    async def go():
        ctx = ctx_factory()
        async with make_http_client(ctx, inner=httpx.MockTransport(shop)) as client:
            rc = RunContext(ctx, {}, None, client, HarmGate(ctx), None)
            assert await fetch(rc, "C7.1", "https://shop.test/start") is None
            with pytest.raises(UngatedActionError):  # a write without a permit is a bug in the check, so it stays loud
                await fetch(rc, "C7.1", "https://shop.test/x", method="POST")
        return rc

    rc = asyncio.run(go())
    assert seen == ["/start"]
    assert "C7.1" in rc.unjudged and "state-changing" in rc.notes["C7.1"][0]


# -- the question to the expert -----------------------------------------------


def test_stopping_the_run_withdraws_the_open_question(ctx_factory):
    ctx = ctx_factory(make_scope(on_doubtful="ask"))
    cancelled = []

    async def never(req):
        asyncio.get_running_loop().call_later(0.05, ctx.kill.stop, "Ctrl+C")
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    began = time.monotonic()
    decision = asyncio.run(HarmGate(ctx, CallbackApprover(never)).authorize(intent()))
    assert time.monotonic() - began < 5 and cancelled
    assert not decision and "stopped" in decision.skip.why_skipped
    assert "approval_unanswered" in kinds(ctx)


def test_a_question_waiting_behind_another_is_not_asked_after_a_stop(ctx_factory):
    ctx = ctx_factory(make_scope(on_doubtful="ask"))

    async def answer(req):
        await asyncio.sleep(0.05)
        ctx.kill.stop("Ctrl+C")
        return ApprovalAnswer(True, "expert")

    approver = CallbackApprover(answer)

    async def go():
        gate = HarmGate(ctx, approver)
        return await asyncio.gather(gate.authorize(intent()), gate.authorize(intent()))

    first, second = asyncio.run(go())
    assert first and not second and len(approver.asked) == 1


def test_cleaning_up_after_a_stop_can_still_ask(ctx_factory):
    ctx = ctx_factory(make_scope(on_doubtful="ask"))
    ctx.kill.stop("Ctrl+C")
    assert asyncio.run(HarmGate(ctx, CallbackApprover(lambda r: ApprovalAnswer(True, "expert"))).authorize(intent()))


def _request(ctx):
    i = intent()
    return ApprovalRequest(ctx.run_id, i, classify(i, ctx.scope), "staging", i.url)


def test_console_question_timeout_leaves_nothing_behind(ctx_factory, monkeypatch):
    """The late line answers neither the question that ran out nor the next one, and no thread holds up the exit."""
    lines: list[str] = []
    typed = threading.Semaphore(0)

    def read(prompt=""):
        typed.acquire()
        return lines.pop(0)

    def type_line(text):
        lines.append(text)
        typed.release()

    monkeypatch.setattr(builtins, "input", read)
    ctx = ctx_factory()
    approver = ConsoleApprover(timeout_s=0.2)

    async def go():
        assert await approver.ask(_request(ctx)) is None
        waiting = [t for t in threading.enumerate() if t.name == "approval-prompt"]
        assert len(waiting) == 1 and waiting[0].daemon
        type_line("yes")  # too late, and before the next question is shown
        await asyncio.to_thread(waiting[0].join, 5)
        assert await approver.ask(_request(ctx)) is None
        approver._timeout = 5
        asyncio.get_running_loop().call_later(0.1, type_line, "yes")
        answer = await approver.ask(_request(ctx))
        assert answer.approved
        asyncio.get_running_loop().call_later(0.1, type_line, "nope")
        assert not (await approver.ask(_request(ctx))).approved

    asyncio.run(go())


def test_console_question_without_a_terminal(ctx_factory, monkeypatch):
    def closed(prompt=""):
        raise EOFError

    monkeypatch.setattr(builtins, "input", closed)
    assert asyncio.run(ConsoleApprover(timeout_s=30).ask(_request(ctx_factory()))) is None


# -- the spend ledger ---------------------------------------------------------


def _ledger(ctx_factory, approver=None):
    ctx = ctx_factory(make_scope(environment="staging", payments={"provider": "stripe", "mode": "test"}))
    return ctx, SpendLedger(ctx, HarmGate(ctx, approver))


async def _place(ledger, send, refund):
    return await ledger.place("C4.5", amount="3.00", currency="EUR", what="test order", method="POST",
                              url="https://shop.test/api/orders", send=send, refund=refund)  # fmt: skip


def test_cancelled_payment_is_flagged_for_the_owner(ctx_factory):
    ctx, ledger = _ledger(ctx_factory)

    async def go():
        async def send(note):
            await asyncio.sleep(60)

        task = asyncio.create_task(_place(ledger, send, None))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert ledger.orders[0].status is OrderStatus.UNKNOWN and ledger.rows()[0]["needs_owner"]


@pytest.mark.parametrize("charged", ["NaN", "Infinity", "-3", "free"])
def test_a_charge_that_is_no_amount_is_unknown(ctx_factory, charged):
    ctx, ledger = _ledger(ctx_factory)

    async def send(note):
        return Placed("X1", charged)

    with pytest.raises((ValueError, ArithmeticError)):
        asyncio.run(_place(ledger, send, None))
    assert ledger.orders[0].status is OrderStatus.UNKNOWN


@pytest.mark.parametrize("answer", ["NaN", "Infinity", "-1"])
def test_one_odd_refund_does_not_stop_the_others(ctx_factory, answer):
    ctx, ledger = _ledger(ctx_factory)

    async def go():
        for n, refunded in enumerate((answer, "3.00")):
            async def send(note, n=n):
                return Placed(f"X{n}", Decimal("3.00"))

            async def refund(order, refunded=refunded):
                return refunded

            await _place(ledger, send, refund)
        await ledger.refund_all()

    asyncio.run(go())
    assert [o.status for o in ledger.orders] == [OrderStatus.REFUND_FAILED, OrderStatus.REFUNDED]


def test_a_free_order_counts_as_refunded(ctx_factory):
    ctx, ledger = _ledger(ctx_factory)

    async def go():
        async def send(note):
            return Placed("X", Decimal("0"))

        async def refund(order):
            return Decimal("0")

        await _place(ledger, send, refund)
        await ledger.refund_all()

    asyncio.run(go())
    assert ledger.orders[0].status is OrderStatus.REFUNDED


# -- the run's own stops ------------------------------------------------------


def test_failed_login_burst_does_not_hide_a_stop(ctx_factory, monkeypatch):
    from seccheck.checks import auth

    ctx = ctx_factory()

    class Prepared:
        url = "https://shop.test/login"

    async def prepare(rc, cid, cred):
        return Prepared()

    async def send(rc, cid, prepared):
        raise RunStoppedError("Ctrl+C")

    monkeypatch.setattr(auth, "prepare_login", prepare)
    monkeypatch.setattr(auth, "send_login", send)
    rc = RunContext(ctx, {}, None, None, HarmGate(ctx), None)
    with pytest.raises(RunStoppedError):
        asyncio.run(auth.AuthModule()._failed_burst(rc))


# -- the network layer --------------------------------------------------------


def test_method_override_header_needs_a_permit(ctx_factory):
    seen = []

    def shop(request):
        seen.append(request.url.path)
        return httpx.Response(200)

    async def go():
        ctx = ctx_factory()
        async with make_http_client(ctx, inner=httpx.MockTransport(shop)) as client:
            await client.get("https://shop.test/a", headers={"X-HTTP-Method-Override": "get"})
            with pytest.raises(UngatedActionError):
                await client.get("https://shop.test/b", headers={"X-HTTP-Method-Override": "DELETE"})
        return ctx

    ctx = asyncio.run(go())
    assert seen == ["/a"] and "refused_ungated" in kinds(ctx)


@pytest.mark.parametrize("probe", ["tcp", "tls"])
def test_probe_waiting_its_turn_notices_a_stop(ctx_factory, probe):
    from seccheck.safety import ScopedTcp
    from seccheck.safety.net import tls_handshake

    ctx = ctx_factory()

    async def stop_meanwhile():
        ctx.kill.stop("Ctrl+C")

    ctx.limiter.wait = stop_meanwhile
    go = (ScopedTcp(ctx).probe("shop.test", 443, check_id="C1.8") if probe == "tcp"
          else tls_handshake(ctx, "shop.test", 443, check_id="C8.5"))  # fmt: skip
    with pytest.raises(RunStoppedError):
        asyncio.run(go)
    assert "refused_stopped" in kinds(ctx) and "request" not in kinds(ctx)


@pytest.mark.parametrize(("path", "kept"), [
    ("/reset/3f9a7c21d5e84b60", False), ("/api/invite/AbCdEfGhIjKlMnOpQr", False),
    ("/x/eyJhbGciOiJI.eyJzdWIiOiIx.c2ln", False), ("/orders/3f9a7c21d5e84b60", True),
    ("/reset/password-instructions", True), ("/invite/42", True),
])  # fmt: skip
def test_one_time_tokens_in_a_path_stay_out_of_the_audit_log(path, kept):
    from seccheck.safety.audit import redact_url

    assert (redact_url("https://shop.test" + path) == "https://shop.test" + path) is kept
