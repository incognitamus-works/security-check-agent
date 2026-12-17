"""Do-no-harm gate (B3, R8): classification, on_doubtful modes, approvals, and enforcement in the network layer."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime

import httpx
import pytest

from seccheck.models.findings import OutcomeStatus
from seccheck.safety import (
    ActionIntent,
    ApprovalAnswer,
    CallbackApprover,
    Effect,
    Harm,
    HarmGate,
    ScopedTcp,
    UngatedActionError,
    classify,
    make_http_client,
    tag,
)
from seccheck.safety.permits import PermitBook
from tests.conftest import make_scope
from tests.test_net import Recorder, _free_port

W, D, P, S = Effect.WRITE, Effect.DELETE, Effect.PAY, Effect.SEND


def run(coro):
    return asyncio.run(coro)


def intent(check="C3.1", method="POST", url="https://shop.test/api/profile", **kw) -> ActionIntent:
    kw.setdefault("what", "Change user B's profile name while logged in as user A")
    return ActionIntent(check_id=check, method=method, url=url, **kw)


def prod_scope(**kw):
    return make_scope(environment="production", **kw)


def yes(req):
    return ApprovalAnswer(True, "expert@test")


def no(req):
    return ApprovalAnswer(False, "expert@test", note="not on my site")


def kinds(ctx):
    return [e["kind"] for e in ctx.audit.events(ctx.run_id) if e["kind"] != "run_start"]


# -- classification -----------------------------------------------------------


@pytest.mark.parametrize(
    "kw, env, level",
    [
        # reads
        (dict(method="GET", url="https://shop.test/products"), "staging", Harm.SAFE),
        (dict(method="GET", url="https://shop.test/products"), "production", Harm.SAFE),
        # a GET is not trusted when the URL reads like an action
        (dict(method="GET", url="https://shop.test/orders/7/delete"), "staging", Harm.DOUBTFUL),
        (dict(method="GET", url="https://shop.test/account?action=cancel"), "production", Harm.UNSAFE),
        # a POST is a write whatever the module declares
        (dict(effects={Effect.READ}), "staging", Harm.DOUBTFUL),
        (dict(effects={Effect.READ}), "production", Harm.UNSAFE),
        # own test data, reversible: fine everywhere
        (dict(own_test_data=True, reversible=True), "staging", Harm.SAFE),
        (dict(own_test_data=True, reversible=True), "production", Harm.SAFE),
        (dict(own_test_data=True), "production", Harm.DOUBTFUL),
        # deleting
        (dict(method="DELETE", effects={D}, own_test_data=True, reversible=True), "staging", Harm.SAFE),
        (dict(method="DELETE", effects={D}, own_test_data=True), "staging", Harm.DOUBTFUL),
        (dict(method="DELETE", effects={D}), "staging", Harm.UNSAFE),
        (dict(method="DELETE", effects={D}, reversible=True), "production", Harm.UNSAFE),
        # messages
        (dict(effects={S}, real_recipients=True, own_test_data=True, reversible=True), "staging", Harm.UNSAFE),
        (dict(effects={S}, own_test_data=True, reversible=True), "staging", Harm.SAFE),
    ],
)
def test_classification(kw, env, level):
    scope = make_scope(environment=env)
    c = classify(intent(**kw), scope)
    assert c.level is level, c.reasons
    assert c.reasons


def test_staging_only_check_is_unsafe_on_production():
    c = classify(intent("C4.6", method="GET", url="https://shop.test/x"), prod_scope())
    assert c.level is Harm.UNSAFE and "staging-only" in c.reasons[0]


PURCHASES = {
    "enabled": True, "approved_by": "Owner", "approval_reference": "p.pdf",
    "window": {"start": "2026-12-20T09:00", "end": "2026-12-20T12:00"}, "payment_source": "store_credit",
    "max_per_order": "5", "max_total_spend": "50", "max_orders": 3, "currency": "EUR",
    "order_note": "SECURITY TEST - DO NOT SHIP", "allowed_checks": ["C4.1"],
}  # fmt: skip


@pytest.mark.parametrize(
    "scope_kw, check, now, level",
    [
        (dict(environment="staging", payments={"provider": "stripe", "mode": "test"}), "C4.1", None, Harm.SAFE),
        (dict(environment="staging"), "C4.1", None, Harm.DOUBTFUL),  # provider mode unknown
        (dict(environment="production"), "C4.1", None, Harm.UNSAFE),  # no R7 approval
        (dict(environment="production", production_purchases=PURCHASES), "C4.1", datetime(2026, 12, 20, 10), Harm.SAFE),
        (dict(environment="production", production_purchases=PURCHASES), "C4.1", datetime(2026, 12, 21, 10), Harm.UNSAFE),
        (dict(environment="production", production_purchases=PURCHASES), "C4.2", datetime(2026, 12, 20, 10), Harm.UNSAFE),
    ],
)
def test_payment_classification(scope_kw, check, now, level):
    i = intent(check, url="https://shop.test/checkout/pay", effects={P}, own_test_data=True, reversible=True)
    c = classify(i, make_scope(**scope_kw), now)
    assert c.level is level, c.reasons


def test_intent_validation():
    with pytest.raises(ValueError):
        intent("C99.1")
    with pytest.raises(ValueError):
        intent(what="  ")
    assert intent(method="post").method == "POST"


# -- gate modes -----------------------------------------------------------------


def test_safe_action_proceeds_without_asking(ctx_factory):
    ctx = ctx_factory()
    approver = CallbackApprover(yes)
    gate = HarmGate(ctx, approver)
    d = run(gate.authorize(intent(own_test_data=True, reversible=True)))
    assert d.allowed and d.level is Harm.SAFE and d.approved_by is None
    assert approver.asked == []
    assert kinds(ctx) == ["gate"]


def test_doubtful_pauses_and_proceeds_on_approval(ctx_factory):
    ctx = ctx_factory()
    approver = CallbackApprover(yes)
    gate = HarmGate(ctx, approver)
    d = run(gate.authorize(intent(risk="could overwrite another user's name")))
    assert d.allowed and d.level is Harm.DOUBTFUL and d.approved_by == "expert@test"
    assert len(approver.asked) == 1 and approver.asked[0].intent.risk.startswith("could")
    assert kinds(ctx) == ["gate", "approval_requested", "approval_granted"]
    granted = ctx.audit.events(ctx.run_id, "approval_granted")[0]
    assert granted["ref_id"] == d.gate_event_id and json.loads(granted["detail"])["by"] == "expert@test"
    assert gate.skips == []


@pytest.mark.parametrize("answer, kind, text", [(no, "approval_declined", "declined"), (lambda r: None, "approval_unanswered", "not obtained")])
def test_doubtful_declined_or_unanswered_is_skipped_and_logged(ctx_factory, answer, kind, text):
    ctx = ctx_factory()
    gate = HarmGate(ctx, CallbackApprover(answer))
    d = run(gate.authorize(intent(risk="could overwrite another user's name")))
    assert not d.allowed and d.skip is not None
    assert kinds(ctx) == ["gate", "approval_requested", kind, "skipped_doubtful"]
    rec = gate.skips[0]
    assert text in rec.why_skipped
    assert "user B's profile" in rec.as_reason() and "overwrite" in rec.as_reason()
    out = gate.skipped_outcome("C3.1")
    assert out is not None and out.status is OutcomeStatus.SKIPPED and text in out.reason


def test_broken_approver_counts_as_no(ctx_factory):
    def boom(req):
        raise RuntimeError("terminal closed")

    ctx = ctx_factory()
    d = run(HarmGate(ctx, CallbackApprover(boom)).authorize(intent()))
    assert not d.allowed
    assert "approval_unanswered" in kinds(ctx)


def test_unsafe_is_never_sent_or_offered(ctx_factory):
    ctx = ctx_factory(prod_scope())
    approver = CallbackApprover(yes)  # would say yes, but must never be asked
    gate = HarmGate(ctx, approver)
    d = run(gate.authorize(intent(method="DELETE", effects={D})))
    assert not d.allowed and d.level is Harm.UNSAFE
    assert approver.asked == []
    assert kinds(ctx) == ["gate", "refused_unsafe"]
    assert ctx.permits.consume("DELETE", "https://shop.test/api/profile") is None


def test_on_doubtful_skip_never_asks(ctx_factory):
    ctx = ctx_factory(make_scope(on_doubtful="skip"))
    approver = CallbackApprover(yes)
    d = run(HarmGate(ctx, approver).authorize(intent()))
    assert not d.allowed and approver.asked == []
    assert "on_doubtful: skip" in d.skip.why_skipped


def test_on_doubtful_pre_approved(ctx_factory):
    ctx = ctx_factory(make_scope(on_doubtful="pre_approved", pre_approved_checks=["C3.1"]))
    approver = CallbackApprover(yes)
    gate = HarmGate(ctx, approver)
    allowed = run(gate.authorize(intent("C3.1")))
    other = run(gate.authorize(intent("C3.2")))
    assert allowed.allowed and "pre_approved_checks" in allowed.approved_by
    assert not other.allowed and "not in pre_approved_checks" in other.skip.why_skipped
    assert approver.asked == []


def test_pre_approval_never_unlocks_unsafe(ctx_factory):
    ctx = ctx_factory(make_scope(environment="production", on_doubtful="pre_approved", pre_approved_checks=["C3.1"]))
    d = run(HarmGate(ctx).authorize(intent("C3.1")))  # POST on production, not own data -> unsafe
    assert not d.allowed and d.level is Harm.UNSAFE


# -- enforcement in the network layer -------------------------------------------


def test_post_without_permit_is_refused_before_the_network(ctx_factory):
    ctx = ctx_factory()
    rec = Recorder()

    async def go():
        async with make_http_client(ctx, inner=rec.transport()) as c:
            with pytest.raises(UngatedActionError):
                await c.post("https://shop.test/api/profile", extensions=tag("C3.1"))
            with pytest.raises(UngatedActionError):
                await c.get("https://shop.test/orders/7/delete", extensions=tag("C3.1"))
            await c.get("https://shop.test/orders/7")  # plain reads need nothing

    run(go())
    assert [r.url.path for r in rec.sent] == ["/orders/7"]
    assert kinds(ctx).count("refused_ungated") == 2
    assert ctx.budget.used == 1


def test_approved_action_goes_once_and_audit_links_to_the_approval(ctx_factory):
    ctx = ctx_factory()
    rec = Recorder()
    gate = HarmGate(ctx, CallbackApprover(yes))

    async def go():
        d = await gate.authorize(intent())
        async with make_http_client(ctx, inner=rec.transport()) as c:
            await c.post("https://shop.test/api/profile", json={"name": "x"}, extensions=tag("C3.1"))
            with pytest.raises(UngatedActionError):  # the permit is used up
                await c.post("https://shop.test/api/profile", json={"name": "x"}, extensions=tag("C3.1"))
            with pytest.raises(UngatedActionError):  # and only covers that exact request
                await c.put("https://shop.test/api/profile", extensions=tag("C3.1"))
        return d

    d = run(go())
    assert len(rec.sent) == 1
    req = ctx.audit.events(ctx.run_id, "request")[0]
    assert json.loads(req["detail"])["gate_event"] == d.gate_event_id


def test_repeat_covers_n_requests(ctx_factory):
    ctx = ctx_factory()
    rec = Recorder()
    gate = HarmGate(ctx)

    async def go():
        await gate.authorize(intent("C2.1", url="https://shop.test/login", what="Wrong-password logins on test account", own_test_data=True, reversible=True, repeat=3))
        async with make_http_client(ctx, inner=rec.transport()) as c:
            for _ in range(3):
                await c.post("https://shop.test/login")
            with pytest.raises(UngatedActionError):
                await c.post("https://shop.test/login")

    run(go())
    assert len(rec.sent) == 3


def test_redirect_cannot_carry_an_approved_post_elsewhere(ctx_factory):
    ctx = ctx_factory()

    def handler(request):
        if request.url.path == "/api/profile":
            return httpx.Response(307, headers={"Location": "/api/admin/users"})
        return httpx.Response(200)

    rec = Recorder(handler)

    async def go():
        await HarmGate(ctx).authorize(intent(own_test_data=True, reversible=True))
        async with make_http_client(ctx, inner=rec.transport()) as c:
            with pytest.raises(UngatedActionError):
                await c.post("https://shop.test/api/profile", extensions=tag("C3.1"))

    run(go())
    assert [r.url.path for r in rec.sent] == ["/api/profile"]


def test_permits_expire():
    now = [0.0]
    book = PermitBook(clock=lambda: now[0], ttl_s=10)
    book.grant("POST", "https://shop.test/a", check_id="C3.1", gate_event_id=1)
    now[0] = 11
    assert book.consume("POST", "https://shop.test/a") is None


def test_permit_key_matches_equivalent_urls():
    book = PermitBook()
    book.grant("post", "https://SHOP.test:443/a b?q=1", check_id="C3.1", gate_event_id=1)
    assert book.consume("POST", "https://shop.test/a%20b?q=1") is not None


def test_tcp_payload_probe_needs_a_permit(ctx_factory):
    port = _free_port()
    ctx = ctx_factory(make_scope(f"http://127.0.0.1:{port}"))
    tcp = ScopedTcp(ctx)

    async def go():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", port)
        async with server:
            with pytest.raises(UngatedActionError):
                await tcp.probe("127.0.0.1", port, check_id="C1.8", payload=b"PING\r\n", timeout=1)
            await tcp.probe("127.0.0.1", port, check_id="C1.8", timeout=1)  # a bare connect needs no permit
            d = await HarmGate(ctx).authorize(
                ActionIntent("C1.8", "TCP", f"tcp://127.0.0.1:{port}", what="Send PING to see if it answers unauthenticated")
            )
            assert d.allowed and d.level is Harm.SAFE
            await tcp.probe("127.0.0.1", port, check_id="C1.8", payload=b"PING\r\n", timeout=1)

    run(go())
    assert kinds(ctx).count("refused_ungated") == 1
    assert kinds(ctx).count("request") == 2
