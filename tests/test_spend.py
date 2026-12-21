"""Spend ledger (R7, B13): caps, refunds, reconciliation.

Done when: a dry run against a fake shop stays within caps and refunds every
order. A ``Shopper`` test module (C4.5, a purchase check) tries to place more
orders than the scope allows, through ``rc.purchases``, against a fake shop
that charges and refunds; the tests check the caps hold, every placed order is
refunded (also after a stop), problems are flagged for the owner, and the
reconciliation table reaches results.json and the report.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import CheckModule, ModuleRegistry
from seccheck.models.findings import OutcomeStatus
from seccheck.orchestrator import Orchestrator
from seccheck.safety import tag
from seccheck.safety.spend import (
    STAGING_MAX_ORDERS,
    OrderStatus,
    Placed,
    PurchaseRefusedError,
    holds_card_number,
    luhn_ok,
)
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

TEST_CARD = "4111 1111 1111 1111"  # a well-known test number, only to check the guard


def purchases(**kw) -> dict:
    now = datetime.now(UTC)
    pp = {
        "enabled": True, "approved_by": "Test Owner", "approval_reference": "purchase-approval.pdf",
        "window": {"start": (now - timedelta(hours=1)).isoformat(), "end": (now + timedelta(hours=1)).isoformat()},
        "payment_source": "store_credit", "max_per_order": "5.00", "max_total_spend": "10.00", "max_orders": 4,
        "currency": "EUR", "order_note": "SECURITY TEST - DO NOT SHIP", "allowed_checks": ["C4.5"],
    }  # fmt: skip
    pp.update(kw)
    return pp


class FakeShop:
    """Charges what it's asked (or more, if told to), refunds on request (or fails to)."""

    def __init__(self, *, overcharge: Decimal = Decimal("0"), refund_fails: set[str] = frozenset(), partial: bool = False):
        self.orders: dict[str, dict] = {}
        self.overcharge, self.refund_fails, self.partial = overcharge, set(refund_fails), partial
        self.seen: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        path = request.url.path
        if path == "/api/orders" and request.method == "POST":
            body = json.loads(request.content)
            oid = f"ORD-{len(self.orders) + 1}"
            charged = Decimal(body["amount"]) + self.overcharge
            self.orders[oid] = {"charged": charged, "refunded": Decimal("0"), "note": body["note"]}
            return httpx.Response(201, json={"id": oid, "charged": str(charged)})
        if path.startswith("/api/orders/") and path.endswith("/refund"):
            oid = path.split("/")[3]
            if oid in self.refund_fails:
                return httpx.Response(500, json={"error": "refund service down"})
            o = self.orders[oid]
            o["refunded"] = o["charged"] / 2 if self.partial else o["charged"]
            return httpx.Response(200, json={"refunded": str(o["refunded"])})
        return httpx.Response(404)

    @property
    def outstanding(self) -> Decimal:
        return sum((o["charged"] - o["refunded"] for o in self.orders.values()), Decimal("0"))


class Shopper(CheckModule):
    """Places ``tries`` orders of ``amount`` through the ledger, like a purchase check would."""

    check_ids = ("C4.5",)

    def __init__(self, tries: int = 6, amount: str = "3.00", currency: str = "EUR", payload_extra: dict | None = None,
                 stop_after: int | None = None):
        self.tries, self.amount, self.currency = tries, amount, currency
        self.payload_extra, self.stop_after = payload_extra or {}, stop_after
        self.placed: list[str] = []

    async def run(self, check_id, rc):
        url = rc.scope.target + "/api/orders"
        for i in range(self.tries):
            if self.stop_after is not None and i == self.stop_after:
                rc.safety.kill.stop("operator pressed stop")

            async def send(note: str, _i=i):
                body = {"amount": self.amount, "note": note, **self.payload_extra}
                r = await rc.http.post(url, json=body, extensions=tag(check_id))
                if r.status_code != 201:
                    return None
                data = r.json()
                self.placed.append(data["id"])
                return Placed(site_ref=data["id"], charged=Decimal(data["charged"]))

            async def refund(order):
                rurl = f"{url}/{order.site_ref}/refund"
                if not await rc.purchases.authorize_refund(order, "POST", rurl):
                    raise RuntimeError("refund not permitted")
                r = await rc.http.post(rurl, extensions=tag(check_id, cleanup=True))
                r.raise_for_status()
                return Decimal(r.json()["refunded"])

            await rc.purchases.place(check_id, amount=self.amount, currency=self.currency, what=f"test order {i + 1}",
                                     method="POST", url=url, payload={"amount": self.amount, **self.payload_extra},
                                     send=send, refund=refund)  # fmt: skip
        return []


def dry_run(ctx_factory, shop: FakeShop, module: Shopper, *, environment="production", pp=None, payments=None):
    kw = {"environment": environment, "checks": {"enable": ["C4.5"]}}
    if pp is not False:
        kw["production_purchases"] = pp or purchases()
    if payments is not None:
        kw["payments"] = payments
    ctx = ctx_factory(make_scope(**kw))
    orch = Orchestrator(ctx, registry=ModuleRegistry([module]), transport=httpx.MockTransport(shop))
    res = run(orch.run(site_map("https://shop.test", Feature.CHECKOUT)))
    return ctx, res


# -- the done-when -----------------------------------------------------------------------------


def test_dry_run_stays_within_caps_and_refunds_every_order(ctx_factory):
    shop = FakeShop()
    ctx, res = dry_run(ctx_factory, shop, Shopper(tries=6, amount="3.00"))
    # max_total_spend 10.00 at 3.00 each: three orders (9.00); the fourth would make 12.00 and stops the run.
    assert len(shop.orders) == 3
    assert sum(o["charged"] for o in shop.orders.values()) <= Decimal("10.00")
    assert shop.outstanding == 0, "every order must be refunded"
    assert [p.status for p in res.purchases] == ["refunded"] * 3
    assert not any(p.needs_owner for p in res.purchases)
    assert res.stopped and "max_total_spend" in res.stopped
    assert res.outcome("C4.5").status is OutcomeStatus.ERROR  # stopped while running, by the cap
    # R7.4: every order carries the owner's note and the run id.
    assert all(o["note"] == f"SECURITY TEST - DO NOT SHIP [run {ctx.run_id}]" for o in shop.orders.values())


def test_max_orders_cap(ctx_factory):
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=6, amount="1.00"))
    assert len(shop.orders) == 4  # max_orders 4, well under the money cap
    assert res.stopped and "max_orders" in res.stopped
    assert shop.outstanding == 0


def test_order_above_max_per_order_is_refused_not_sent(ctx_factory):
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=1, amount="6.00"))
    assert shop.orders == {}
    assert res.purchases == []
    assert "max_per_order" in (res.outcome("C4.5").reason or "")


def test_kill_switch_mid_run_still_refunds(ctx_factory):
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=4, amount="1.00", stop_after=2))
    assert len(shop.orders) == 2
    assert shop.outstanding == 0  # R7.6: cleanup runs after a stop
    assert res.stopped == "operator pressed stop"


def test_overcharge_stops_the_run_and_is_refunded(ctx_factory):
    shop = FakeShop(overcharge=Decimal("0.50"))
    _, res = dry_run(ctx_factory, shop, Shopper(tries=3, amount="2.00"))
    assert len(shop.orders) == 1
    assert res.stopped and "charged more than reserved" in res.stopped
    assert res.purchases[0].status == "refunded" and any("more than" in p for p in res.purchases[0].problems)
    assert shop.outstanding == 0


@pytest.mark.parametrize("partial", [False, True])
def test_failed_or_partial_refund_is_flagged_for_the_owner(ctx_factory, tmp_path, partial):
    from seccheck.report import build_report
    from seccheck.report.markdown import render_markdown

    shop = FakeShop(refund_fails=set() if partial else {"ORD-1"}, partial=partial)
    ctx, res = dry_run(ctx_factory, shop, Shopper(tries=2, amount="2.00"))
    flagged = [p for p in res.purchases if p.needs_owner]
    assert flagged and flagged[0].status == ("partly refunded" if partial else "refund failed")
    md = render_markdown(build_report(ctx.run_dir))
    assert "## Purchases and refunds" in md and "need you to check or refund them by hand" in md
    assert "could not be refunded in full" in md


# -- never allowed ---------------------------------------------------------------------------


def test_production_without_approval_sends_nothing(ctx_factory):
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=2), pp=False)
    assert shop.orders == {} and res.purchases == []


def test_check_not_in_allowed_checks_is_refused(ctx_factory):
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=1), pp=purchases(allowed_checks=["C4.1"]))
    assert shop.orders == {}
    assert "allowed_checks" in (res.outcome("C4.5").reason or "")


def test_outside_purchase_window_is_not_sent(ctx_factory):
    now = datetime.now(UTC)
    window = {"start": (now + timedelta(hours=1)).isoformat(), "end": (now + timedelta(hours=2)).isoformat()}
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=1), pp=purchases(window=window))
    assert shop.orders == {}  # the gate refuses PAY outside the window
    assert [p.status for p in res.purchases] == ["not placed"]


def test_wrong_currency_is_refused(ctx_factory):
    shop = FakeShop()
    dry_run(ctx_factory, shop, Shopper(tries=1, currency="USD"))
    assert shop.orders == {}


def test_card_number_in_payload_is_refused(ctx_factory):
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=1, payload_extra={"card": TEST_CARD}))
    assert shop.orders == {}
    assert "card number" in (res.outcome("C4.5").reason or "")


def test_card_guard():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert holds_card_number({"x": [TEST_CARD]})
    assert not holds_card_number({"order": 1234567, "phone": "+49 30 1234567"})


# -- staging -----------------------------------------------------------------------------------


def test_staging_needs_test_mode_and_has_an_order_cap(ctx_factory):
    shop = FakeShop()
    dry_run(ctx_factory, shop, Shopper(tries=1), environment="staging", pp=False)  # no payments block
    assert shop.orders == {}
    shop = FakeShop()
    _, res = dry_run(ctx_factory, shop, Shopper(tries=STAGING_MAX_ORDERS + 3, amount="1.00"), environment="staging",
                     pp=False, payments={"provider": "fake", "mode": "test"})  # fmt: skip
    assert len(shop.orders) == STAGING_MAX_ORDERS
    assert shop.outstanding == 0


def test_ledger_steps_are_in_the_audit_log(ctx_factory):
    ctx, _ = dry_run(ctx_factory, FakeShop(), Shopper(tries=1, amount="1.00"))
    steps = [json.loads(e["detail"])["step"] if isinstance(e["detail"], str) else e["detail"]["step"]
             for e in ctx.audit.events(ctx.run_id, kind="purchase")]  # fmt: skip
    assert steps == ["reserved", "placed", "refunded"]


def test_refused_error_is_a_safety_error():
    from seccheck.safety.errors import SafetyError

    assert issubclass(PurchaseRefusedError, SafetyError)
    assert OrderStatus.REFUNDED.value == "refunded"
