"""Spend ledger for purchases (R7, B13): caps, one place to place orders, refund everything at the end.

A check module never sends a payment itself. It asks the run's ``SpendLedger`` to
``place`` an order, giving the amount, what it is for, the payment request
(method + URL) and two callbacks: ``send`` (makes the payment request) and
``refund`` (cancels and refunds it). The ledger:

* refuses outright (``PurchaseRefusedError``) what R7 never allows: production
  without an active ``production_purchases`` approval, a check not in
  ``allowed_checks`` (R7.3), a currency other than the approved one, an order
  above ``max_per_order``, or a payload that holds a card number (R7.1: the
  agent only pays with what is already on the test account);
* stops the run (``SpendCapError`` + kill switch) when the next order would
  pass ``max_orders`` or ``max_total_spend`` (R7.2);
* reserves the amount *before* sending, so a payment whose answer is lost still
  counts against the caps;
* sends the payment only with a permit from the do-no-harm gate (``Effect.PAY``;
  the gate checks environment, approval, allowed checks and window);
* records every step in the hash-chained audit log (kind ``purchase``);
* stops the run if the site charged more than was reserved;
* at the end of the run, also after a stop or a kill (R7.5, R7.6), calls every
  placed order's ``refund``; whatever it couldn't refund in full is flagged for
  the owner in the reconciliation table (``rows``) that goes into
  results.json and the report.

Every order carries ``order_note()``: the owner's note plus the run id (R7.4).
Refund callbacks must send their requests with ``tag(check_id, cleanup=True)``
so they still go out after a stop, and get their own gate permit.

On staging the provider must be in test mode (the gate enforces that); the caps
from ``production_purchases`` still apply if they are set, and otherwise a
staging run may place at most ``STAGING_MAX_ORDERS`` orders.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from seccheck.models.scope import Environment
from seccheck.safety.errors import SafetyError
from seccheck.safety.harm import ActionIntent, Effect

if TYPE_CHECKING:
    from seccheck.safety.context import SafetyContext
    from seccheck.safety.gate import HarmGate

STAGING_MAX_ORDERS = 25  # a runaway loop on staging still stops somewhere

_DIGITS_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


class PurchaseRefusedError(SafetyError):
    """This order is never allowed (R7). The check carries on; nothing was sent."""


class SpendCapError(SafetyError):
    """A spend cap is reached (R7.2). The run stops; placed orders are still refunded."""


class OrderStatus(StrEnum):
    RESERVED = "reserved"  # cleared the caps, payment not answered yet
    PLACED = "placed"  # the site took the payment
    NOT_PLACED = "not placed"  # the gate refused, or the site declined: nothing charged
    UNKNOWN = "unknown"  # the payment request failed mid-way: may or may not be charged
    REFUNDED = "refunded"
    PARTLY_REFUNDED = "partly refunded"
    REFUND_FAILED = "refund failed"


@dataclass(frozen=True)
class Placed:
    """What ``send`` reports back: the site's order reference and the amount actually charged."""

    site_ref: str
    charged: Decimal


@dataclass
class Order:
    id: str  # P1, P2, ... (ours, not the site's)
    check_id: str
    what: str
    amount: Decimal  # reserved before sending
    currency: str
    note: str
    status: OrderStatus = OrderStatus.RESERVED
    site_ref: str | None = None
    charged: Decimal | None = None
    refunded: Decimal = Decimal("0")
    problems: list[str] = field(default_factory=list)
    refund: Refunder | None = None

    @property
    def needs_owner(self) -> bool:
        return self.status in (OrderStatus.UNKNOWN, OrderStatus.PARTLY_REFUNDED, OrderStatus.REFUND_FAILED)


Sender = Callable[[str], Awaitable[Placed | None]]  # gets the order note; None = the site declined
Refunder = Callable[[Order], Awaitable[Decimal]]  # returns the amount refunded; raises if it couldn't


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def holds_card_number(payload: Any) -> bool:
    """True if any string or number in the payload looks like a payment card number (13-19 digits, Luhn)."""
    stack = [payload]
    while stack:
        v = stack.pop()
        if isinstance(v, Mapping):
            stack.extend(v.values())
        elif isinstance(v, (list, tuple)):
            stack.extend(v)
        elif isinstance(v, (str, int)) and not isinstance(v, bool):
            for m in _DIGITS_RE.finditer(str(v)):
                digits = re.sub(r"\D", "", m.group())
                if 13 <= len(digits) <= 19 and luhn_ok(digits):
                    return True
    return False


def _money(value: Any) -> Decimal:
    """An amount the site reported. Raises on NaN, infinity and negative amounts, which would break the sums."""
    amount = Decimal(str(value))
    if not amount.is_finite() or amount < 0:
        raise ValueError("not an amount of money")
    return amount


class SpendLedger:
    def __init__(self, ctx: SafetyContext, gate: HarmGate):
        self.ctx = ctx
        self.gate = gate
        self.orders: list[Order] = []
        self._refunded_all = False

    # -- limits from the scope --------------------------------------------------------------

    @property
    def _pp(self):
        return self.ctx.scope.production_purchases

    @property
    def production(self) -> bool:
        return self.ctx.scope.environment is Environment.PRODUCTION

    @property
    def currency(self) -> str | None:
        return self._pp.currency if self._pp else None

    @property
    def max_orders(self) -> int:
        if self._pp and self._pp.max_orders:
            return self._pp.max_orders
        return 0 if self.production else STAGING_MAX_ORDERS

    @property
    def committed(self) -> Decimal:
        """Money that is or may be spent: reserved, placed, unknown and not refunded."""
        out = Decimal("0")
        for o in self.orders:
            if o.status in (OrderStatus.RESERVED, OrderStatus.UNKNOWN):
                out += o.amount
            elif o.status in (OrderStatus.PLACED, OrderStatus.REFUND_FAILED, OrderStatus.PARTLY_REFUNDED):
                out += max(o.charged or o.amount, o.amount)
        return out

    def order_note(self) -> str:
        note = (self._pp.order_note if self._pp and self._pp.order_note else "SECURITY TEST - DO NOT SHIP")
        return f"{note} [run {self.ctx.run_id}]"

    # -- placing an order -------------------------------------------------------------------

    async def place(
        self, check_id: str, *, amount: Decimal | str, currency: str, what: str, method: str, url: str,
        payload: Any = None, send: Sender, refund: Refunder,
    ) -> Order:
        amount = Decimal(str(amount))
        self._refuse_if_never_allowed(check_id, amount, currency, payload)
        self._stop_if_over_cap(check_id, amount)

        order = Order(id=f"P{len(self.orders) + 1}", check_id=check_id, what=what, amount=amount,
                      currency=currency, note=self.order_note(), refund=refund)  # fmt: skip
        self.orders.append(order)  # reserved: counts against the caps from here on
        self._event(order, "reserved")

        intent = ActionIntent(
            check_id=check_id, method=method, url=url, what=f"{what} ({amount} {currency})",
            risk=f"Places a real order for {amount} {currency} with the test account's own payment source; "
                 "it is cancelled and refunded at the end of the run.",
            effects=frozenset({Effect.PAY}), own_test_data=True, reversible=True,
        )  # fmt: skip
        try:
            allowed = await self.gate.authorize(intent)
        except BaseException:  # cancelled while the question was open: nothing was sent
            order.status = OrderStatus.NOT_PLACED
            self._event(order, "not placed")
            raise
        if not allowed:
            order.status = OrderStatus.NOT_PLACED
            order.problems.append("not sent: the do-no-harm gate did not permit it")
            self._event(order, "not placed")
            return order

        try:
            placed = await send(order.note)
            charged = _money(placed.charged) if placed is not None else None
        except BaseException as e:  # also when the run is cancelled: the payment may have gone through
            order.status = OrderStatus.UNKNOWN
            order.problems.append(f"payment request failed mid-way ({type(e).__name__}); check by hand whether "
                                  "it was charged")  # fmt: skip
            self._event(order, "unknown")
            raise
        if placed is None:
            order.status = OrderStatus.NOT_PLACED
            self._event(order, "not placed")
            return order

        order.status, order.site_ref, order.charged = OrderStatus.PLACED, placed.site_ref, charged
        self._event(order, "placed")
        if order.charged > order.amount:
            order.problems.append(f"charged {order.charged} {currency}, more than the {order.amount} reserved")
            self._stop(f"order {order.id} was charged more than reserved")
        return order

    def _refuse_if_never_allowed(self, check_id: str, amount: Decimal, currency: str, payload: Any) -> None:
        scope = self.ctx.scope
        why = None
        if self.production and not scope.purchases_active:
            why = "real purchases on production need an enabled production_purchases block (R7)"
        elif self.production and check_id not in self._pp.allowed_checks:
            why = f"{check_id} is not in production_purchases.allowed_checks (R7.3)"
        elif not self.production and (scope.payments is None or scope.payments.mode != "test"):
            why = "purchases on staging need payments.mode: test"
        elif self.currency and currency != self.currency:
            why = f"currency {currency} is not the approved {self.currency}"
        elif self._pp and self._pp.max_per_order and amount > self._pp.max_per_order:
            why = f"{amount} {currency} is above max_per_order {self._pp.max_per_order} (R7.2)"
        elif amount <= 0:
            why = "an order amount must be positive"
        elif holds_card_number(payload):
            why = "the order payload holds a card number; the agent only pays with what is on the account (R7.1)"
        if why:
            self.ctx.audit.event(self.ctx.run_id, "purchase", tool="ledger", check_id=check_id,
                                 detail={"step": "refused", "amount": str(amount), "currency": currency, "why": why})  # fmt: skip
            raise PurchaseRefusedError(why)

    def _stop_if_over_cap(self, check_id: str, amount: Decimal) -> None:
        placed_or_pending = sum(1 for o in self.orders if o.status is not OrderStatus.NOT_PLACED)
        why = None
        if placed_or_pending >= self.max_orders:
            why = f"max_orders {self.max_orders} reached (R7.2)"
        elif self._pp and self._pp.max_total_spend and self.committed + amount > self._pp.max_total_spend:
            why = (f"the next order ({amount}) would take spending to {self.committed + amount}, above "
                   f"max_total_spend {self._pp.max_total_spend} (R7.2)")  # fmt: skip
        if why:
            self.ctx.audit.event(self.ctx.run_id, "purchase", tool="ledger", check_id=check_id,
                                 detail={"step": "cap", "amount": str(amount), "why": why})  # fmt: skip
            self._stop(why)
            raise SpendCapError(why)

    def _stop(self, why: str) -> None:
        self.ctx.kill.stop(f"spend ledger: {why}")

    async def authorize_refund(self, order: Order, method: str, url: str) -> bool:
        """A gate permit for one cancel/refund request of the run's own order. For use inside ``refund``."""
        intent = ActionIntent(
            check_id=order.check_id, method=method, url=url,
            what=f"Cancel and refund the run's own test order {order.id} ({order.site_ref})",
            risk="Undoes an order this run placed; touches nothing else.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True,
        )  # fmt: skip
        return bool(await self.gate.authorize(intent))

    # -- the end of the run -----------------------------------------------------------------

    async def refund_all(self) -> None:
        """Refund every placed order (R7.5). Runs after a stop too; never raises."""
        if self._refunded_all:
            return
        self._refunded_all = True
        for o in self.orders:
            if o.status is not OrderStatus.PLACED or o.refund is None:
                continue
            try:
                got = _money(await o.refund(o))
            except Exception as e:  # noqa: BLE001 - one failed refund must not stop the others
                o.status = OrderStatus.REFUND_FAILED
                o.problems.append(f"refund failed ({type(e).__name__}): refund it by hand")
                self._event(o, "refund failed")
                continue
            o.refunded = got
            if got >= (o.charged if o.charged is not None else o.amount):
                o.status = OrderStatus.REFUNDED
            else:
                o.status = OrderStatus.PARTLY_REFUNDED
                o.problems.append(f"only {got} of {o.charged} {o.currency} refunded: refund the rest by hand")
            self._event(o, o.status.value)

    def rows(self) -> list[dict[str, Any]]:
        """The reconciliation table: one row per order the run tried to place."""
        return [{
            "id": o.id, "check_id": o.check_id, "what": o.what, "site_ref": o.site_ref, "currency": o.currency,
            "reserved": str(o.amount), "charged": str(o.charged) if o.charged is not None else None,
            "refunded": str(o.refunded), "status": o.status.value, "needs_owner": o.needs_owner,
            "problems": list(o.problems), "note": o.note,
        } for o in self.orders]  # fmt: skip

    def _event(self, o: Order, step: str) -> None:
        self.ctx.audit.event(self.ctx.run_id, "purchase", tool="ledger", check_id=o.check_id, detail={
            "step": step, "order": o.id, "site_ref": o.site_ref, "amount": str(o.amount), "currency": o.currency,
            "charged": str(o.charged) if o.charged is not None else None, "refunded": str(o.refunded),
            "at": datetime.now(UTC).isoformat(),
        })  # fmt: skip
