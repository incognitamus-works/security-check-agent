"""C4 checks on trials, stock, gift cards, points, orders and subscriptions (B17c part 2).

Offline tests run the module against a weak mock shop that must produce each finding and a hardened one
that must produce none. Safety tests check that nothing is ordered or redeemed, that baskets are left as
they were, that only the test account's own order is written to, and that missing data is reported as not
assessed instead of fine.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from decimal import ROUND_DOWN, Decimal

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import ModuleRegistry
from seccheck.checks.money_records import GIFT_ATTEMPTS, MoneyRecordsModule
from seccheck.models.findings import OutcomeStatus, VerificationStatus
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, NoApprover
from tests.conftest import make_scope
from tests.test_access import _jwt
from tests.test_orchestrator import run

ENV = {"SC_U1": "alice@shop.test", "SC_P1": "pw-alice-1"}
ACCOUNTS = [{"role": "user", "username_env": "SC_U1", "password_env": "SC_P1"}]
TOKEN = _jwt({"data": {"id": 1, "email": "alice@shop.test"}})
APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
ALL = ("C4.8", "C4.9", "C4.10", "C4.12", "C4.13", "C4.14", "C4.15")
FEATURES = (Feature.LOGIN, Feature.API, Feature.CHECKOUT, Feature.TRIALS_REFERRALS, Feature.GIFT_CARDS,
            Feature.LOYALTY, Feature.SUBSCRIPTIONS)  # fmt: skip
PAST = "2020-01-31T00:00:00Z"
ADDRESS = {"street": "Test Street 1"}


def ep(method, path, body=()):
    return Endpoint(method=method, path=path, host="shop.test", api=True, body_params=list(body))


def sitemap(*, client_fields: bool = False) -> SiteMap:
    eps = [
        ep("POST", "/rest/user/login"), ep(None, "/api/BasketItems"), ep("GET", "/rest/basket/{param}"),
        ep("GET", "/api/Products"), ep("GET", "/api/orders"), ep("PATCH", "/api/orders/{id}"),
        ep("POST", "/api/giftcards/balance", ["cardNumber"]), ep("GET", "/api/points/history"),
        ep("GET", "/api/subscriptions"), ep("GET", "/api/referrals"),
    ]  # fmt: skip
    if client_fields:
        eps += [ep("POST", "/api/subscribe", ["plan", "trialDays"]), ep("POST", "/checkout", ["exchangeRate"]),
                ep("POST", "/api/wallet/transfer", ["fromAccount", "amount"]),
                ep("POST", "/api/plan/change", ["plan", "price"])]  # fmt: skip
    return SiteMap(target="https://shop.test", run_id="recon-1", started_at=datetime.now(UTC), mode="http",
                   pages=[Page(url="https://shop.test/", status=200, title="Shop")], endpoints=eps,
                   features={f.name: ["test"] for f in FEATURES})  # fmt: skip


class Shop:
    def __init__(self, hardened: bool, **records):
        self.hardened = hardened
        self.seen: list[httpx.Request] = []
        self.items: dict[int, dict] = {}
        self.max_held = self.lookups = 0
        self.price = "1.995"
        sub = {"userId": 1, "plan": "pro", "status": "cancelled", "currentPeriodEnd": PAST, "hasAccess": not hardened}
        self.records = {
            "/api/orders": [
                {"id": 70, "userId": 2, "status": "paid", "shippingAddress": {"street": "Not ours"}},
                {"id": 71, "userId": 1, "status": "cancelled"},
                {"id": 72, "userId": 1, "status": "paid", "shippingAddress": ADDRESS},
            ],
            "/api/points/history": [{"orderId": 71, "points": 50}] + [{"orderId": 71, "points": -50}] * hardened,
            "/api/subscriptions": [{**sub, "id": 1, "trialStart": PAST}]
            + [{**sub, "id": 2, "trialStart": PAST}] * (not hardened),
            "/api/referrals": [{"id": 5, "referrerId": 1, "refereeId": 9 if hardened else 1}],
            **records,
        }  # fmt: skip

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        path, method = request.url.path, request.method
        body = json.loads(request.content) if request.content else {}
        if path == "/rest/user/login":
            if body.get("email") == ENV["SC_U1"] and body.get("password") == ENV["SC_P1"]:
                return httpx.Response(200, json={"authentication": {"token": TOKEN, "bid": 11}})
            return httpx.Response(401, json={"error": "Invalid email or password"})
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return httpx.Response(401, json={"error": "unauthorized"})
        units = sum(i["quantity"] for i in self.items.values())
        if path == "/api/Products":
            stock = 20 - (0 if self.hardened else units)
            return httpx.Response(200, json={"data": [{"id": 1, "price": self.price, "stock": stock}]})
        if path == "/api/BasketItems" and method == "POST":
            iid = 100 + len(self.seen)
            self.items[iid] = {"id": iid, **body}
            self.max_held = max(self.max_held, body["quantity"])
            return httpx.Response(201, json={"data": self.items[iid]})
        if path.startswith("/api/BasketItems/") and method == "DELETE":
            self.items.pop(int(path.rsplit("/", 1)[-1]))
            return httpx.Response(200, json={})
        if path == "/rest/basket/11":
            unit, cent = Decimal(self.price), Decimal("0.01")
            total = (unit * units).quantize(cent) if self.hardened else unit.quantize(cent, ROUND_DOWN) * units
            return httpx.Response(200, json={"data": {"id": 11, "items": list(self.items.values()),
                                                      "subtotal": str(total)}})  # fmt: skip
        if path == "/api/giftcards/balance":
            self.lookups += 1
            if self.hardened and self.lookups > 5:
                return httpx.Response(429, json={"error": "too many requests"})
            return httpx.Response(404, json={"error": "Gift card not found"})
        if path.startswith("/api/orders/") and method == "PATCH":
            return httpx.Response(409 if self.hardened else 200, json={})
        if path in self.records and method == "GET":
            return httpx.Response(200, json={"data": self.records[path]})
        return httpx.Response(404, json={"error": "not found"})


def run_records(ctx_factory, shop: Shop, *, checks=ALL, approver=APPROVE, sm=None, **scope_kw):
    scope = make_scope(test_accounts=ACCOUNTS, checks={"enable": list(checks)},
                       payments={"provider": "mock", "mode": "test"}, **scope_kw)  # fmt: skip
    orch = Orchestrator(ctx_factory(scope), registry=ModuleRegistry([MoneyRecordsModule()]), env=ENV,
                        approver=approver, transport=httpx.MockTransport(shop))  # fmt: skip
    return run(orch.run(sm or sitemap()))


EXPECTED = {
    "One account was given more than one free trial": "C4.8",
    "An account can refer itself": "C4.8",
    "Basket totals have a rounding error": "C4.9",
    "Items in a basket are taken out of stock with no visible time limit": "C4.10",
    "Gift card codes can be looked up without a limit": "C4.12",
    "Points stay on the account after the order was cancelled": "C4.13",
    "A paid order can still be edited by the customer": "C4.14",
    "A cancelled subscription still gives access": "C4.15",
}


def writes(shop: Shop) -> list[httpx.Request]:
    return [r for r in shop.seen if r.method != "GET" and r.url.path != "/rest/user/login"]


def test_weak_shop(ctx_factory):
    res = run_records(ctx_factory, Shop(hardened=False))
    assert {f.title: f.check_id for f in res.findings} == EXPECTED
    for f in res.findings:
        want = VerificationStatus.UNVERIFIED if f.check_id in ("C4.12", "C4.14") else VerificationStatus.CONFIRMED
        assert f.status is want, f.title


def test_hardened_shop(ctx_factory):
    res = run_records(ctx_factory, Shop(hardened=True))
    assert [f.title for f in res.findings] == []
    for cid in ALL:
        o = res.outcome(cid)
        assert o.status is OutcomeStatus.RAN and "not assessed" not in str(o), o  # judged, not merely skipped


def test_client_fields_come_from_the_site_map(ctx_factory):
    res = run_records(ctx_factory, Shop(hardened=True), sm=sitemap(client_fields=True))
    assert {f.title.rsplit(" ", 1)[-1]: f.check_id for f in res.findings} == {
        "/api/subscribe": "C4.8", "/checkout": "C4.9", "/api/wallet/transfer": "C4.13", "/api/plan/change": "C4.15"}
    assert all(f.status is VerificationStatus.UNVERIFIED for f in res.findings)


# -- safety ------------------------------------------------------------------------------------


@pytest.mark.parametrize("hardened", [False, True])
def test_only_harmless_writes_and_basket_left_empty(ctx_factory, hardened):
    shop = Shop(hardened)
    run_records(ctx_factory, shop, sm=sitemap(client_fields=True))
    assert shop.items == {}
    for r in writes(shop):
        ok = r.url.path.startswith("/api/BasketItems") or r.url.path in ("/api/giftcards/balance", "/api/orders/72")
        assert ok, f"{r.method} {r.url.path}"


def test_hoarding_holds_one_unit(ctx_factory):
    shop = Shop(hardened=False)
    run_records(ctx_factory, shop, checks=("C4.10",))
    assert shop.max_held == 1


def test_gift_codes_are_marked_invalid_and_capped(ctx_factory):
    shop = Shop(hardened=False)
    run_records(ctx_factory, shop, checks=("C4.12",))
    codes = [json.loads(r.content)["cardNumber"] for r in writes(shop)]
    assert len(codes) == GIFT_ATTEMPTS and all(c.startswith("SECCHECK-INVALID-") for c in codes)


def test_order_edit_is_one_unchanged_write_to_the_own_order(ctx_factory):
    shop = Shop(hardened=False)
    run_records(ctx_factory, shop, checks=("C4.14",))
    (w,) = writes(shop)
    assert w.url.path == "/api/orders/72" and json.loads(w.content) == {"shippingAddress": ADDRESS}


def test_order_edit_needs_approval(ctx_factory):
    shop = Shop(hardened=False)
    res = run_records(ctx_factory, shop, checks=("C4.14",), approver=NoApprover())
    assert writes(shop) == [] and res.findings == []


def test_order_without_an_owner_is_not_touched(ctx_factory):
    shop = Shop(hardened=False, **{"/api/orders": [{"id": 9, "status": "paid", "shippingAddress": ADDRESS}]})
    res = run_records(ctx_factory, shop, checks=("C4.14",))
    assert writes(shop) == [] and res.findings == []


def test_not_on_production(ctx_factory):
    shop = Shop(hardened=False)
    res = run_records(ctx_factory, shop, environment="production")
    assert writes(shop) == [] and res.findings == []
    assert all(res.outcome(cid).status is not OutcomeStatus.RAN for cid in ALL)


# -- no false "fine", no false alarm -----------------------------------------------------------


def test_missing_records_are_not_assessed(ctx_factory):
    empty = {p: [] for p in ("/api/orders", "/api/points/history", "/api/subscriptions", "/api/referrals")}
    res = run_records(ctx_factory, Shop(hardened=False, **empty), checks=("C4.8", "C4.13", "C4.14", "C4.15"))
    assert res.findings == []
    for cid in ("C4.8", "C4.13", "C4.14", "C4.15"):
        assert "to assess this" in str(res.outcome(cid)), cid


def test_other_accounts_records_are_ignored(ctx_factory):
    other = [{"id": i, "userId": 2, "plan": "pro", "status": "cancelled", "currentPeriodEnd": PAST, "hasAccess": True,
              "trialStart": PAST} for i in (1, 2)]  # fmt: skip
    res = run_records(ctx_factory, Shop(hardened=True, **{"/api/subscriptions": other}), checks=("C4.8", "C4.15"))
    assert res.findings == []


def test_partly_refunded_order_may_keep_points(ctx_factory):
    shop = Shop(hardened=False, **{"/api/orders": [{"id": 71, "userId": 1, "status": "partially refunded"}]})
    assert run_records(ctx_factory, shop, checks=("C4.13",)).findings == []


def test_subscription_still_in_its_paid_period(ctx_factory):
    sub = [{"id": 1, "userId": 1, "status": "cancelled", "currentPeriodEnd": "2099-01-01", "hasAccess": True}]
    assert run_records(ctx_factory, Shop(False, **{"/api/subscriptions": sub}), checks=("C4.15",)).findings == []
