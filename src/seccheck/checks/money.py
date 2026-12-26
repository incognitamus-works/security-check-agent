"""C4 money-logic checks (B12), on staging, on the run's own test accounts' baskets only.

Covered here:

* **C4.0 Passive money-flow review** - from the site map alone (nothing is
  sent): which client requests carry price, total, discount, quantity,
  currency or coupon fields that the server might trust.
* **C4.2 Quantity abuse** - does adding an item to test account A's own basket
  accept a negative, zero or fractional quantity?
* **C4.3 Coupon handling** - does the coupon endpoint act on a basket that
  belongs to another test account? Probed with a code that cannot be valid, so
  no discount is ever obtained; no code is guessed, generated or forged.

How it stays safe (R2, R7, R8, P2):

* Nothing is checked out, paid or ordered. The checks show that the server
  *accepts* a bad value; they never push it through to an order.
* C4.2 and C4.3 refuse to run on production (purchases there wait for R7, B13).
* Every write is a gated ``ActionIntent`` on the test accounts' own data, and
  every basket item a check adds is deleted again right after (also gated).
* Product ids come from the site's public product listing, basket ids from the
  test accounts' own login responses. Nothing is enumerated.

The rest of C4 lives in ``payments.py`` (B13a): C4.1 price tampering, C4.4 races
(the capped burst allowance), C4.5 checkout skipping, C4.6 forged webhooks, C4.7
refund abuse and C4.11 shipping/tax. ``money_records.py`` (B17c) has C4.8, C4.9,
C4.10 and C4.12-C4.15. Still not built: coupon reuse and stacking with codes the
owner provides.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from seccheck.checks._common import origin
from seccheck.checks.access import _items, _json, path_words, safe_to_get
from seccheck.checks.auth_session import (
    Session,
    credentials,
    identity_headers,
    isolated_jar,
    login_isolated,
)
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import with_english
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag

MONEY_WORDS = frozenset({
    "price", "total", "amount", "discount", "currency", "shipping", "tax", "quantity", "qty", "coupon",
    "voucher", "promo", "balance", "credit", "points", "fee", "cost", "subtotal",
})  # fmt: skip
# Quantities C4.2 tries, after a normal quantity of 1 has shown the request shape works.
BAD_QUANTITIES: tuple[tuple[Any, str, Severity], ...] = (
    (-1, "a negative quantity", Severity.HIGH),
    (0, "a zero quantity", Severity.LOW),
    (1.5, "a fractional quantity", Severity.MEDIUM),
)
_BASKET_WORDS = ("basket", "cart")


def _basket_id(session: Session) -> str | None:
    for key, val in session.ids.items():
        k = key.lower()
        if k in ("bid", "cid") or any(w in with_english(key).lower() for w in _BASKET_WORDS):
            return val
    return None


def _words(s: str) -> set[str]:
    return path_words(s)  # "BasketItems" -> {"basket", "items"}


@dataclass
class Shop:
    """What recon tells us about the basket API, in REST-collection terms."""

    items_url: str  # e.g. https://shop/api/BasketItems
    basket_template: str | None  # e.g. /rest/basket/{param}
    coupon_template: str | None  # e.g. /rest/basket/{param}/coupon/{param}
    products_url: str | None  # e.g. https://shop/api/Products


class MoneyModule(CheckModule):
    check_ids = ("C4.0", "C4.2", "C4.3")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C4.0":
            return self._money_flow_review(rc)
        if rc.scope.environment is Environment.PRODUCTION:
            raise NotApplicableError("runs on staging only for now; production purchases need R7 (B13)")
        if check_id == "C4.2":
            return await self._quantity(rc)
        if check_id == "C4.3":
            return await self._coupon(rc)
        return []

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id == "C4.0":
            return None  # read from the site map; nothing to reproduce
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- C4.0 passive review -----------------------------------------------------------------

    def _money_flow_review(self, rc: RunContext) -> list[FindingDraft]:
        carrying: list[tuple[str, list[str]]] = []
        for e in rc.sitemap.endpoints:
            fields = [p for p in (*e.body_params, *e.query_params) if _words(p) & MONEY_WORDS]
            if fields and e.method not in ("GET", "HEAD"):
                carrying.append((e.label(), fields))
        flows = [f for f in rc.sitemap.flows if f.kind in ("basket", "checkout", "payment", "coupon")]
        money_eps = sorted({ep for f in flows for ep in f.endpoints})
        rc.note("C4.0", f"money-related endpoints from recon: {', '.join(money_eps) or 'none'}")
        if not carrying:
            rc.note("C4.0", "no client request seen in recon sends a price, total, discount or currency field "
                            "(JSON bodies built in JavaScript are not seen by recon yet)")  # fmt: skip
            return []
        out = []
        for label, fields in carrying:
            trusted = [f for f in fields if _words(f) & {"price", "total", "amount", "discount", "subtotal", "cost", "fee"}]
            if not trusted:
                continue
            out.append(FindingDraft(
                title=f"Client request sends money values: {label}",
                severity=Severity.LOW, url=origin(rc.scope.target) + label.split(" ", 1)[-1],
                description=f"The request {label} carries the field(s) {', '.join(trusted)} from the browser. If the "
                            "server uses them instead of its own prices, a customer can set their own price. Found "
                            "from the site map only; nothing was sent.",
                business_impact="Prices or discounts set by the client can be changed by anyone, leading to orders "
                                "at a loss.",
                recommendation="Compute prices, totals and discounts on the server from the product and coupon ids; "
                               "ignore money values sent by the client.",
                reproduction=(f"Look at the fields of {label} in the site map",),
                tags=("client_money_values",),
            ))  # fmt: skip
        return out

    # -- shared: sessions, shop shape, gated requests ---------------------------------------

    def _shop(self, rc: RunContext) -> Shop | None:
        base = origin(rc.scope.target)
        items = basket = coupon = products = None
        for e in rc.sitemap.api_endpoints():
            w, p = _words(e.path), e.path
            if "{" not in p and any(b in w for b in _BASKET_WORDS) and w & {"items", "item"} and e.method in (None, "POST"):
                items = items or base + p
            elif p.endswith(("{param}", "{id}")) and any(b in w for b in _BASKET_WORDS) and p.count("{") == 1 \
                    and e.method in (None, "GET") and safe_to_get(p):
                basket = basket or p
            elif "coupon" in w and p.count("{") == 2 and e.method in (None, "PUT", "POST"):
                coupon = coupon or p
            elif "{" not in p and "products" in w and e.method in (None, "GET") and safe_to_get(p):
                products = products or base + p
        if items is None and coupon is None:
            return None
        return Shop(items or "", basket, coupon, products)

    async def _sessions(self, rc: RunContext, check_id: str, need: int) -> list[Session]:
        users = credentials(rc, "user")
        if len(users) < need:
            raise NotApplicableError(f"needs {need} user test account(s) with credentials set in the environment")
        out = []
        for cred in users[:need]:
            s = await login_isolated(rc, cred, check_id)
            if not s.authenticated:
                raise NotApplicableError(f"could not log in a user test account ({s.detail or 'no session'})")
            if _basket_id(s) is None:
                raise NotApplicableError("the login response names no basket id, so the test account's own basket "
                                         "can't be identified")  # fmt: skip
            out.append(s)
        return out

    async def _send(
        self, rc: RunContext, check_id: str, method: str, url: str, as_: Session, *, json: Any = None,
    ) -> httpx.Response | None:
        headers = {"Accept": "application/json", **identity_headers(rc, as_)}
        if json is not None:
            headers["Content-Type"] = "application/json"
        try:
            return await rc.http.request(method, url, json=json, headers=headers, follow_redirects=False,
                                         extensions=tag(check_id))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None

    async def _gated(
        self, rc: RunContext, check_id: str, method: str, url: str, as_: Session, *, what: str, risk: str,
        effects: frozenset[Effect] = frozenset({Effect.WRITE}), json: Any = None,
    ) -> httpx.Response | None:
        intent = ActionIntent(check_id=check_id, method=method, url=url, what=what, risk=risk, effects=effects,
                              own_test_data=True, reversible=True)  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        return await self._send(rc, check_id, method, url, as_, json=json)

    # -- C4.2 quantity ------------------------------------------------------------------------

    async def _quantity(self, rc: RunContext) -> list[FindingDraft]:
        shop = self._shop(rc)
        if shop is None or not shop.items_url:
            raise NotApplicableError("recon found no basket-items API to add an item to")
        with isolated_jar(rc):
            (a,) = await self._sessions(rc, "C4.2", 1)
            bid = _basket_id(a)
            product = await self._free_product(rc, shop, a, bid)
            if product is None:
                raise NotApplicableError("no product id found that isn't already in the test account's basket")

            control = await self._add(rc, shop, a, bid, product, 1, "a normal quantity of 1")
            if control is None:
                rc.partial("C4.2", "adding one item with {ProductId, BasketId, quantity} did not work; this basket "
                                "API has another shape, so quantity handling was not assessed")  # fmt: skip
                return []
            await self._remove(rc, shop, a, control)

            out: list[FindingDraft] = []
            for qty, what, sev in BAD_QUANTITIES:
                resp_item = await self._add(rc, shop, a, bid, product, qty, what, keep_response=True)
                if resp_item is None:
                    continue
                resp, item_id = resp_item
                ev = rc.evidence.record_http(resp, check_id="C4.2", label=f"basket accepted quantity {qty}")
                await self._remove(rc, shop, a, item_id)
                out.append(FindingDraft(
                    title=f"Basket accepts {what}",
                    severity=sev, url=shop.items_url,
                    description=f"Adding a product to the test account's own basket with quantity {qty} was accepted "
                                "(the item was created). The check stopped there: no order was placed, and the item "
                                "was removed again.",
                    business_impact="Negative quantities can pull an order total below what was paid, or below zero, "
                                    "turning a purchase into a credit. Odd quantities also break stock and invoices."
                                    if qty == -1 else
                                    "Quantities the shop can't fulfil end up in orders and invoices.",
                    recommendation="Validate quantities on the server: whole numbers, at least 1, at most the stock and "
                                   "the per-customer limit; on add and on every update.",
                    reproduction=(f"As a test account, POST {shop.items_url} with its own basket id, a product id and "
                                  f"quantity {qty}", "The item is created"),
                    evidence_ids=(ev,) if ev else (),
                    tags=("quantity_abuse",) + (("negative_quantity",) if qty == -1 else ()),
                ))  # fmt: skip
        if not out:
            rc.note("C4.2", "negative, zero and fractional quantities were refused")
        return out

    async def _free_product(self, rc: RunContext, shop: Shop, a: Session, bid: str) -> str | None:
        if shop.products_url is None:
            return None
        listing = _json(await self._send(rc, "C4.2", "GET", shop.products_url, a))
        in_basket: set[str] = set()
        if shop.basket_template:
            url = origin(rc.scope.target) + shop.basket_template.rsplit("/", 1)[0] + "/" + bid
            body = _json(await self._send(rc, "C4.2", "GET", url, a))
            data = body.get("data") if isinstance(body, dict) else None
            for key in ("Products", "products", "items", "Items"):
                for p in (data or {}).get(key, []) if isinstance(data, dict) else []:
                    if isinstance(p, dict) and "id" in p:
                        in_basket.add(str(p["id"]))
        for it in _items(listing):
            if isinstance(it.get("id"), int) and str(it["id"]) not in in_basket:
                return str(it["id"])
        return None

    async def _add(
        self, rc: RunContext, shop: Shop, a: Session, bid: str, product: str, qty: Any, what: str,
        *, keep_response: bool = False,
    ):
        body = {"ProductId": int(product), "BasketId": bid, "quantity": qty}
        resp = await self._gated(
            rc, "C4.2", "POST", shop.items_url, a, json=body,
            what=f"Add one product to the test account's own basket with {what} ({qty})",
            risk="Changes only the test account's own basket; the item is deleted again right after. No order is placed.",
        )  # fmt: skip
        if resp is None or resp.status_code >= 300:
            return None
        data = _json(resp)
        item = data.get("data", data) if isinstance(data, dict) else None
        item_id = item.get("id") if isinstance(item, dict) else None
        if item_id is None:
            return None
        return (resp, str(item_id)) if keep_response else str(item_id)

    async def _remove(self, rc: RunContext, shop: Shop, a: Session, item_id: str) -> None:
        url = f"{shop.items_url}/{item_id}"
        resp = await self._gated(
            rc, "C4.2", "DELETE", url, a, effects=frozenset({Effect.DELETE}),
            what="Remove the basket item this check just added to the test account's own basket",
            risk="Deletes only the item the check created a moment ago.",
        )  # fmt: skip
        if resp is None or resp.status_code >= 300:
            rc.note("C4.2", f"could not remove basket item {item_id} it added; remove it from the test account's "
                            "basket by hand")  # fmt: skip

    # -- C4.3 coupon ---------------------------------------------------------------------------

    async def _coupon(self, rc: RunContext) -> list[FindingDraft]:
        shop = self._shop(rc)
        if shop is None or shop.coupon_template is None:
            raise NotApplicableError("recon found no coupon endpoint of the form .../{basket}/coupon/{code}")
        with isolated_jar(rc):
            a, b = await self._sessions(rc, "C4.3", 2)
            probe = f"SECCHECK-INVALID-{secrets.token_hex(4)}"  # can't be a real code: no discount is obtained
            own = await self._apply(rc, shop, a, _basket_id(a), probe, "its own basket")
            other = await self._apply(rc, shop, a, _basket_id(b), probe, "the other test account's basket")
        if own is None or other is None:
            rc.partial("C4.3", "could not send both coupon requests; coupon handling not assessed")
            return []
        if other.status_code != own.status_code or own.status_code in (401, 403):
            rc.note("C4.3", f"the coupon endpoint answered HTTP {other.status_code} for another account's basket "
                            f"and {own.status_code} for the account's own basket")  # fmt: skip
            return []
        if other.text.strip() != own.text.strip():
            rc.note("C4.3", "the coupon endpoint answered differently for another account's basket; it may check "
                            "ownership")  # fmt: skip
            return []
        ev = tuple(e for e in (
            rc.evidence.record_http(other, check_id="C4.3", label="coupon request on the other test account's basket"),
            rc.evidence.record_http(own, check_id="C4.3", label="coupon request on the account's own basket"),
        ) if e)  # fmt: skip
        url = origin(rc.scope.target) + self._coupon_path(shop.coupon_template, _basket_id(b), probe)
        return [FindingDraft(
            title="Coupon endpoint acts on another account's basket",
            severity=Severity.MEDIUM, url=url,
            description="Logged in as test account A, a coupon request for test account B's basket got exactly the "
                        f"same answer (HTTP {other.status_code}) as one for A's own basket, where a basket that isn't "
                        "the caller's should be refused. Probed with a code that cannot be valid, so no discount was "
                        "applied; the server still processed the request against B's basket.",
            business_impact="Anyone can change coupons on other customers' baskets: remove a customer's discount, or "
                            "attach one to baskets they don't own.",
            recommendation="Before applying or clearing a coupon, check that the basket belongs to the logged-in user, "
                           "and answer 403 when it doesn't.",
            reproduction=("Log in as test account A",
                          f"PUT the coupon endpoint with A's basket id and an invalid code: note the answer",
                          "Repeat with B's basket id: the same answer comes back instead of a refusal"),
            evidence_ids=ev, tags=("idor", "coupon_no_ownership_check"),
        )]  # fmt: skip

    @staticmethod
    def _coupon_path(template: str, basket_id: str | None, code: str) -> str:
        first, rest = template.split("{", 1)
        rest = rest.split("}", 1)[1]
        middle, _ = rest.split("{", 1)
        return f"{first}{basket_id}{middle}{quote(code, safe='')}"

    async def _apply(self, rc: RunContext, shop: Shop, as_: Session, basket_id: str | None, code: str, whose: str):
        assert shop.coupon_template is not None
        url = origin(rc.scope.target) + self._coupon_path(shop.coupon_template, basket_id, code)
        method = next((e.method for e in rc.sitemap.api_endpoints() if e.path == shop.coupon_template and e.method), "PUT")
        return await self._gated(
            rc, "C4.3", method, url, as_,
            what=f"Send an invalid coupon code for {whose} (a basket of the run's own test accounts)",
            risk="The code can't be valid, so no discount is applied; the site may clear a coupon already on that "
                 "test basket.",
        )  # fmt: skip
