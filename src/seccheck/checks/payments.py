"""C4 money checks beyond the basket (B13a): the PaymentsModule.

Six high-priority checks that are left over from B12, built to the project's
rule that a weakness is *detected*, not exploited (P2):

* **C4.1 Price tampering** - active, on the test account's own basket. Adds one
  item with a client-supplied price far below the catalogue price and reads the
  basket back: if the line keeps the client's price, the server trusts money
  values from the browser. The item is removed again; nothing is checked out.
* **C4.4 Race conditions** - active, the one check that fires a *capped parallel
  burst* (``safety/burst.py``, the B1 allowance). It sends a few identical
  "claim/redeem" requests at once to a single-use action and reports if more
  than one succeeds, i.e. the server has no lock. Doubtful (it could grant the
  thing twice), so it needs the expert's approval.
* **C4.5 Checkout skipping**, **C4.7 Refund abuse**, **C4.11 Shipping/tax
  manipulation** - observational. They read the site map and report where a
  checkout, refund or shipping request carries a field the client shouldn't own
  (a payment status, a refund amount, a shipping cost). Nothing is sent; a bad
  transaction is never pushed through. Confirming these actively needs a real
  paid order and the spend ledger (R7/B13), which is future work.
* **C4.6 Forged payment webhooks** - active, staging only. Posts a forged,
  unsigned payment notification for an order reference that matches nothing, and
  reports if the endpoint accepts it instead of rejecting the missing
  signature. The fake reference means no real order is ever marked paid.
  Doubtful, so it needs approval.

No check here places a real order. The checks that pay (C4.1/C4.5/C4.7/C4.11 on
production under R7) stay wired to the spend ledger as future work; see PLAN.md.
"""

from __future__ import annotations

import secrets
from typing import Any

import httpx

from seccheck.checks._common import origin
from seccheck.checks.access import _json, path_words
from seccheck.checks.auth_session import Session, credentials, identity_headers, isolated_jar, login_isolated
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.checks.money import MoneyModule, Shop, _basket_id
from seccheck.language import english_name, field_value
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, fire_burst, tag

# A price we send that no real product should cost, so if the basket keeps it the server trusted the client.
TAMPER_PRICE = 0.01
# Body keys various shops read a line price from.
PRICE_KEYS = ("price", "unitPrice", "basePrice", "UnitPrice", "itemPrice", "total")

# C4.4: path words that name a one-shot action worth racing (own test account, throwaway target).
RACE_WORDS = frozenset({"redeem", "claim", "apply", "voucher", "reward", "rewards", "credit", "wallet",
                        "cashout", "withdraw", "payout", "bonus"})  # fmt: skip

# Fields the client should not get to set. Matched against the words of a parameter name
# (camelCase and separators split), so "paymentStatus" -> {payment, status}.
CHECKOUT_WORDS = frozenset({"checkout", "order", "orders", "cart", "basket", "pay", "payment", "payments",
                            "purchase", "confirm", "complete", "place"})  # fmt: skip
PAYMENT_STATUS_WORDS = frozenset({"paid", "status", "confirmed", "settled", "success", "captured", "state"})
REFUND_WORDS = frozenset({"refund", "refunds", "cancel", "cancellation", "chargeback", "reverse", "void", "return"})
AMOUNT_WORDS = frozenset({"amount", "total", "sum", "value", "price", "refund"})
SHIPPING_WORDS = frozenset({"shipping", "delivery", "freight", "tax", "vat", "gst", "duty", "country",
                            "zip", "postcode", "postal", "region", "state"})

# C4.6: path words that name a payment callback/webhook.
WEBHOOK_WORDS = frozenset({"webhook", "webhooks", "callback", "callbacks", "ipn", "notify", "notification",
                           "notifications", "hook", "hooks"})  # fmt: skip
PAYMENT_CONTEXT = frozenset({"pay", "payment", "payments", "charge", "charges", "stripe", "paypal", "checkout",
                             "order", "orders", "billing", "invoice"})  # fmt: skip


def _param_words(name: str) -> set[str]:
    return path_words(name)


def _price(rec: dict[str, Any]) -> float | None:
    found = next((n for k in PRICE_KEYS if (n := _num(rec.get(k))) is not None), None)
    return found if found is not None else _num(field_value(rec, PRICE_KEYS))


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.replace(",", "").strip())
        except ValueError:
            return None
    return None


def _body(resp: httpx.Response | None) -> Any:
    if resp is None:
        return None
    if "json" not in resp.headers.get("content-type", "").lower():
        return None
    try:
        return resp.json()
    except ValueError:
        return None


class PaymentsModule(CheckModule):
    check_ids = ("C4.1", "C4.4", "C4.5", "C4.6", "C4.7", "C4.11")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if rc.scope.environment is Environment.PRODUCTION and check_id in ("C4.1", "C4.4"):
            # On production these would place/affect real orders (R7); the planner blocks the 💳 checks there, but
            # keep the write-sending ones from running even if that gate were ever relaxed.
            raise NotApplicableError("runs on staging only for now; production purchases need R7 (B13)")
        if check_id == "C4.1":
            return await self._price_tampering(rc)
        if check_id == "C4.4":
            return await self._race(rc)
        if check_id == "C4.5":
            return self._checkout_skip(rc)
        if check_id == "C4.6":
            return await self._forged_webhook(rc)
        if check_id == "C4.7":
            return self._refund_abuse(rc)
        if check_id == "C4.11":
            return self._shipping_tax(rc)
        return []

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id in ("C4.5", "C4.7", "C4.11"):
            return None  # read from the site map; nothing was sent, so there is nothing to reproduce
        if check_id == "C4.4":
            return None  # re-running would fire another burst; left unverified on purpose (like C2.1)
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- shared --------------------------------------------------------------------------------

    def _shop(self, rc: RunContext) -> Shop | None:
        """Reuse the basket-shape detection from the B12 money module (it only reads the site map)."""
        return MoneyModule()._shop(rc)

    async def _send(self, rc: RunContext, check_id: str, method: str, url: str, s: Session, *, json: Any = None):
        headers = {"Accept": "application/json", **identity_headers(rc, s)}
        if json is not None:
            headers["Content-Type"] = "application/json"
        try:
            return await rc.http.request(method, url, json=json, headers=headers, follow_redirects=False,
                                         extensions=tag(check_id))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None

    async def _gated(self, rc: RunContext, check_id: str, method: str, url: str, s: Session, *, what: str, risk: str,
                     effects: frozenset[Effect] = frozenset({Effect.WRITE}), json: Any = None,
                     own: bool = True, reversible: bool = True):  # fmt: skip
        intent = ActionIntent(check_id=check_id, method=method, url=url, what=what, risk=risk, effects=effects,
                              own_test_data=own, reversible=reversible)  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        return await self._send(rc, check_id, method, url, s, json=json)

    # -- C4.1 price tampering ------------------------------------------------------------------

    async def _price_tampering(self, rc: RunContext) -> list[FindingDraft]:
        shop = self._shop(rc)
        if shop is None or not shop.items_url or shop.products_url is None:
            rc.note("C4.1", "recon found no basket-items API and product listing to add a priced item to; the client "
                            "money-value review is C4.0")  # fmt: skip
            return []
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account to add an item to its own basket")
        with isolated_jar(rc):
            s = await login_isolated(rc, users[0], "C4.1")
            if not s.authenticated:
                rc.partial("C4.1", f"could not log in the test account ({s.detail or 'no session'}); not assessed")
                return []
            bid = _basket_id(s)
            if bid is None:
                rc.partial("C4.1", "the login response names no basket id, so the test account's own basket can't be used")
                return []
            product, catalogue = await self._a_product(rc, shop, s)
            if product is None or catalogue is None:
                rc.partial("C4.1", "no product with a listed price was found to compare a tampered price against")
                return []
            added = await self._add_priced(rc, shop, s, bid, product)
            if added is None:
                rc.partial("C4.1", "adding one item with a client price field was refused or failed, so price handling "
                                "was not assessed")  # fmt: skip
                return []
            item_id, echoed = added
            line = await self._basket_line_price(rc, shop, s, bid, product)
            await self._remove(rc, shop, s, item_id)
        kept = next((p for p in (line, echoed) if p is not None and abs(p - TAMPER_PRICE) < 0.005), None)
        if kept is None or abs(catalogue - TAMPER_PRICE) < 0.005:
            rc.note("C4.1", f"the server did not keep the client price (catalogue {catalogue}, basket price "
                            f"{line if line is not None else echoed})")  # fmt: skip
            return []
        return [FindingDraft(
            title="Basket keeps a price sent by the client (price tampering)",
            severity=Severity.HIGH, url=shop.items_url,
            description=f"Adding a product to the test account's own basket with a client-supplied price of "
                        f"{TAMPER_PRICE} was accepted, and the basket then showed that price for the line instead of "
                        f"the catalogue price of {catalogue}. The server trusts the price the browser sends. The item "
                        "was removed again and nothing was checked out.",
            business_impact="A customer can set their own price and buy anything for next to nothing; every order can "
                            "be placed at a loss.",
            recommendation="Compute line prices and totals on the server from the product id and the current "
                           "catalogue; ignore any price, unit price or total the client sends.",
            reproduction=(f"As a test account, POST {shop.items_url} with its own basket id, a product id and "
                          f"\"price\": {TAMPER_PRICE}", "Read the basket back: the line keeps the client price"),
            tags=("price_tampering", "client_money_values"),
        )]  # fmt: skip

    async def _a_product(self, rc: RunContext, shop: Shop, s: Session) -> tuple[str | None, float | None]:
        listing = _json(await self._send(rc, "C4.1", "GET", shop.products_url or "", s))
        items = listing.get("data", listing) if isinstance(listing, dict) else listing
        for it in items if isinstance(items, list) else []:
            if not isinstance(it, dict) or isinstance(it.get("id"), bool) or not isinstance(it.get("id"), (int, str)):
                continue
            price = _price(it)
            if price is not None and price > 0:
                return str(it["id"]), price
        return None, None

    async def _add_priced(self, rc: RunContext, shop: Shop, s: Session, bid: str, product: str):
        body: dict[str, Any] = {"ProductId": int(product) if product.isdigit() else product, "BasketId": bid,
                                "quantity": 1}  # fmt: skip
        for k in ("price", "unitPrice", "basePrice"):
            body[k] = TAMPER_PRICE
        resp = await self._gated(
            rc, "C4.1", "POST", shop.items_url, s, json=body,
            what="Add one product to the test account's own basket with a client-supplied price far below the catalogue price",
            risk="Changes only the test account's own basket; the item is deleted again right after. No order is placed.",
        )  # fmt: skip
        if resp is None or resp.status_code >= 300:
            return None
        data = _body(resp)
        item = data.get("data", data) if isinstance(data, dict) else None
        if not isinstance(item, dict) or item.get("id") is None:
            return None
        echoed = _price(item)
        return str(item["id"]), echoed

    async def _basket_line_price(self, rc: RunContext, shop: Shop, s: Session, bid: str, product: str) -> float | None:
        if not shop.basket_template:
            return None
        url = origin(rc.scope.target) + shop.basket_template.rsplit("/", 1)[0] + "/" + bid
        body = _json(await self._send(rc, "C4.1", "GET", url, s))
        data = body.get("data") if isinstance(body, dict) else body
        rows: list[Any] = []
        if isinstance(data, dict):
            for key in ("Products", "products", "items", "Items", "lines", "basketItems", "BasketItems"):
                if isinstance(data.get(key), list):
                    rows = data[key]
                    break
        elif isinstance(data, list):
            rows = data
        for row in rows:
            if not isinstance(row, dict):
                continue
            ids = {str(row.get(k)) for k in ("ProductId", "productId", "id", "productid") if row.get(k) is not None}
            ids |= {str(v) for k, v in row.items() if v is not None and english_name(k) == "productid"}
            price = _price(row)
            if (str(product) in ids or len(rows) == 1) and price is not None:
                return price
        return None

    async def _remove(self, rc: RunContext, shop: Shop, s: Session, item_id: str) -> None:
        url = f"{shop.items_url}/{item_id}"
        resp = await self._gated(
            rc, "C4.1", "DELETE", url, s, effects=frozenset({Effect.DELETE}),
            what="Remove the basket item this check just added to the test account's own basket",
            risk="Deletes only the item the check created a moment ago.",
        )  # fmt: skip
        if resp is None or resp.status_code >= 300:
            rc.note("C4.1", f"could not remove basket item {item_id} it added; remove it by hand")

    # -- C4.4 race conditions ------------------------------------------------------------------

    async def _race(self, rc: RunContext) -> list[FindingDraft]:
        target = self._race_target(rc)
        if target is None:
            raise NotApplicableError("recon found no single-use action (redeem, claim, reward, credit) to test for a "
                                     "race condition")  # fmt: skip
        method, url, label = target
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account to act as while testing the race")
        with isolated_jar(rc):
            s = await login_isolated(rc, users[0], "C4.4")
            if not s.authenticated:
                rc.partial("C4.4", f"could not log in the test account ({s.detail or 'no session'}); not assessed")
                return []
            token = f"SECCHECK-{secrets.token_hex(4)}"
            body = {"code": token, "voucher": token, "id": token, "reference": token}
            headers = identity_headers(rc, s)
            responses = await fire_burst(
                rc, "C4.4", method, url, bodies=[body] * 5, headers=headers,
                what=f"Send a small parallel burst of identical '{label}' requests as the test account to see if the "
                     "server processes a one-time action more than once",
                risk="Fires up to 5 identical requests at once (bypassing only the rate-limit spacing); if the action "
                     "grants something, it could be granted more than once and may not be auto-reversible.",
                own_test_data=True, reversible=False,
            )  # fmt: skip
        if responses is None:
            return []  # the gate declined the burst; recorded as a skipped action
        statuses = [r.status_code for r in responses if r is not None]
        ok = [c for c in statuses if 200 <= c < 300]
        if len(ok) < 2:
            rc.note("C4.4", f"the '{label}' endpoint did not process the parallel duplicates more than once "
                            f"(statuses: {statuses or 'no responses'})")  # fmt: skip
            return []
        return [FindingDraft(
            title=f"A one-time action can be processed in parallel ({label})",
            severity=Severity.HIGH, url=url,
            description=f"Sending {len(ok)} identical '{label}' requests at the same time, as the test account, got "
                        f"{len(ok)} success responses (HTTP {sorted(set(ok))}). A single-use action that has no lock "
                        "lets a customer run it several times at once - the classic double-spend race. The requests "
                        "used a throwaway reference, and no valid code was supplied.",
            business_impact="Balances, gift cards, rewards, refunds or coupons can be claimed or spent more than once "
                            "by firing requests in parallel, a direct money loss.",
            recommendation="Serialise single-use actions: take a per-row lock or use a unique database constraint / "
                           "idempotency key so concurrent duplicates collide instead of all succeeding.",
            reproduction=(f"Log in as the test account", f"Send several {method} {url} at the same time",
                          "More than one returns success"),
            tags=("race_condition",),
        )]  # fmt: skip

    def _race_target(self, rc: RunContext) -> tuple[str, str, str] | None:
        base = origin(rc.scope.target)
        host = rc.scope.target.split("://", 1)[-1].split("/", 1)[0]
        for e in rc.sitemap.endpoints:
            if e.host and e.host != host:
                continue
            if e.method in ("GET", "HEAD", "OPTIONS") or "{" in e.path:
                continue
            words = path_words(e.path) & RACE_WORDS
            if words:
                return (e.method or "POST", base + e.path, sorted(words)[0])
        return None

    # -- C4.5 / C4.7 / C4.11 observational field scans -----------------------------------------

    def _scan(self, rc: RunContext, path_set: frozenset[str], field_set: frozenset[str]):
        host = rc.scope.target.split("://", 1)[-1].split("/", 1)[0]
        seen: set[str] = set()
        out: list[tuple[Any, list[str]]] = []
        for e in rc.sitemap.endpoints:
            if e.host and e.host != host:
                continue
            if e.method in ("GET", "HEAD", "OPTIONS") or not (path_words(e.path) & path_set):
                continue
            hits = [p for p in (*e.body_params, *e.query_params) if _param_words(p) & field_set]
            if hits and e.label() not in seen:
                seen.add(e.label())
                out.append((e, list(dict.fromkeys(hits))))
        return out

    def _checkout_skip(self, rc: RunContext) -> list[FindingDraft]:
        base = origin(rc.scope.target)
        hits = self._scan(rc, CHECKOUT_WORDS, PAYMENT_STATUS_WORDS)
        if not hits:
            rc.note("C4.5", "no checkout or order request seen in recon carries a payment-status field from the client "
                            "(JSON bodies built in JavaScript are not visible to recon yet)")  # fmt: skip
            return []
        out = []
        for e, fields in hits:
            out.append(FindingDraft(
                title=f"Checkout request carries a client payment status: {e.label()}",
                severity=Severity.MEDIUM, url=base + e.path.split("{", 1)[0],
                description=f"The request {e.label()} sends the field(s) {', '.join(fields)} from the browser. If the "
                            "server believes a 'paid'/'status' value the client set, a customer can mark an order paid "
                            "and skip payment entirely. Found from the site map only; nothing was sent.",
                business_impact="Orders can be completed without paying, shipping goods for free.",
                recommendation="Set the paid/confirmed status on the server from the payment provider's result, never "
                               "from a field in the checkout request; verify the payment before confirming the order.",
                reproduction=(f"Look at the fields of {e.label()} in the site map",),
                tags=("checkout_skip", "client_payment_status"),
            ))  # fmt: skip
        return out

    def _refund_abuse(self, rc: RunContext) -> list[FindingDraft]:
        base = origin(rc.scope.target)
        hits = self._scan(rc, REFUND_WORDS, AMOUNT_WORDS)
        if not hits:
            rc.note("C4.7", "no refund or cancellation request seen in recon carries a client-set amount (JSON bodies "
                            "built in JavaScript are not visible to recon yet)")  # fmt: skip
            return []
        out = []
        for e, fields in hits:
            out.append(FindingDraft(
                title=f"Refund request carries a client-set amount: {e.label()}",
                severity=Severity.MEDIUM, url=base + e.path.split("{", 1)[0],
                description=f"The refund/cancellation request {e.label()} sends the field(s) {', '.join(fields)} from "
                            "the browser. If the server refunds the amount the client names, a customer can refund more "
                            "than they paid, or refund to a different total. Found from the site map only; nothing was "
                            "sent, and no refund was issued.",
                business_impact="Customers can take out more money than they put in, a direct loss.",
                recommendation="Refund against the recorded order and payment on the server; compute the refundable "
                               "amount there and never trust an amount sent by the client.",
                reproduction=(f"Look at the fields of {e.label()} in the site map",),
                tags=("refund_abuse", "client_money_values"),
            ))  # fmt: skip
        return out

    def _shipping_tax(self, rc: RunContext) -> list[FindingDraft]:
        base = origin(rc.scope.target)
        hits = self._scan(rc, CHECKOUT_WORDS, SHIPPING_WORDS)
        if not hits:
            rc.note("C4.11", "no checkout request seen in recon carries a client-set shipping, tax or country field "
                             "(JSON bodies built in JavaScript are not visible to recon yet)")  # fmt: skip
            return []
        out = []
        for e, fields in hits:
            money = [f for f in fields if _param_words(f) & {"shipping", "delivery", "freight", "tax", "vat", "gst", "duty"}]
            out.append(FindingDraft(
                title=f"Checkout request carries a client shipping/tax value: {e.label()}",
                severity=Severity.MEDIUM if money else Severity.LOW, url=base + e.path.split("{", 1)[0],
                description=f"The request {e.label()} sends the field(s) {', '.join(fields)} from the browser. If the "
                            "server trusts a shipping cost or tax the client sends, or re-quotes from a country/address "
                            "the client can change after the price is set, a customer can zero out shipping or tax. "
                            "Found from the site map only; nothing was sent.",
                business_impact="Shipping and tax can be set to nothing, or dodged by changing the address after the "
                                "quote, eroding the margin on every order.",
                recommendation="Compute shipping and tax on the server from the confirmed delivery address and the "
                               "order contents; re-quote if the address changes, and never accept a shipping or tax "
                               "amount from the client.",
                reproduction=(f"Look at the fields of {e.label()} in the site map",),
                tags=("shipping_manipulation", "client_money_values"),
            ))  # fmt: skip
        return out

    # -- C4.6 forged payment webhook (staging only) --------------------------------------------

    async def _forged_webhook(self, rc: RunContext) -> list[FindingDraft]:
        target = self._webhook_target(rc)
        if target is None:
            raise NotApplicableError("recon found no payment webhook/callback endpoint to test")
        method, url = target
        ref = f"SECCHECK-NOORDER-{secrets.token_hex(5)}"  # matches no real order, so nothing can be marked paid
        body = {
            "id": ref, "type": "payment_intent.succeeded", "event": "payment.succeeded",
            "status": "paid", "paid": True, "amount": 1, "currency": "usd",
            "orderId": ref, "order_id": ref, "reference": ref,
            "data": {"object": {"id": ref, "status": "succeeded", "paid": True, "amount": 1}},
        }
        intent = ActionIntent(
            check_id="C4.6", method=method, url=url,
            what="Post a forged, unsigned payment notification for an order reference that matches no real order",
            risk="Sends an unsigned payment callback. The reference is fake, so no real order can be marked paid; if "
                 "the endpoint accepts it, it is not checking the provider's signature.",
            effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=False,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        with isolated_jar(rc):  # send with no session: a webhook should be authenticated by its signature, not a cookie
            resp = await self._send(rc, "C4.6", method, url, None, json=body)
        if resp is None:
            rc.partial("C4.6", "the webhook request could not be sent (out of scope or connection failed)")
            return []
        ev = rc.evidence.record_http(resp, check_id="C4.6", label="forged unsigned payment webhook")
        if resp.status_code in (401, 403) or resp.status_code == 400 and "sign" in resp.text.lower():
            rc.note("C4.6", f"the webhook rejected the unsigned notification (HTTP {resp.status_code}); it appears to "
                            "verify a signature")  # fmt: skip
            return []
        if resp.status_code >= 400:
            rc.partial("C4.6", f"the webhook answered HTTP {resp.status_code} to the forged notification; not a clear "
                            "accept, so no finding (it may validate the body before the signature)")  # fmt: skip
            return []
        return [FindingDraft(
            title="Payment webhook accepts an unsigned forged notification",
            severity=Severity.HIGH, url=url,
            description=f"A payment notification posted to {url} with no provider signature, for an order reference "
                        f"that matches nothing, was accepted (HTTP {resp.status_code}) instead of being rejected. The "
                        "endpoint does not verify that the notification really came from the payment provider. The "
                        "reference was fake, so no real order was marked paid.",
            business_impact="Anyone can tell the site an order was paid when it was not, getting goods and refunds for "
                            "free - a direct and automatable money loss.",
            recommendation="Verify the payment provider's signature on every webhook (HMAC/secret or public key) before "
                           "acting on it, and reject anything unsigned or with a bad signature.",
            reproduction=(f"POST a payment notification to {url} with no valid signature header",
                          f"It is accepted (HTTP {resp.status_code}) rather than rejected"),
            evidence_ids=(ev,) if ev else (), tags=("forged_webhook", "missing_auth"),
        )]  # fmt: skip

    def _webhook_target(self, rc: RunContext) -> tuple[str, str] | None:
        base = origin(rc.scope.target)
        host = rc.scope.target.split("://", 1)[-1].split("/", 1)[0]
        for e in rc.sitemap.endpoints:
            if e.host and e.host != host:
                continue
            if e.method in ("GET", "HEAD", "OPTIONS") or "{" in e.path:
                continue
            words = path_words(e.path)
            if (words & WEBHOOK_WORDS) and (words & PAYMENT_CONTEXT):
                return (e.method or "POST", base + e.path)
        return None
