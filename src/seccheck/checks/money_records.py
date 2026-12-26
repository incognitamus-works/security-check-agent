"""C4 money checks on trials, stock, gift cards, points, orders and subscriptions (B17c part 2).

Nothing here pays, orders, redeems or transfers anything, so the spend ledger is not needed:

* **C4.8 Trials and referrals**, **C4.13 Points and store credit**, **C4.15 Subscriptions** - read-only.
  They read the test account's own records and look for a state that should not exist (two trials of one
  plan, points kept for a cancelled order, a lapsed subscription that is still active). They can only judge
  what the account's history holds, so without such records they say "not assessed", never "fine". They also
  report requests in the site map that carry a value the client should not own.
* **C4.9 Rounding** - adds a few units of one product to the test account's own basket, compares the total
  with price x quantity, and removes the item.
* **C4.10 Inventory hoarding** - puts ONE unit in the test account's own basket and reads whether the public
  stock went down. It never holds more than that one unit.
* **C4.12 Gift card guessing** - sends a few codes that cannot be valid and sees if the lookup throttles.
* **C4.14 Order changes after payment** - writes back the value a paid order already has. Needs approval,
  because the site may email someone about it.

C4.9, C4.10, C4.12 and C4.14 don't run on production.
"""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from seccheck.checks._common import announced_limit, origin
from seccheck.checks.access import SIDE_EFFECT_WORDS, _account, _items, _json, path_words
from seccheck.checks.auth_session import Session, credentials, identity_headers, isolated_jar, login_isolated
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.checks.money import MoneyModule, Shop, _basket_id
from seccheck.language import answer, field_value
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.recon.sitemap import Endpoint
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.harm import looks_destructive

MAX_LISTINGS = 5  # record listings read per check
ROUNDING_QTY = 7  # enough units for a per-unit rounding error to reach a cent
GIFT_ATTEMPTS = 10
GIFT_LIMIT_OK = 100  # an announced limit up to this many lookups per window counts as throttling

ORDER_WORDS = frozenset({"order", "orders", "purchases"})
TRIAL_WORDS = frozenset({"trial", "trials", "subscription", "subscriptions", "membership", "memberships"})
REFERRAL_WORDS = frozenset({"referral", "referrals"})
SUBSCRIPTION_WORDS = frozenset({"subscription", "subscriptions", "membership", "memberships"})
POINTS_WORDS = frozenset({"points", "loyalty", "reward", "rewards", "wallet", "credit", "credits", "bonus"})
GIFT_WORDS = frozenset({"gift", "gifts", "giftcard", "giftcards", "voucher", "vouchers"})
LOOKUP_WORDS = frozenset({"balance", "check", "lookup", "validate", "status", "info"})
CODE_WORDS = frozenset({"code", "card", "number", "voucher", "giftcard", "pin"})

CANCELLED = frozenset({"cancelled", "canceled", "refunded", "returned", "voided"})
PAID = frozenset({"paid", "shipped", "delivered", "completed", "fulfilled", "dispatched"})
LAPSED = CANCELLED | {"expired", "ended", "lapsed"}

STATUS_KEYS = ("status", "state", "orderStatus")
PRICE_KEYS = ("price", "unitPrice")
STOCK_KEYS = ("stock", "inStock", "stockQuantity", "inventory", "available", "availableQuantity")
SUBTOTAL_KEYS = ("subtotal", "subTotal", "itemsTotal", "total", "totalPrice")
LINE_KEYS = ("lineTotal", "rowTotal", "subtotal", "total")
HOLD_KEYS = ("expiresAt", "reservedUntil", "holdUntil", "expires")
END_KEYS = ("currentPeriodEnd", "periodEnd", "endsAt", "endDate", "expiresAt", "validUntil")
ACCESS_KEYS = ("hasAccess", "accessActive", "active", "isActive", "entitled", "premium")
POINT_KEYS = ("points", "amount", "credit", "value")
ORDER_ID_KEYS = ("orderId", "order_id", "OrderId")
OWNER_ID_KEYS = ("userId", "user_id", "UserId", "customerId", "customer_id", "accountId")
OWNER_EMAIL_KEYS = ("email", "userEmail", "customerEmail")
EDITABLE_KEYS = ("shippingAddress", "deliveryAddress", "address", "items")

_CODE_REFUSED = re.compile(
    r"(invalid|unknown|not found|no such|does ?n.t exist|not valid).{0,40}(code|card|voucher)"
    r"|(code|card|voucher).{0,40}(invalid|unknown|not found|does ?n.t exist|not valid)", re.I | re.S)  # fmt: skip


def _first(rec: dict[str, Any], keys: tuple[str, ...]) -> Any:
    return field_value(rec, keys)


def _dec(v: Any) -> Decimal | None:
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        return None
    try:
        d = Decimal(str(v).strip())
    except InvalidOperation:
        return None
    return d if d.is_finite() else None


def _status(rec: dict[str, Any]) -> set[str]:
    v = _first(rec, STATUS_KEYS)
    return path_words(v) if isinstance(v, str) else set()


def _when(v: Any) -> datetime | None:
    if not isinstance(v, str):
        return None
    try:
        t = datetime.fromisoformat(v.strip())
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _order_id(rec: dict[str, Any]) -> str | None:
    v = _first(rec, ("id", *ORDER_ID_KEYS))
    return str(v) if isinstance(v, (int, str)) and not isinstance(v, bool) else None


def _records(body: Any) -> list[dict[str, Any]]:
    """The records in a JSON answer: a list, a list under "data" or one other key, or one single record."""
    if found := _items(body):
        return found
    inner = body.get("data", body) if isinstance(body, dict) else None
    if not isinstance(inner, dict):
        return []
    lists = [v for v in inner.values() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)]
    if len(lists) == 1 and _order_id(inner) is None:
        return lists[0]
    return [inner] if inner else []


def _owned(rec: dict[str, Any], s: Session) -> bool | None:
    """True/False if the record names its owner, None if it doesn't say."""
    acct = _account("", s)
    uid, email = _first(rec, OWNER_ID_KEYS), _first(rec, OWNER_EMAIL_KEYS)
    if uid is not None and acct.user_id is not None:
        return str(uid) == acct.user_id
    if isinstance(email, str) and acct.email:
        return email.lower() == acct.email.lower()
    return None


def _evidence(*ids: str | None) -> tuple[str, ...]:
    return tuple(i for i in ids if i)


class MoneyRecordsModule(CheckModule):
    check_ids = ("C4.8", "C4.9", "C4.10", "C4.12", "C4.13", "C4.14", "C4.15")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if rc.scope.environment is Environment.PRODUCTION and check_id in ("C4.9", "C4.10", "C4.12", "C4.14"):
            raise NotApplicableError("runs on staging only")
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account with credentials set in the environment")
        checks = {"C4.8": self._trials, "C4.9": self._rounding, "C4.10": self._hoarding, "C4.12": self._gift_cards,
                  "C4.13": self._points, "C4.14": self._order_change, "C4.15": self._subscriptions}  # fmt: skip
        with isolated_jar(rc):
            s = await login_isolated(rc, users[0], check_id)
            if not s.authenticated:
                rc.partial(check_id, f"could not log in the test account ({s.detail or 'no session'}); not assessed")
                return []
            return await checks[check_id](rc, s)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id in ("C4.12", "C4.14") or "from_site_map" in finding.tags:
            return None  # would send another series of codes or order edit; site-map findings sent nothing
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- shared --------------------------------------------------------------------------------

    async def _send(self, rc: RunContext, check_id: str, method: str, url: str, s: Session, *, json: Any = None):
        headers = {"Accept": "application/json", **identity_headers(rc, s)}
        try:
            return await rc.http.request(method, url, json=json, headers=headers, follow_redirects=False,
                                         extensions=tag(check_id))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None

    @staticmethod
    def _endpoints(rc: RunContext) -> list[Endpoint]:
        host = urlsplit(rc.scope.target).netloc
        return [e for e in rc.sitemap.endpoints if not e.host or e.host in (host, host.split(":")[0])]

    async def _own_records(
        self, rc: RunContext, check_id: str, s: Session, words: frozenset[str],
    ) -> list[tuple[dict[str, Any], str, str | None]]:
        """(record, listing URL, evidence id) from the listings whose path has one of ``words``.

        Records that name another owner are dropped: they are C3.1's business, not this check's.
        """
        base = origin(rc.scope.target)
        urls: list[str] = []
        for e in self._endpoints(rc):
            w = path_words(e.path)
            # "order" alone counts as a side effect elsewhere; a GET that recon saw on an order path is a listing.
            acts = w & SIDE_EFFECT_WORDS - ({"order"} if e.method == "GET" else set())
            if e.method in (None, "GET") and e.api and "{" not in e.path and w & words and not acts:
                urls.append(base + e.path)
        out = []
        for url in list(dict.fromkeys(urls))[:MAX_LISTINGS]:
            resp = await self._send(rc, check_id, "GET", url, s)
            recs = [r for r in _records(_json(resp)) if _owned(r, s) is not False]
            if recs:
                ev = rc.evidence.record_http(resp, check_id=check_id, label="the test account's own records")
                out += [(r, url, ev) for r in recs]
        return out

    def _client_fields(
        self, rc: RunContext, path_set: frozenset[str], field_set: frozenset[str], *, title: str, severity: Severity,
        problem: str, impact: str, fix: str, tags: tuple[str, ...],
    ) -> list[FindingDraft]:
        """Requests in the site map that carry a field the client should not own. Sends nothing."""
        out: dict[str, FindingDraft] = {}
        for e in self._endpoints(rc):
            if e.method in ("GET", "HEAD", "OPTIONS") or not path_words(e.path) & path_set:
                continue
            fields = list(dict.fromkeys(p for p in (*e.body_params, *e.query_params) if path_words(p) & field_set))
            if fields:
                out[e.label()] = FindingDraft(
                    title=f"{title}: {e.label()}", severity=severity,
                    url=origin(rc.scope.target) + e.path.split("{", 1)[0],
                    description=f"The request {e.label()} sends the field(s) {', '.join(fields)} from the browser. "
                                f"{problem} Found from the site map only; nothing was sent, so whether the server "
                                "trusts the value is not confirmed.",
                    business_impact=impact, recommendation=fix,
                    reproduction=(f"Look at the fields of {e.label()} in the site map",),
                    tags=(*tags, "from_site_map"),
                )  # fmt: skip
        return list(out.values())

    # -- the test account's own basket (C4.9, C4.10) -------------------------------------------

    def _shop(self, rc: RunContext, s: Session) -> tuple[Shop, str]:
        shop = MoneyModule()._shop(rc)
        if shop is None or not shop.items_url or shop.products_url is None:
            raise NotApplicableError("recon found no basket-items API and product listing to test with")
        bid = _basket_id(s)
        if bid is None:
            raise NotApplicableError("the login response names no basket id, so the test account's own basket "
                                     "can't be identified")  # fmt: skip
        return shop, bid

    async def _products(self, rc: RunContext, check_id: str, shop: Shop, s: Session) -> list[dict[str, Any]]:
        listing = _items(_json(await self._send(rc, check_id, "GET", shop.products_url or "", s)))
        return [p for p in listing if isinstance(p.get("id"), int) and not isinstance(p["id"], bool)]

    async def _basket(self, rc: RunContext, check_id: str, shop: Shop, s: Session, bid: str):
        """(the basket object, its lines), or None if it can't be read."""
        if not shop.basket_template:
            return None
        url = origin(rc.scope.target) + shop.basket_template.rsplit("/", 1)[0] + "/" + quote(bid, safe="")
        body = _json(await self._send(rc, check_id, "GET", url, s))
        data = body.get("data", body) if isinstance(body, dict) else None
        if not isinstance(data, dict):
            return None
        lines = _first(data, ("Products", "products", "items", "Items", "lines"))
        return data, [x for x in lines if isinstance(x, dict)] if isinstance(lines, list) else []

    async def _add(self, rc: RunContext, check_id: str, shop: Shop, s: Session, bid: str, pid: int, qty: int):
        """The created basket item, or None."""
        intent = ActionIntent(
            check_id=check_id, method="POST", url=shop.items_url,
            what=f"Add {qty} unit(s) of one product to the test account's own basket",
            risk="Changes only the test account's own basket; the item is deleted again right after. No order is placed.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        resp = await self._send(rc, check_id, "POST", shop.items_url, s,
                                json={"ProductId": pid, "BasketId": bid, "quantity": qty})  # fmt: skip
        if resp is None or resp.status_code >= 300:
            return None
        try:
            body = resp.json()
        except ValueError:
            body = None
        item = body.get("data", body) if isinstance(body, dict) else None
        if isinstance(item, dict) and item.get("id") is not None:
            return item
        rc.note(check_id, "an item was added to the test account's basket but the answer names no id, so it could "
                          "not be removed; remove it by hand")  # fmt: skip
        return None

    async def _remove(self, rc: RunContext, check_id: str, shop: Shop, s: Session, item_id: Any) -> None:
        url = f"{shop.items_url}/{quote(str(item_id), safe='')}"
        intent = ActionIntent(
            check_id=check_id, method="DELETE", url=url,
            what="Remove the basket item this check just added to the test account's own basket",
            risk="Deletes only the item the check created a moment ago.",
            effects=frozenset({Effect.DELETE}), own_test_data=True, reversible=True,
        )  # fmt: skip
        resp = await self._send(rc, check_id, "DELETE", url, s) if await rc.gate.authorize(intent) else None
        if resp is None or resp.status_code >= 300:
            rc.note(check_id, f"could not remove basket item {item_id} it added; remove it from the test account's "
                              "basket by hand")  # fmt: skip

    # -- C4.8 trials and referrals -------------------------------------------------------------

    async def _trials(self, rc: RunContext, s: Session) -> list[FindingDraft]:
        out = self._client_fields(
            rc, TRIAL_WORDS | {"signup", "register", "subscribe", "plan"}, frozenset({"trial"}),
            title="Request carries a client-set trial value", severity=Severity.MEDIUM,
            problem="If the server uses it, a customer can grant themselves a trial or make it longer.",
            impact="Customers can use paid features for free for as long as they like.",
            fix="Decide on the server whether an account gets a trial and how long it lasts.",
            tags=("trial_abuse",),
        )  # fmt: skip
        trials: dict[str, list[tuple[str, str | None]]] = {}
        for rec, url, ev in await self._own_records(rc, "C4.8", s, TRIAL_WORDS):
            started = _first(rec, ("trialStart", "trialStartedAt", "trial_start"))
            if started is not None or rec.get("trial") is True or rec.get("isTrial") is True or "trial" in _status(rec):
                plan = str(_first(rec, ("plan", "planId", "product", "productId")) or "the same plan")
                trials.setdefault(plan, []).append((url, ev))
        for plan, seen in trials.items():
            if len(seen) > 1:
                out.append(FindingDraft(
                    title="One account was given more than one free trial", severity=Severity.MEDIUM, url=seen[0][0],
                    description=f"The test account's own records list {len(seen)} free trials of one plan ({plan}).",
                    business_impact="Customers can stay on free trials instead of paying.",
                    recommendation="Record that an account (and its payment method) has used its trial, and refuse a "
                                   "second one.",
                    reproduction=("Log in as the test account", f"Read {seen[0][0]}: it lists more than one trial"),
                    evidence_ids=_evidence(*dict.fromkeys(e for _, e in seen)), tags=("trial_abuse",),
                ))  # fmt: skip
                break
        referrals = await self._own_records(rc, "C4.8", s, REFERRAL_WORDS)
        for rec, url, ev in referrals:
            giver = _first(rec, ("referrerId", "referrer", "referredBy"))
            taker = _first(rec, ("refereeId", "referredUserId", "referee", "referred"))
            if giver is not None and giver == taker:
                out.append(FindingDraft(
                    title="An account can refer itself", severity=Severity.MEDIUM, url=url,
                    description="The test account's own referral records hold one where the referrer and the referred "
                                "customer are the same account.",
                    business_impact="Customers can collect referral rewards without bringing in anyone.",
                    recommendation="Refuse a referral when both sides are the same account or share a payment method, "
                                   "and pay the reward only after the new customer's first paid order.",
                    reproduction=("Log in as the test account", f"Read {url}: referrer and referred are the same"),
                    evidence_ids=_evidence(ev), tags=("self_referral",),
                ))  # fmt: skip
                break
        if not trials and not referrals:
            rc.partial("C4.8", "the test account has no trial or referral records to judge; to assess this, use a test "
                               "account that has tried to start a second trial or to refer itself")  # fmt: skip
        elif not out:
            rc.note("C4.8", "no repeated trial or self-referral in the test account's records; a second one was not "
                            "attempted")  # fmt: skip
        return out

    # -- C4.9 rounding and currency ------------------------------------------------------------

    async def _rounding(self, rc: RunContext, s: Session) -> list[FindingDraft]:
        out = self._client_fields(
            rc, frozenset({"checkout", "order", "orders", "cart", "basket", "payment", "pay"}),
            frozenset({"rate", "exchange", "fx"}),
            title="Request carries a client-set exchange rate", severity=Severity.MEDIUM,
            problem="If the server converts with it, a customer can choose their own rate.",
            impact="Orders in another currency can be paid at a fraction of their price.",
            fix="Look up exchange rates on the server and store the rate with the order.",
            tags=("currency_conversion", "client_money_values"),
        )  # fmt: skip
        shop, bid = self._shop(rc, s)
        before = await self._basket(rc, "C4.9", shop, s, bid)
        if before is None or before[1]:
            rc.partial("C4.9", "the test account's basket could not be read or was not empty, so totals were not compared")
            return out
        priced = [(p["id"], d) for p in await self._products(rc, "C4.9", shop, s)
                  if (d := _dec(_first(p, PRICE_KEYS))) is not None and d > 0]  # fmt: skip
        if not priced:
            rc.partial("C4.9", "no product with a listed price was found; totals were not compared")
            return out
        # A price with the most decimals is the likeliest to be rounded wrongly.
        pid, price = max(priced, key=lambda x: -int(x[1].as_tuple().exponent))
        item = await self._add(rc, "C4.9", shop, s, bid, pid, ROUNDING_QTY)
        if item is None:
            rc.partial("C4.9", f"adding {ROUNDING_QTY} units of one product did not work; totals were not compared")
            return out
        try:
            after = await self._basket(rc, "C4.9", shop, s, bid)
        finally:
            await self._remove(rc, "C4.9", shop, s, item["id"])
        total = None
        if after is not None:
            data, lines = after
            total = _dec(_first(lines[0], LINE_KEYS)) if len(lines) == 1 else None
            total = total if total is not None else _dec(_first(data, SUBTOTAL_KEYS))
        if total is None:
            rc.partial("C4.9", "the basket shows no total, so rounding was not assessed")
            return out
        exact = price * ROUNDING_QTY
        off = abs(total - exact)
        if off < Decimal("0.01"):
            rc.note("C4.9", f"{ROUNDING_QTY} x {price} gave {total}, which is right to the cent; conversion between "
                            "currencies was not tested")  # fmt: skip
        elif off <= Decimal("0.01") * ROUNDING_QTY:
            out.append(FindingDraft(
                title="Basket totals have a rounding error", severity=Severity.LOW, url=shop.items_url,
                description=f"{ROUNDING_QTY} units at {price} come to {exact}, but the test account's basket showed "
                            f"{total}. The price is probably rounded per unit before it is multiplied. The item was "
                            "removed again and nothing was ordered.",
                business_impact="Every larger order is off by some cents, and totals stop matching invoices and the "
                                "payment provider's records.",
                recommendation="Calculate in whole cents or a decimal type (never floating point), and round once, on "
                               "the line total.",
                reproduction=(f"As a test account, add {ROUNDING_QTY} units of product {pid} to its own basket",
                              f"The total is {total} instead of {exact}"),
                tags=("rounding_error",),
            ))  # fmt: skip
        else:
            rc.partial("C4.9", f"the basket total ({total}) differs from price x quantity ({exact}) by more than "
                               "rounding explains, probably tax, shipping or a discount; not assessed")  # fmt: skip
        return out

    # -- C4.10 inventory hoarding (staging only) -----------------------------------------------

    async def _hoarding(self, rc: RunContext, s: Session) -> list[FindingDraft]:
        shop, bid = self._shop(rc, s)

        async def stock_of(pid: int) -> Decimal | None:
            return next((_dec(_first(p, STOCK_KEYS)) for p in await self._products(rc, "C4.10", shop, s)
                         if p["id"] == pid), None)  # fmt: skip

        stocked = [(p["id"], n) for p in await self._products(rc, "C4.10", shop, s)
                   if (n := _dec(_first(p, STOCK_KEYS))) is not None and n >= 2]  # fmt: skip
        if not stocked:
            rc.partial("C4.10", "the product listing shows no stock numbers, so whether baskets hold stock was not assessed")
            return []
        pid, before = max(stocked, key=lambda x: x[1])  # the one where holding a unit matters least
        item = await self._add(rc, "C4.10", shop, s, bid, pid, 1)
        if item is None:
            rc.partial("C4.10", "adding one unit to the basket did not work; not assessed")
            return []
        try:
            held = await stock_of(pid)
        finally:
            await self._remove(rc, "C4.10", shop, s, item["id"])
        if held is None:
            rc.partial("C4.10", "the stock number could not be read again; not assessed")
            return []
        if held != before - 1:
            rc.note("C4.10", f"adding one unit to a basket did not take it out of stock ({before} before, {held} after)")
            return []
        if (until := _first(item, HOLD_KEYS)) is not None:
            rc.note("C4.10", f"baskets hold stock, but the hold ends by itself ({until}); whether it really does was "
                             "not waited for")  # fmt: skip
            return []
        return [FindingDraft(
            title="Items in a basket are taken out of stock with no visible time limit",
            severity=Severity.MEDIUM, url=shop.items_url,
            description=f"Putting one unit of product {pid} in the test account's basket lowered its public stock from "
                        f"{before} to {held}, and the answer names no end to the hold. Only one unit was held, and it "
                        "was removed again. Whether the site frees old baskets in the background was not tested.",
            business_impact="Someone can fill baskets without paying and make products look sold out to real "
                            "customers.",
            recommendation="Reserve stock only when payment starts, let the hold expire after some minutes, and limit "
                           "the units per customer.",
            reproduction=(f"Note the stock of product {pid}", "As a test account, add one unit to its own basket",
                          "The stock is one lower, and the basket item has no expiry"),
            tags=("inventory_hoarding",),
        )]  # fmt: skip

    # -- C4.12 gift card guessing (staging only) -----------------------------------------------

    def _gift_lookup(self, rc: RunContext) -> tuple[str, str, str | None] | None:
        """(method, path, the field that takes the code or None if it goes in the path)."""
        for e in self._endpoints(rc):
            w = path_words(e.path)
            if not (w & GIFT_WORDS and w & LOOKUP_WORDS) or looks_destructive(e.path) or e.method not in ("GET", "POST"):
                continue
            if e.path.count("{") == 1 and e.method == "GET":
                return e.method, e.path, None
            name = next((p for p in (*e.body_params, *e.query_params) if path_words(p) & CODE_WORDS), "code")
            if "{" not in e.path:
                return e.method, e.path, name
        return None

    async def _gift_cards(self, rc: RunContext, s: Session) -> list[FindingDraft]:
        found = self._gift_lookup(rc)
        if found is None:
            raise NotApplicableError("recon found no gift card or voucher lookup to test")
        method, path, name = found
        base = origin(rc.scope.target)
        shown = base + path.split("{", 1)[0]
        intent = ActionIntent(
            check_id="C4.12", method=method, url=shown,
            what=f"Look up {GIFT_ATTEMPTS} gift card codes that cannot be valid, to see if the lookup throttles",
            risk="The codes are made up and marked as invalid, so no real card can be found or used.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True, repeat=GIFT_ATTEMPTS,
        )  # fmt: skip
        statuses: list[int] = []
        judged, limit, first, last = False, None, None, None
        if not await rc.gate.authorize(intent):
            return []
        for i in range(GIFT_ATTEMPTS):
            code = f"SECCHECK-INVALID-{secrets.token_hex(4)}"
            url, body = base + path, None
            if name is None:
                url = base + re.sub(r"\{[^}]*\}", code, path)
            elif method == "GET":
                url += f"?{quote(name, safe='')}={code}"
            else:
                body = {name: code}
            resp = await self._send(rc, "C4.12", method, url, s, json=body)
            if resp is None:
                break
            statuses.append(resp.status_code)
            limit = limit or announced_limit(resp)
            if resp.status_code in (423, 429) or "captcha" in resp.text[:2000].lower():
                rc.note("C4.12", f"the lookup began refusing guesses after {len(statuses)} tries")
                return []
            is_json = "json" in resp.headers.get("content-type", "").lower()
            judged = judged or is_json and bool(_CODE_REFUSED.search(answer(resp.text[:2000])))
            if i in (0, GIFT_ATTEMPTS - 1):
                last = rc.evidence.record_http(resp, check_id="C4.12", label=f"gift card lookup {i + 1}")
                first = first or last
        if limit is not None and limit <= GIFT_LIMIT_OK:
            rc.note("C4.12", f"the lookup announces a limit of {limit} requests per window; it was not reached")
            return []
        if len(statuses) < GIFT_ATTEMPTS or not judged:
            rc.partial("C4.12", f"the lookup never clearly said that a code was wrong (statuses {sorted(set(statuses))}), "
                                "so guessing was not assessed")  # fmt: skip
            return []
        return [FindingDraft(
            title="Gift card codes can be looked up without a limit", severity=Severity.MEDIUM, url=shown,
            description=f"{GIFT_ATTEMPTS} made-up codes in a row were each answered as wrong, with no slowdown, lock or "
                        "CAPTCHA. A much higher limit, or one counted over a longer time, would not have been seen.",
            business_impact="Someone can try codes by script until one matches, and spend a customer's gift card.",
            recommendation="Limit lookups per account and per address, add a CAPTCHA after a few wrong codes, and use "
                           "long random codes with a separate PIN.",
            reproduction=(f"Send {GIFT_ATTEMPTS} invalid codes to {method} {path}", "None is refused for being too many"),
            evidence_ids=_evidence(*dict.fromkeys((first, last))), tags=("gift_card_enumeration",),
        )]  # fmt: skip

    # -- C4.13 points and store credit ---------------------------------------------------------

    async def _points(self, rc: RunContext, s: Session) -> list[FindingDraft]:
        out = self._client_fields(
            rc, POINTS_WORDS, frozenset({"from", "source", "sender"}),
            title="Points or credit transfer names the paying account", severity=Severity.MEDIUM,
            problem="If the server doesn't compare it with the logged-in user, anyone can send another customer's "
                    "balance to themselves.",
            impact="Customers' points or store credit can be stolen.",
            fix="Take the paying account from the session, never from the request.",
            tags=("wallet_transfer",),
        )  # fmt: skip
        cancelled = {oid for r, _, _ in await self._own_records(rc, "C4.13", s, ORDER_WORDS)
                     if _status(r) & CANCELLED and not _status(r) & {"partial", "partially"} and (oid := _order_id(r))}  # fmt: skip
        entries = [] if not cancelled else await self._own_records(rc, "C4.13", s, POINTS_WORDS)
        net: dict[str, Decimal] = {}
        where: dict[str, tuple[str, str | None]] = {}
        for rec, url, ev in entries:
            oid, amount = _first(rec, ORDER_ID_KEYS), _dec(_first(rec, POINT_KEYS))
            if oid is not None and amount is not None and str(oid) in cancelled:
                net[str(oid)] = net.get(str(oid), Decimal(0)) + amount
                where.setdefault(str(oid), (url, ev))
        if not net:
            rc.partial("C4.13", "the test account has no cancelled or refunded order with points entries to judge; to "
                                "assess this, cancel an order that earned points and run again")  # fmt: skip
            return out
        kept = [oid for oid, total in net.items() if total > 0]
        if kept:
            url, ev = where[kept[0]]
            out.append(FindingDraft(
                title="Points stay on the account after the order was cancelled", severity=Severity.MEDIUM, url=url,
                description=f"The test account's own history shows points or credit for {len(kept)} order(s) that were "
                            "cancelled or refunded, with no entry taking them back.",
                business_impact="Customers can order, cancel and keep the points, then spend them like money.",
                recommendation="Take points back when an order is cancelled or refunded, or grant them only after the "
                               "return period.",
                reproduction=("Log in as the test account", f"Read {url} and the order history",
                              "A cancelled order still has its points"),
                evidence_ids=_evidence(ev), tags=("loyalty_abuse",),
            ))  # fmt: skip
        else:
            rc.note("C4.13", "points for cancelled orders were taken back")
        return out

    # -- C4.14 changing a paid order -----------------------------------------------------------

    async def _order_change(self, rc: RunContext, s: Session) -> list[FindingDraft]:
        path = next((e.path for e in self._endpoints(rc)
                     if e.method == "PATCH" and e.path.count("{") == 1 and e.path.endswith("}")
                     and path_words(e.path.split("{")[0]) & ORDER_WORDS and not looks_destructive(e.path)), None)  # fmt: skip
        if path is None:
            raise NotApplicableError("recon found no PATCH request that edits an order")
        # Only an order that names this account as its owner, so nobody else's order is ever touched.
        order = next((r for r, _, _ in await self._own_records(rc, "C4.14", s, ORDER_WORDS)
                      if _owned(r, s) and _status(r) & PAID and not _status(r) & {"not", "un"} and _order_id(r)
                      and _first(r, EDITABLE_KEYS) is not None), None)  # fmt: skip
        if order is None:
            rc.partial("C4.14", "the test account has no paid order that names it as the owner and shows its address or "
                                "items; to assess this, place a test order with it and run again")  # fmt: skip
            return []
        key = next(k for k in EDITABLE_KEYS if order.get(k) is not None)
        url = origin(rc.scope.target) + path.split("{")[0] + quote(_order_id(order) or "", safe="")
        intent = ActionIntent(
            check_id="C4.14", method="PATCH", url=url,
            what=f"Write back the {key} that the test account's own paid order already has",
            risk="The value stays the same, but the site may log the change or send an 'order changed' message.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=False,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        resp = await self._send(rc, "C4.14", "PATCH", url, s, json={key: order[key]})
        if resp is None or resp.status_code >= 500 or resp.status_code in (401, 404, 405):
            rc.partial("C4.14", "the order edit request did not work "
                                f"(HTTP {resp.status_code if resp is not None else 'none'}); not assessed")  # fmt: skip
            return []
        if resp.status_code >= 300:
            rc.note("C4.14", f"changing a paid order was refused (HTTP {resp.status_code})")
            return []
        ev = rc.evidence.record_http(resp, check_id="C4.14", label="edit of the account's own paid order")
        return [FindingDraft(
            title="A paid order can still be edited by the customer", severity=Severity.MEDIUM, url=url,
            description=f"The test account wrote the {key} of its own paid order and the server accepted it "
                        f"(HTTP {resp.status_code}). The value sent was the one already there, so nothing changed; a "
                        "server that only refuses a different value would look the same.",
            business_impact="Customers may be able to swap items for dearer ones or redirect a parcel after paying.",
            recommendation="Lock items, prices and address once an order is paid, and handle later changes as a new, "
                           "priced request.",
            reproduction=("Log in as the test account", f"PATCH its own paid order with the same {key}",
                          "The server accepts it instead of refusing"),
            evidence_ids=_evidence(ev), tags=("order_state",),
        )]  # fmt: skip

    # -- C4.15 subscriptions -------------------------------------------------------------------

    async def _subscriptions(self, rc: RunContext, s: Session) -> list[FindingDraft]:
        out = self._client_fields(
            rc, SUBSCRIPTION_WORDS | {"plan", "plans", "subscribe"},
            frozenset({"price", "amount", "proration", "discount", "total"}),
            title="Plan request carries a client-set price", severity=Severity.MEDIUM,
            problem="If the server charges it, a customer can set the price of their own plan.",
            impact="Customers can switch to an expensive plan and pay little or nothing.",
            fix="Send only the plan's id, and work out the price and any proration on the server.",
            tags=("subscription_abuse", "client_money_values"),
        )  # fmt: skip
        judged = False
        for rec, url, ev in await self._own_records(rc, "C4.15", s, SUBSCRIPTION_WORDS):
            end, access = _when(_first(rec, END_KEYS)), _first(rec, ACCESS_KEYS)
            if not _status(rec) & LAPSED or end is None or end > datetime.now(UTC) or not isinstance(access, bool):
                continue
            judged = True
            if access:
                out.append(FindingDraft(
                    title="A cancelled subscription still gives access", severity=Severity.MEDIUM, url=url,
                    description="The test account's own subscription is cancelled or expired and its paid period is "
                                "over, but its record still says that access is active. The paid features themselves "
                                "were not opened.",
                    business_impact="Customers can cancel and keep using what they no longer pay for.",
                    recommendation="Work out access from the paid-until date on every request, and end it when the "
                                   "period ends.",
                    reproduction=("Log in as the test account", f"Read {url}: ended, but access is still active"),
                    evidence_ids=_evidence(ev), tags=("subscription_abuse",),
                ))  # fmt: skip
                break
        if not judged:
            rc.partial("C4.15", "the test account has no ended subscription that shows its end date and access; to assess "
                                "this, use a test account whose cancelled plan has run out")  # fmt: skip
        elif not out:
            rc.note("C4.15", "access ended with the subscription; keeping features after a downgrade was not tested")
        return out
