"""C4 money checks beyond the basket (B13a): the PaymentsModule.

Offline tests run each check against mock shops: a weak one that must produce the
finding and a hardened one that must stay quiet. Safety tests check that the one
burst (C4.4) is capped, gated as a single doubtful action, and skips only the
rate-limit spacing; that the forged webhook (C4.6) is doubtful and uses a fake
order reference; that C4.1 removes the item it adds and never checks out; and
that the staging-only / purchase checks don't send writes on production.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import ModuleRegistry
from seccheck.checks.payments import PaymentsModule
from seccheck.models.findings import OutcomeStatus, VerificationStatus
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Flow, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, Effect, NoApprover
from tests.conftest import make_scope
from tests.test_access import _jwt
from tests.test_orchestrator import run

ENV = {"SC_U1": "alice@shop.test", "SC_P1": "pw-alice-1", "SC_U2": "bob@shop.test", "SC_P2": "pw-bob-2"}
ACCOUNTS = [
    {"role": "user", "username_env": "SC_U1", "password_env": "SC_P1"},
    {"role": "user", "username_env": "SC_U2", "password_env": "SC_P2"},
]
USERS = {1: ("alice@shop.test", "pw-alice-1", 11), 2: ("bob@shop.test", "pw-bob-2", 12)}
TOKENS = {_jwt({"data": {"id": uid, "email": u[0]}}): uid for uid, u in USERS.items()}
CATALOG = {1: 9.99, 2: 4.0}
APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))

FEATURES = (Feature.LOGIN, Feature.API, Feature.CHECKOUT, Feature.COUPONS, Feature.LOYALTY, Feature.REFUNDS)


def sitemap(target: str = "https://shop.test", *, passive: bool = True) -> SiteMap:
    eps = [
        Endpoint(method="POST", path="/rest/user/login", host="shop.test", api=True),
        Endpoint(method=None, path="/api/BasketItems", host="shop.test", api=True),
        Endpoint(method="GET", path="/rest/basket/{param}", host="shop.test", api=True),
        Endpoint(method="GET", path="/api/Products", host="shop.test", api=True),
        Endpoint(method="POST", path="/rest/reward/claim", host="shop.test", api=True),  # C4.4 race target
        Endpoint(method="POST", path="/rest/payment/webhook", host="shop.test", api=True),  # C4.6
    ]
    if passive:  # endpoints whose form fields carry things the client should not own
        eps += [
            Endpoint(method="POST", path="/rest/orders", host="shop.test", api=True,
                     body_params=["BasketId", "paymentStatus", "paid"]),  # C4.5
            Endpoint(method="POST", path="/rest/orders/{param}/refund", host="shop.test", api=True,
                     body_params=["amount"]),  # C4.7
            Endpoint(method="POST", path="/rest/checkout/quote", host="shop.test", api=True,
                     body_params=["shippingCost", "country"]),  # C4.11
        ]  # fmt: skip
    return SiteMap(
        target=target, run_id="recon-1", started_at=datetime.now(UTC), mode="http",
        pages=[Page(url=target + "/", status=200, title="Shop")], endpoints=eps,
        features={f.name: ["test"] for f in FEATURES},
        flows=[Flow(kind="login", endpoints=["POST /rest/user/login"]),
               Flow(kind="basket", endpoints=["* /api/BasketItems", "GET /rest/basket/{param}"]),
               Flow(kind="checkout", endpoints=["POST /rest/orders"]),
               Flow(kind="payment", endpoints=["POST /rest/payment/webhook"])],
    )  # fmt: skip


def shop(hardened: bool):
    seen: list[httpx.Request] = []
    items: dict[int, dict] = {}
    claimed: set[int] = set()
    next_id = [100]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path, method = request.url.path, request.method
        if path == "/rest/user/login":
            data = json.loads(request.content)
            for uid, (email, pw, bid) in USERS.items():
                if data.get("email") == email and data.get("password") == pw:
                    tok = next(t for t, u in TOKENS.items() if u == uid)
                    return httpx.Response(200, json={"authentication": {"token": tok, "bid": bid, "umail": email}})
            return httpx.Response(401, json={"error": "Invalid email or password"})
        if path == "/api/Products":
            return httpx.Response(200, json={"data": [{"id": i, "price": p} for i, p in CATALOG.items()]})
        if path == "/rest/payment/webhook" and method == "POST":  # a webhook authenticates by signature, not a session
            if hardened and not request.headers.get("x-signature"):
                return httpx.Response(401, json={"error": "missing signature"})
            return httpx.Response(200, json={"ok": True})
        auth = request.headers.get("authorization", "")
        me = TOKENS.get(auth.removeprefix("Bearer "))
        if me is None:
            return httpx.Response(401, json={"error": "unauthorized"})
        my_bid = USERS[me][2]
        if path == "/api/BasketItems" and method == "POST":
            body = json.loads(request.content)
            pid = int(body["ProductId"])
            price = CATALOG.get(pid, 0.0)
            if not hardened:  # weak: trust a price the client sent
                for k in ("price", "unitPrice", "basePrice"):
                    if k in body:
                        price = body[k]
                        break
            iid = next_id[0] = next_id[0] + 1
            items[iid] = {"id": iid, "ProductId": pid, "BasketId": body["BasketId"],
                          "quantity": body.get("quantity", 1), "price": price}  # fmt: skip
            return httpx.Response(200, json={"status": "success", "data": items[iid]})
        if path.startswith("/api/BasketItems/") and method == "DELETE":
            items.pop(int(path.rsplit("/", 1)[-1]), None)
            return httpx.Response(200, json={"status": "success"})
        if path.startswith("/rest/basket/") and method == "GET":
            bid = path.rsplit("/", 1)[-1]
            prods = [{"ProductId": i["ProductId"], "price": i["price"], "id": i["id"]}
                     for i in items.values() if str(i["BasketId"]) == bid]  # fmt: skip
            return httpx.Response(200, json={"status": "success", "data": {"id": bid, "Products": prods}})
        if path == "/rest/reward/claim" and method == "POST":
            if hardened:
                if me in claimed:
                    return httpx.Response(409, json={"error": "already claimed"})
                claimed.add(me)
            return httpx.Response(200, json={"granted": True})
        return httpx.Response(404, json={"error": "not found"})

    return handler, seen, items


def run_payments(ctx_factory, hardened: bool, *, checks=("C4",), approver=APPROVE, env=ENV,
                 accounts=ACCOUNTS, sm=None, **scope_kw):  # fmt: skip
    handler, seen, items = shop(hardened)
    scope = make_scope(test_accounts=accounts, checks={"enable": list(checks)},
                       payments={"provider": "mock", "mode": "test"}, **scope_kw)  # fmt: skip
    ctx = ctx_factory(scope)
    orch = Orchestrator(ctx, registry=ModuleRegistry([PaymentsModule()]), env=env, approver=approver,
                        transport=httpx.MockTransport(handler))  # fmt: skip
    return ctx, run(orch.run(sm or sitemap())), seen, items


# -- weak shop: every check fires --------------------------------------------------------------


def test_weak_shop_findings(ctx_factory):
    _, res, _, _ = run_payments(ctx_factory, hardened=False)
    titles = [f.title for f in res.findings]
    assert "Basket keeps a price sent by the client (price tampering)" in titles
    assert any(t.startswith("A one-time action can be processed in parallel") for t in titles), titles
    assert "Payment webhook accepts an unsigned forged notification" in titles
    assert any(t.startswith("Checkout request carries a client payment status") for t in titles), titles
    assert any(t.startswith("Refund request carries a client-set amount") for t in titles), titles
    assert any(t.startswith("Checkout request carries a client shipping/tax value") for t in titles), titles
    tags = {t for f in res.findings for t in f.tags}
    assert {"price_tampering", "race_condition", "forged_webhook", "checkout_skip", "refund_abuse",
            "shipping_manipulation"} <= tags  # fmt: skip


def test_active_checks_quiet_on_hardened_shop(ctx_factory):
    # Only the active checks: the passive ones read the site map, so they report regardless of server behaviour.
    _, res, seen, items = run_payments(ctx_factory, hardened=True, checks=("C4.1", "C4.4", "C4.6"))
    assert [f.title for f in res.findings] == [], [f.title for f in res.findings]
    for cid in ("C4.1", "C4.4", "C4.6"):
        assert res.outcome(cid).status is OutcomeStatus.RAN, (cid, res.outcome(cid))
    assert items == {}  # C4.1 removed the item it added even when nothing was found


# -- C4.1 price tampering ----------------------------------------------------------------------


def test_price_tampering_cleans_up_and_never_checks_out(ctx_factory):
    _, res, seen, items = run_payments(ctx_factory, hardened=False, checks=("C4.1",))
    assert any(f.title.startswith("Basket keeps a price") for f in res.findings)
    assert items == {}, "the tampered item must be removed again"
    assert not any("checkout" in r.url.path or "order" in r.url.path for r in seen)
    # The only DELETE is the basket item the check created.
    assert all(r.url.path.startswith("/api/BasketItems/") for r in seen if r.method == "DELETE")


# -- C4.4 race: the capped burst allowance -----------------------------------------------------


def test_race_fires_a_capped_gated_burst_without_rate_limit_spacing(ctx_factory):
    handler, seen, _ = shop(hardened=False)
    scope = make_scope(test_accounts=ACCOUNTS, checks={"enable": ["C4.4"]},
                       payments={"provider": "mock", "mode": "test"})  # fmt: skip
    ctx = ctx_factory(scope)
    waits = {"n": 0}
    original = ctx.limiter.wait

    async def counting_wait():
        waits["n"] += 1
        return await original()

    ctx.limiter.wait = counting_wait  # type: ignore[method-assign]
    orch = Orchestrator(ctx, registry=ModuleRegistry([PaymentsModule()]), env=ENV, approver=APPROVE,
                        transport=httpx.MockTransport(handler))  # fmt: skip
    res = run(orch.run(sitemap()))

    claims = [r for r in seen if r.url.path == "/rest/reward/claim"]
    assert len(claims) == 5, "the burst is exactly BURST_MAX requests"
    # The 5 burst requests skipped the rate limiter; only the login (and any GET) went through it.
    assert waits["n"] <= len(seen) - 5
    assert any(f.title.startswith("A one-time action can be processed in parallel") for f in res.findings)
    # One gate decision covered the whole burst, with repeat=5 (the login is gated separately, repeat=1).
    gate = [e for e in ctx.audit.events(ctx.run_id, kind="gate") if e.get("check_id") == "C4.4"]
    burst_gate = [e for e in gate if json.loads(e["detail"]).get("repeat") == 5]
    assert len(burst_gate) == 1


def test_race_is_doubtful_and_skipped_without_approval(ctx_factory):
    _, res, seen, _ = run_payments(ctx_factory, hardened=False, checks=("C4.4",), approver=NoApprover())
    assert not any(r.url.path == "/rest/reward/claim" for r in seen), "no burst without the expert's approval"
    assert not any(f.check_id == "C4.4" for f in res.findings)
    # The burst was classified doubtful and voided (P2); it is recorded as a skipped action with its reason.
    assert any(s.check_id == "C4.4" and "parallel burst" in s.what for s in res.skipped_actions)


def test_race_quiet_on_hardened_shop(ctx_factory):
    _, res, seen, _ = run_payments(ctx_factory, hardened=True, checks=("C4.4",))
    assert len([r for r in seen if r.url.path == "/rest/reward/claim"]) == 5
    assert not any(f.check_id == "C4.4" for f in res.findings)
    assert res.outcome("C4.4").status is OutcomeStatus.RAN


# -- C4.6 forged payment webhook ---------------------------------------------------------------


def test_forged_webhook_uses_a_fake_reference_and_no_session(ctx_factory):
    _, res, seen, _ = run_payments(ctx_factory, hardened=False, checks=("C4.6",))
    assert any(f.title == "Payment webhook accepts an unsigned forged notification" for f in res.findings)
    hooks = [r for r in seen if r.url.path == "/rest/payment/webhook"]  # one in run, one in verify (re-run)
    assert hooks
    for hook in hooks:
        body = json.loads(hook.content)
        assert body["orderId"].startswith("SECCHECK-NOORDER-") and body["reference"] == body["orderId"]
        lower = {k.lower() for k in hook.headers}
        assert "authorization" not in lower and "cookie" not in lower and "x-signature" not in lower


def test_forged_webhook_quiet_when_signature_enforced(ctx_factory):
    _, res, seen, _ = run_payments(ctx_factory, hardened=True, checks=("C4.6",))
    assert any(r.url.path == "/rest/payment/webhook" for r in seen)
    assert not any(f.check_id == "C4.6" for f in res.findings)
    assert res.outcome("C4.6").status is OutcomeStatus.RAN


def test_forged_webhook_skipped_without_approval(ctx_factory):
    _, res, seen, _ = run_payments(ctx_factory, hardened=False, checks=("C4.6",), approver=NoApprover())
    assert not any(r.url.path == "/rest/payment/webhook" for r in seen)
    assert res.outcome("C4.6").status is OutcomeStatus.SKIPPED


# -- C4.5 / C4.7 / C4.11 observational ----------------------------------------------------------


def test_observational_checks_send_nothing(ctx_factory):
    _, res, seen, _ = run_payments(ctx_factory, hardened=False, checks=("C4.5", "C4.7", "C4.11"))
    assert seen == [], "observational checks read the site map and send nothing"
    for cid in ("C4.5", "C4.7", "C4.11"):
        assert res.outcome(cid).status is OutcomeStatus.RAN


def test_observational_checks_quiet_without_client_fields(ctx_factory):
    _, res, _, _ = run_payments(ctx_factory, hardened=False, checks=("C4.5", "C4.7", "C4.11"),
                                sm=sitemap(passive=False))  # fmt: skip
    assert not any(f.check_id in ("C4.5", "C4.7", "C4.11") for f in res.findings)


# -- safety ------------------------------------------------------------------------------------


def test_writes_go_through_the_gate(ctx_factory):
    ctx, _, seen, _ = run_payments(ctx_factory, hardened=False, checks=("C4.1", "C4.4", "C4.6"))
    gated = [e for e in ctx.audit.events(ctx.run_id, kind="gate") if e.get("check_id", "").startswith("C4")]
    writes = [r for r in seen if r.method in ("POST", "PUT", "DELETE") and r.url.path != "/rest/user/login"]
    assert writes and gated


def test_purchase_and_staging_only_checks_not_run_on_production(ctx_factory):
    _, res, seen, _ = run_payments(ctx_factory, hardened=False, checks=("C4.1", "C4.4", "C4.6"),
                                   environment="production")  # fmt: skip
    for cid in ("C4.1", "C4.4", "C4.6"):
        assert res.outcome(cid).status is not OutcomeStatus.RAN
    assert not any(r.method in ("POST", "PUT", "DELETE") and r.url.path != "/rest/user/login" for r in seen)


# -- against the running lab -------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_payments_no_false_positives(tmp_path):
    """Juice Shop has no reward/webhook/refund flow and no client price field, so the active checks
    find nothing and nothing is ever checked out. The run must still complete cleanly."""
    from typer.testing import CliRunner

    from seccheck.cli import app
    from seccheck.models.run import RunResult
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    result = CliRunner().invoke(app, [
        "run", str(LAB / "scope.juiceshop.yaml"), "--env-file", str(LAB / ".env.lab"), "--no-browser",
        "--no-prompt", "--no-nuclei", "--max-pages", "20", "--runs-dir", str(tmp_path / "runs"),
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    (run_dir,) = (tmp_path / "runs").iterdir()
    res = RunResult.load(run_dir / "results.json")
    bad = [f.title for f in res.findings if f.check_id in ("C4.1", "C4.6")]
    assert bad == [], bad  # Juice Shop's basket takes no client price, and it has no payment webhook
