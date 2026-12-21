"""C4 money-logic checks (B12): the MoneyModule.

Offline tests run the module through the orchestrator against a mock shop with
two test accounts: a weak shop that must produce C4.2 and C4.3 findings, and a
hardened one that must produce none. Safety tests check that nothing is ever
checked out or paid, that every basket item a check adds is removed again,
that C4.0 sends nothing, and that C4.2/C4.3 don't run on production. Done
when: Juice Shop's basket and coupon bugs are found
(``test_juice_shop_money_logic``, marked ``lab``).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import ModuleRegistry
from seccheck.checks.money import MoneyModule
from seccheck.models.findings import OutcomeStatus, VerificationStatus
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Flow, Page, SiteMap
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


def sitemap(target: str = "https://shop.test", *, with_price_field: bool = False) -> SiteMap:
    eps = [
        Endpoint(method="POST", path="/rest/user/login", host="shop.test", api=True),
        Endpoint(method=None, path="/api/BasketItems", host="shop.test", api=True),
        Endpoint(method="GET", path="/rest/basket/{param}", host="shop.test", api=True),
        Endpoint(method="PUT", path="/rest/basket/{param}/coupon/{param}", host="shop.test", api=True),
        Endpoint(method="POST", path="/rest/basket/{param}/checkout", host="shop.test", api=True),
        Endpoint(method=None, path="/api/Products", host="shop.test", api=True),
    ]
    if with_price_field:
        eps.append(Endpoint(method="POST", path="/cart/add", host="shop.test", body_params=["sku", "unit_price"]))
    return SiteMap(
        target=target, run_id="recon-1", started_at=datetime.now(UTC), mode="http",
        pages=[Page(url=target + "/", status=200, title="Shop")], endpoints=eps,
        features={f.name: ["test"] for f in (Feature.LOGIN, Feature.API, Feature.CHECKOUT, Feature.COUPONS)},
        flows=[Flow(kind="login", endpoints=["POST /rest/user/login"]),
               Flow(kind="basket", endpoints=["* /api/BasketItems", "GET /rest/basket/{param}"]),
               Flow(kind="coupon", endpoints=["PUT /rest/basket/{param}/coupon/{param}"])],
    )  # fmt: skip


def shop(hardened: bool):
    seen: list[httpx.Request] = []
    items: dict[int, dict] = {}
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
            return httpx.Response(200, json={"data": [{"id": 1, "price": 2.5}, {"id": 2, "price": 4.0}]})
        auth = request.headers.get("authorization", "")
        me = TOKENS.get(auth.removeprefix("Bearer "))
        if me is None:
            return httpx.Response(401, json={"error": "unauthorized"})
        my_bid = USERS[me][2]
        if path == "/api/BasketItems" and method == "POST":
            body = json.loads(request.content)
            q = body.get("quantity")
            if hardened and not (isinstance(q, int) and not isinstance(q, bool) and q >= 1):
                return httpx.Response(400, json={"error": "invalid quantity"})
            if int(body.get("BasketId")) != my_bid:
                return httpx.Response(403, json={"error": "not your basket"})
            iid = next_id[0] = next_id[0] + 1
            items[iid] = {"id": iid, **body}
            return httpx.Response(200, json={"status": "success", "data": items[iid]})
        if path.startswith("/api/BasketItems/") and method == "DELETE":
            items.pop(int(path.rsplit("/", 1)[-1]), None)
            return httpx.Response(200, json={"status": "success"})
        if path.startswith("/rest/basket/") and "/coupon/" in path:
            bid = int(path.split("/")[3])
            if hardened and bid != my_bid:
                return httpx.Response(403, json={"error": "not your basket"})
            return httpx.Response(404, text="Invalid coupon.")
        if path.startswith("/rest/basket/") and method == "GET":
            bid = int(path.rsplit("/", 1)[-1])
            prods = [{"id": i["ProductId"]} for i in items.values() if int(i["BasketId"]) == bid]
            return httpx.Response(200, json={"status": "success", "data": {"id": bid, "Products": prods}})
        return httpx.Response(404, json={"error": "not found"})

    return handler, seen, items


def run_money(ctx_factory, hardened: bool, *, env=ENV, accounts=ACCOUNTS, checks=("C4",), sm=None, **scope_kw):
    handler, seen, items = shop(hardened)
    scope = make_scope(test_accounts=accounts, checks={"enable": list(checks)},
                       payments={"provider": "mock", "mode": "test"}, **scope_kw)  # fmt: skip
    ctx = ctx_factory(scope)
    orch = Orchestrator(ctx, registry=ModuleRegistry([MoneyModule()]), env=env,
                        transport=httpx.MockTransport(handler))  # fmt: skip
    return ctx, run(orch.run(sm or sitemap())), seen, items


# -- weak shop ---------------------------------------------------------------------------------


def test_weak_shop_findings(ctx_factory):
    _, res, _, _ = run_money(ctx_factory, hardened=False)
    titles = {f.title: f for f in res.findings}
    for t in ("Basket accepts a negative quantity", "Basket accepts a zero quantity",
              "Basket accepts a fractional quantity", "Coupon endpoint acts on another account's basket"):  # fmt: skip
        assert t in titles, (t, sorted(titles))
        assert titles[t].status is VerificationStatus.CONFIRMED, t
    tags = {t for f in res.findings for t in f.tags}
    assert {"negative_quantity", "quantity_abuse", "coupon_no_ownership_check"} <= tags


def test_hardened_shop_no_findings(ctx_factory):
    _, res, _, _ = run_money(ctx_factory, hardened=True)
    c4 = [f for f in res.findings if f.check_id.startswith("C4")]
    assert c4 == [], [f.title for f in c4]
    for cid in ("C4.2", "C4.3"):
        assert res.outcome(cid).status is OutcomeStatus.RAN


# -- C4.0 passive review -----------------------------------------------------------------------


def test_money_flow_review_sends_nothing(ctx_factory):
    _, res, seen, _ = run_money(ctx_factory, hardened=False, checks=("C4.0",), sm=sitemap(with_price_field=True))
    assert seen == []
    assert any(f.title == "Client request sends money values: POST /cart/add" for f in res.findings)
    assert res.outcome("C4.0").status is OutcomeStatus.RAN


# -- safety ------------------------------------------------------------------------------------


@pytest.mark.parametrize("hardened", [False, True])
def test_never_checks_out_and_cleans_up(ctx_factory, hardened):
    _, _, seen, items = run_money(ctx_factory, hardened=hardened)
    assert not any("checkout" in r.url.path for r in seen)
    assert items == {}, "every basket item a check added must be removed again"
    for r in seen:
        assert r.method in ("GET", "POST", "PUT", "DELETE")
        if r.method == "DELETE":
            assert r.url.path.startswith("/api/BasketItems/")


def test_coupon_probe_never_uses_a_real_looking_code(ctx_factory):
    _, _, seen, _ = run_money(ctx_factory, hardened=False, checks=("C4.3",))
    coupons = [r for r in seen if "/coupon/" in r.url.path]
    assert coupons and all("SECCHECK-INVALID-" in r.url.path for r in coupons)


def test_writes_go_through_the_gate(ctx_factory):
    ctx, _, seen, _ = run_money(ctx_factory, hardened=False)
    gated = [e for e in ctx.audit.events(ctx.run_id, kind="gate") if e.get("check_id", "").startswith("C4")]
    writes = [r for r in seen if r.method != "GET" and r.url.path != "/rest/user/login"]
    assert writes
    assert len(gated) >= len(writes)  # one gate decision per write (logins are gated under C2.6's id)


def test_not_run_on_production(ctx_factory):
    _, res, seen, _ = run_money(ctx_factory, hardened=False, checks=("C4.2", "C4.3"), environment="production")
    for cid in ("C4.2", "C4.3"):
        assert res.outcome(cid).status is not OutcomeStatus.RAN
    assert not any(r.method in ("POST", "PUT", "DELETE") and r.url.path != "/rest/user/login" for r in seen)


def test_one_account_makes_only_coupon_not_applicable(ctx_factory):
    _, res, _, _ = run_money(ctx_factory, hardened=False, accounts=ACCOUNTS[:1])
    assert res.outcome("C4.3").status is OutcomeStatus.NOT_APPLICABLE
    assert res.outcome("C4.2").status is OutcomeStatus.RAN


# -- against the running lab -------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_money_logic(tmp_path):
    """B12 done-when: Juice Shop's basket and coupon bugs are found."""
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
    titles = {f.title: f for f in res.findings if f.check_id.startswith("C4")}
    assert "Basket accepts a negative quantity" in titles, sorted(titles)
    assert "Coupon endpoint acts on another account's basket" in titles, sorted(titles)
