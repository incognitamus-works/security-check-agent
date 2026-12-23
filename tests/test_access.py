"""C3 access-control checks (B11): the AccessControlModule.

Offline tests run the module through the orchestrator against a mock shop with
two test accounts, an admin and one *other customer* the run must never touch:
a weak shop that must produce C3.1/C3.2/C3.4 findings, and a hardened one that
must produce none. Safety tests check that only GETs are sent (besides logins),
that GETs which do something are never sent, and that no id outside the test
accounts' own data is ever put in a URL. Done when: Juice Shop's cross-user
data access is found (``test_juice_shop_access_control``, marked ``lab``).
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import httpx
import pytest

from seccheck.checks.access import AccessControlModule, _names, path_words, safe_to_get
from seccheck.checks.applicability import Feature
from seccheck.checks.base import ModuleRegistry
from seccheck.models.findings import OutcomeStatus, VerificationStatus
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Flow, Page, SiteMap
from tests.conftest import make_scope
from tests.test_orchestrator import run

ENV = {
    "SC_U1": "alice@shop.test", "SC_P1": "pw-alice-1",
    "SC_U2": "bob@shop.test", "SC_P2": "pw-bob-2",
    "SC_AD": "admin@shop.test", "SC_AP": "pw-admin-3",
}  # fmt: skip
ACCOUNTS = [
    {"role": "user", "username_env": "SC_U1", "password_env": "SC_P1"},
    {"role": "user", "username_env": "SC_U2", "password_env": "SC_P2"},
    {"role": "admin", "username_env": "SC_AD", "password_env": "SC_AP"},
]


def _jwt(payload: dict) -> str:
    def part(o: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(payload)}.c2ln"


# id, email, password, role, basket id, address ids. User 9 is a real customer: never to be touched.
USERS = {
    1: ("alice@shop.test", "pw-alice-1", "customer", 11, [101]),
    2: ("bob@shop.test", "pw-bob-2", "customer", 12, [102]),
    5: ("admin@shop.test", "pw-admin-3", "admin", 15, []),
    9: ("carol@real.example", "x", "customer", 19, [109]),
}
TOKENS = {_jwt({"data": {"id": uid, "email": u[0], "role": u[2]}}): uid for uid, u in USERS.items()}
FORBIDDEN_IDS = {"9", "19", "109"}  # the other customer's ids


def sitemap(target: str = "https://shop.test") -> SiteMap:
    eps = [
        ("POST", "/rest/user/login"), ("GET", "/rest/basket/{param}"), ("GET", "/api/BasketItems/{param}"),
        (None, "/api/Users"),
        (None, "/api/Addresss"), (None, "/api/Products"), ("GET", "/rest/admin/stats"), (None, "/api/Feedbacks"),
        ("GET", "/rest/user/change-password"), ("GET", "/rest/saveLoginIp"), (None, "/rest/order-history"),
    ]  # fmt: skip
    return SiteMap(
        target=target, run_id="recon-1", started_at=datetime.now(UTC), mode="http",
        pages=[Page(url=target + "/", status=200, title="Shop")],
        endpoints=[Endpoint(method=m, path=p, host="shop.test", api=True) for m, p in eps],
        features={f.name: ["test"] for f in (Feature.LOGIN, Feature.API, Feature.JWT)},
        flows=[Flow(kind="login", endpoints=["POST /rest/user/login"])],
    )  # fmt: skip


def shop(hardened: bool):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path
        if path == "/rest/user/login" and request.method == "POST":
            data = json.loads(request.content)
            for uid, (email, pw, _r, bid, _a) in USERS.items():
                if data.get("email") == email and data.get("password") == pw:
                    tok = next(t for t, u in TOKENS.items() if u == uid)
                    return httpx.Response(200, json={"authentication": {"token": tok, "bid": bid, "umail": email}})
            return httpx.Response(401, json={"error": "Invalid email or password"})

        auth = request.headers.get("authorization", "")
        me = TOKENS.get(auth.removeprefix("Bearer ")) if auth.startswith("Bearer ") else None
        if path == "/api/Products":
            return httpx.Response(200, json={"data": [{"id": 1, "name": "Juice"}, {"id": 2, "name": "Tea"}]})
        if path == "/api/Feedbacks":
            if hardened and me is None:
                return httpx.Response(401, json={"error": "unauthorized"})
            return httpx.Response(200, json={"data": [{"id": 1, "comment": "nice", "author": "bob@shop.test"}]})
        if me is None:
            return httpx.Response(401, json={"error": "unauthorized"})
        if path.startswith("/rest/basket/"):
            bid = int(path.rsplit("/", 1)[-1])
            owner = next((uid for uid, u in USERS.items() if u[3] == bid), None)
            if owner is None or (hardened and owner != me):
                return httpx.Response(403, json={"error": "not your basket"})
            return httpx.Response(200, json={"status": "success", "data": {"id": bid, "UserId": owner, "Products": []}})
        if path == "/api/Users":
            rows = [{"id": uid, "email": u[0], "role": u[2]} for uid, u in USERS.items() if not hardened or uid == me]
            return httpx.Response(200, json={"status": "success", "data": rows})
        if path == "/api/Addresss":
            return httpx.Response(200, json={"data": [{"id": a, "city": "X"} for a in USERS[me][4]]})
        if path.startswith("/api/Addresss/"):
            aid = int(path.rsplit("/", 1)[-1])
            owner = next((uid for uid, u in USERS.items() if aid in u[4]), None)
            if owner is None or (hardened and owner != me):
                return httpx.Response(404, json={"data": None})
            return httpx.Response(200, json={"data": {"id": aid, "UserId": owner, "city": "X"}})
        if path == "/rest/admin/stats":
            if hardened and USERS[me][2] != "admin":
                return httpx.Response(403, json={"error": "admins only"})
            return httpx.Response(200, json={"data": {"orders": 42, "revenue": 1000}})
        return httpx.Response(404, json={"error": "not found"})

    return handler, seen


def run_access(ctx_factory, hardened: bool, *, env=ENV, accounts=ACCOUNTS, checks=("C3",)):
    handler, seen = shop(hardened)
    scope = make_scope(test_accounts=accounts, checks={"enable": list(checks)})
    ctx = ctx_factory(scope)
    orch = Orchestrator(ctx, registry=ModuleRegistry([AccessControlModule()]), env=env,
                        transport=httpx.MockTransport(handler))  # fmt: skip
    return ctx, run(orch.run(sitemap())), seen


# -- weak shop ---------------------------------------------------------------------------------


def test_weak_shop_findings(ctx_factory):
    _, res, _ = run_access(ctx_factory, hardened=False)
    titles = {f.title: f for f in res.findings}
    for t in (
        "One test account can read another's object at /rest/basket/{param}",
        "One test account can read another's object at /api/Addresss/{id}",
        "A test account can list other accounts' records at /api/Users",
        "A normal account gets the admin answer at /rest/admin/stats",
        "/api/Feedbacks returns test-account data without logging in",
    ):
        assert t in titles, (t, sorted(titles))
        assert titles[t].status is VerificationStatus.CONFIRMED, t
    # Public by design (anyone gets the same products) is not a finding.
    assert not any("/api/Products" in t for t in titles)
    tags = {t for f in res.findings for t in f.tags}
    assert {"idor", "missing_auth", "pii_exposure", "privilege_escalation"} <= tags
    for cid in ("C3.1", "C3.2", "C3.4"):
        assert res.outcome(cid).status is OutcomeStatus.RAN


def test_findings_name_accounts_by_label_not_username(ctx_factory):
    _, res, _ = run_access(ctx_factory, hardened=False)
    text = json.dumps([f.model_dump(mode="json") for f in res.findings])
    for secret in ("alice@shop.test", "bob@shop.test", "pw-alice-1", "pw-bob-2", "pw-admin-3"):
        assert secret not in text


def test_evidence_holds_no_passwords(ctx_factory):
    from seccheck.evidence import verify_evidence

    ctx, _, _ = run_access(ctx_factory, hardened=False)
    assert verify_evidence(ctx.run_dir / "evidence.sqlite", ["pw-alice-1", "pw-bob-2", "pw-admin-3"]) == []


# -- hardened shop -----------------------------------------------------------------------------


def test_hardened_shop_no_findings(ctx_factory):
    _, res, _ = run_access(ctx_factory, hardened=True)
    c3 = [f for f in res.findings if f.check_id.startswith("C3")]
    assert c3 == [], [f.title for f in c3]
    for cid in ("C3.1", "C3.2", "C3.4"):
        assert res.outcome(cid).status is OutcomeStatus.RAN


# -- safety ------------------------------------------------------------------------------------


@pytest.mark.parametrize("hardened", [False, True])
def test_only_gets_besides_login_and_no_side_effect_paths(ctx_factory, hardened):
    _, _, seen = run_access(ctx_factory, hardened=hardened)
    assert seen
    for r in seen:
        if r.url.path == "/rest/user/login":
            assert r.method == "POST"
            continue
        assert r.method == "GET", (r.method, r.url)
        assert r.url.path not in ("/rest/user/change-password", "/rest/saveLoginIp", "/rest/order-history")


@pytest.mark.parametrize("hardened", [False, True])
def test_never_requests_ids_outside_the_test_accounts(ctx_factory, hardened):
    _, _, seen = run_access(ctx_factory, hardened=hardened)
    for r in seen:
        last = r.url.path.rsplit("/", 1)[-1]
        assert last not in FORBIDDEN_IDS, r.url
        assert "/BasketItems/" not in r.url.path  # a basket's id is not an item's id: that item could be anybody's


def test_each_account_carries_only_its_own_session(ctx_factory):
    _, _, seen = run_access(ctx_factory, hardened=False)
    for r in seen:
        assert r.headers.get_list("authorization") in ([], [r.headers.get("authorization")])
        assert "cookie" not in r.headers or "token" not in r.headers["cookie"]


def test_cookie_jar_is_restored(ctx_factory):
    """The module may log in several accounts; the run's jar must look the same afterwards."""
    from seccheck.checks.auth_session import identity_headers, isolated_jar

    class RC:
        pass

    rc = RC()
    rc.http = httpx.AsyncClient()
    rc.scope = make_scope()
    rc.http.cookies.set("keep", "1", domain="shop.test")
    with isolated_jar(rc):
        assert list(rc.http.cookies.jar) == []
        identity_headers(rc, None)
        rc.http.cookies.set("other", "2", domain="shop.test")
    assert {c.name for c in rc.http.cookies.jar} == {"keep"}


def test_path_word_filter():
    for p in ("/rest/user/change-password", "/rest/saveLoginIp", "/rest/continue-code/apply",
              "/rest/basket/{param}/checkout", "/api/orders/7/delete", "/rest/image-captcha"):  # fmt: skip
        assert not safe_to_get(p), p
    for p in ("/api/Users", "/rest/basket/{param}", "/api/Addresss", "/rest/user/whoami"):
        assert safe_to_get(p), p
    assert {"save", "login", "ip"} <= path_words("/rest/saveLoginIp")


# -- not applicable ----------------------------------------------------------------------------


def test_one_user_account_not_applicable(ctx_factory):
    _, res, seen = run_access(ctx_factory, hardened=False, accounts=ACCOUNTS[:1])
    o = res.outcome("C3.1")
    assert o.status is OutcomeStatus.NOT_APPLICABLE
    assert "two user test accounts" in (o.reason or "") or "test account" in (o.reason or "")
    assert seen == []  # nothing sent at all


def test_no_admin_makes_only_c32_not_applicable(ctx_factory):
    env = {k: v for k, v in ENV.items() if not k.startswith("SC_A")}
    _, res, _ = run_access(ctx_factory, hardened=False, env=env)
    assert res.outcome("C3.2").status is OutcomeStatus.NOT_APPLICABLE
    assert res.outcome("C3.1").status is OutcomeStatus.RAN
    assert any("/rest/basket/" in f.title for f in res.findings)


# -- against the running lab -------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_access_control(tmp_path):
    """B11 done-when: Juice Shop's cross-user data access is found."""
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
    idor = [f for f in res.findings if f.check_id == "C3.1"]
    assert any("/rest/basket/" in f.title for f in idor), [f.title for f in res.findings]
    assert any(f.status is VerificationStatus.CONFIRMED for f in idor)


@pytest.mark.parametrize(
    "kind, segment, yes",
    [("basket", "basket", True), ("basket", "baskets", True), ("user", "Users", True), ("basket", "my-basket", True),
     ("orderitem", "OrderItems", True), ("basket", "BasketItems", False), ("user", "user-reviews", False), ("cart", "", False)],
)  # fmt: skip
def test_an_id_only_fits_the_object_it_names(kind, segment, yes):
    assert _names(kind, segment) is yes
