"""C3.3 mass assignment and C3.6 guessable private links (B13a), against mock sites."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.access import AccessControlModule
from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError
from seccheck.recon.sitemap import Endpoint, Flow, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

USER, PW = "alice@lab.test", "pw-Alice-77"
ENV = {"U1": USER, "P1": PW}
ACCOUNTS = [{"role": "user", "username_env": "U1", "password_env": "P1"}]
APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))


def drive(ctx_factory, site, sm, check, *, approver=APPROVE, env=ENV):
    async def go():
        ctx = ctx_factory(make_scope(test_accounts=ACCOUNTS, test_inbox={"api_url": "http://127.0.0.1:8025", "domain": "lab.test"}))
        async with make_http_client(ctx, inner=httpx.MockTransport(site)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env=env, sitemap=sm, http=client, gate=HarmGate(ctx, approver),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={},
                                 notes={}, note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            return await AccessControlModule().run(check, rc), ctx, rc

    return run(go())


# -- C3.3 mass assignment ---------------------------------------------------------------------


class RegShop:
    """POST /api/Users. ``trusts_client`` decides whether the client's role is kept."""

    def __init__(self, *, trusts_client: bool):
        self.trusts_client = trusts_client
        self.created: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/Users" or request.method != "POST":
            return httpx.Response(404)
        body = json.loads(request.content or b"{}")
        self.created.append(body)
        role = body.get("role", "customer") if self.trusts_client else "customer"
        return httpx.Response(201, json={"status": "success", "data": {
            "id": len(self.created), "email": body.get("email"), "role": role}})  # fmt: skip


def reg_map():
    sm = site_map("https://shop.test", Feature.LOGIN, Feature.REGISTRATION)
    sm.flows.append(Flow(kind="registration", endpoints=["POST /api/Users"]))
    return sm


def test_c3_3_flags_mass_assignment(ctx_factory):
    shop = RegShop(trusts_client=True)
    out, _, _ = drive(ctx_factory, shop, reg_map(), "C3.3")
    assert [d.title for d in out] == ["Registration accepts a privileged field from the client (role)"]
    assert "mass_assignment" in out[0].tags
    assert any(c.get("role") == "admin" for c in shop.created)  # a tampered sign-up was actually sent


def test_c3_3_quiet_when_server_sets_role(ctx_factory):
    out, _, rc = drive(ctx_factory, RegShop(trusts_client=False), reg_map(), "C3.3")
    assert out == [] and "not reflected" in rc.notes["C3.3"][0]


def test_c3_3_skipped_without_approval(ctx_factory):
    shop = RegShop(trusts_client=True)
    out, _, _ = drive(ctx_factory, shop, reg_map(), "C3.3", approver=NoApprover())
    assert out == [] and shop.created == []  # creating an account is doubtful; nothing sent


def test_c3_3_not_applicable_without_registration(ctx_factory):
    with pytest.raises(NotApplicableError, match="registration"):
        drive(ctx_factory, RegShop(trusts_client=True), site_map("https://shop.test", Feature.LOGIN), "C3.3")


# -- C3.6 guessable private links -------------------------------------------------------------


class DocShop:
    """Login returns ids (an invoice's, by default); /invoices/{id} serves a document, with or without auth."""

    def __init__(self, *, needs_auth: bool, token_id="1001", ids=None):
        self.needs_auth, self.token_id = needs_auth, token_id
        self.ids = {"invoiceId": token_id} if ids is None else ids
        self.asked: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        p = request.url.path
        self.asked.append(p)
        if p == "/rest/user/login":
            body = json.loads(request.content or b"{}")
            if body.get("email") == USER and body.get("password") == PW:
                return httpx.Response(200, json={"authentication": {"token": "sess-tok"}, **self.ids})
            return httpx.Response(401)
        if p == f"/invoices/{self.token_id}":
            if self.needs_auth and request.headers.get("authorization") != "Bearer sess-tok":
                return httpx.Response(401, text="log in")
            return httpx.Response(200, text=f"INVOICE {self.token_id} for {USER}")
        return httpx.Response(404)


def doc_map(token_id="1001"):
    sm = site_map("https://shop.test", Feature.LOGIN, Feature.CHECKOUT)
    sm.endpoints.append(Endpoint(method="GET", path="/invoices/{id}", host="shop.test", api=True))
    return sm


def test_c3_6_flags_guessable_document_without_login(ctx_factory):
    out, _, _ = drive(ctx_factory, DocShop(needs_auth=False), doc_map(), "C3.6")
    assert [d.title for d in out] == ["Private document is reachable without login at /invoices/{id}"]
    assert out[0].severity.value == "high" and {"guessable_link", "missing_auth"} <= set(out[0].tags)


def test_c3_6_quiet_when_login_required(ctx_factory):
    out, _, rc = drive(ctx_factory, DocShop(needs_auth=True), doc_map(), "C3.6")
    assert out == [] and "required a login" in rc.notes["C3.6"][0]


def test_c3_6_long_token_is_lower_severity(ctx_factory):
    tok = "Jd93kfanvm38fhQ7zXpL2w"  # a long random-looking id: reachable-without-login is still a leak, but not guessable
    out, _, _ = drive(ctx_factory, DocShop(needs_auth=False, token_id=tok), doc_map(tok), "C3.6")
    assert len(out) == 1 and out[0].severity.value == "medium" and "guessable_link" not in out[0].tags


def test_c3_6_uses_an_address_recon_saw(ctx_factory):
    """B17: this path crashed on Juice Shop (a missing import), and no test went through it."""
    sm = doc_map()
    sm.endpoints[-1] = seen_invoice(logged_in=True)
    out, _, _ = drive(ctx_factory, DocShop(needs_auth=False, ids={}), sm, "C3.6")
    assert [d.title for d in out] == ["Private document is reachable without login at /invoices/{id}"]


@pytest.mark.parametrize(("address", "path"), [
    ("/download?invoice=1001", "/download"), ("/files/invoice-march.pdf", "/files/invoice-march.pdf"),
])  # fmt: skip
def test_c3_6_reads_ids_in_the_query_and_file_names(ctx_factory, address, path):
    sm = doc_map()
    sm.endpoints[-1] = seen_invoice(logged_in=True, path=path, examples=["https://shop.test" + address])

    def site(request):
        if request.url.path == path:
            return httpx.Response(200, text=f"INVOICE for {USER}")
        return DocShop(needs_auth=False, ids={})(request)

    assert len(drive(ctx_factory, site, sm, "C3.6")[0]) == (1 if "invoice" in path or "download" in path else 0)


@pytest.mark.parametrize("text", ["TERMS AND CONDITIONS", "INVOICE 1001 for bob@lab.test"])
def test_c3_6_open_document_that_does_not_name_the_account_is_for_a_person_to_check(ctx_factory, text):
    """A page behind the login can link to public files and to other people's: neither is reported as this account's."""
    sm = doc_map()
    sm.endpoints[-1] = seen_invoice(logged_in=True)

    def site(request):
        if request.url.path == "/invoices/1001":
            return httpx.Response(200, text=text)
        return DocShop(needs_auth=False, ids={})(request)

    out, _, rc = drive(ctx_factory, site, sm, "C3.6")
    assert out == [] and "check by hand" in rc.notes["C3.6"][0] and "bob@" not in str(rc.notes)


def test_c3_6_account_is_recognised_by_its_user_id_in_a_record(ctx_factory):
    sm = doc_map()
    sm.endpoints[-1] = seen_invoice(logged_in=True)
    for owner, found in ((7, 1), (8, 0)):
        def site(request, owner=owner):
            if request.url.path == "/invoices/1001":
                return httpx.Response(200, json={"id": 1001, "userId": owner, "total": 5})
            return DocShop(needs_auth=False, ids={"userId": 7})(request)

        assert len(drive(ctx_factory, site, sm, "C3.6")[0]) == found


def test_c3_6_address_from_a_script_was_never_opened_so_is_not_requested(ctx_factory):
    sm = doc_map()
    sm.endpoints[-1] = seen_invoice(logged_in=True, sources=["js"])
    shop = DocShop(needs_auth=False, ids={})
    drive(ctx_factory, shop, sm, "C3.6")
    assert "/invoices/1001" not in shop.asked


def seen_invoice(**kw):
    kw = {"host": "shop.test", "path": "/invoices/{id}", "sources": ["html"], **kw}
    kw.setdefault("examples", [f"https://{kw['host']}/invoices/1001"])
    return Endpoint(method="GET", api=True, **kw)


@pytest.mark.parametrize("ids", [{"bid": "1001"}, {"userId": "1001"}, {"id": "1001"}, {"orderId": "1001"}])
def test_c3_6_never_uses_an_id_of_another_kind(ctx_factory, ids):
    """Invoice 1001 exists and is open, but the account's 1001 is not an invoice: that one is somebody else's."""
    shop = DocShop(needs_auth=False, ids=ids)
    out, _, rc = drive(ctx_factory, shop, doc_map(), "C3.6")
    assert out == [] and "none was requested" in rc.notes["C3.6"][0]
    assert not [p for p in shop.asked if p.startswith("/invoices")]


def test_c3_6_picks_the_matching_id_among_others(ctx_factory):
    shop = DocShop(needs_auth=False, ids={"id": "7", "bid": "8", "userId": "9", "invoiceId": "1001"})
    out, _, _ = drive(ctx_factory, shop, doc_map(), "C3.6")
    assert [d.title for d in out] == ["Private document is reachable without login at /invoices/{id}"]
    assert {p for p in shop.asked if p.startswith("/invoices")} == {"/invoices/1001"}


@pytest.mark.parametrize("seen", [{"logged_in": False}, {"logged_in": True, "host": "files.shop.test"}])
def test_c3_6_leaves_addresses_that_may_be_somebody_elses(ctx_factory, seen):
    """Shown to visitors too, or an address on another host: nothing says that document is the account's."""
    sm = doc_map()
    sm.endpoints[-1] = seen_invoice(**seen)
    shop = DocShop(needs_auth=False, ids={})
    out, _, _ = drive(ctx_factory, shop, sm, "C3.6")
    assert out == [] and not [p for p in shop.asked if p.startswith("/invoices")]


# -- against the running lab ------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_mass_assignment_found(ctx_factory):
    """Juice Shop's /api/Users keeps a client-sent role, so a user can register as admin (C3.3)."""
    from datetime import UTC, datetime

    from seccheck.checks.base import ModuleRegistry
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope
    from seccheck.orchestrator import Orchestrator
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    env = load_env_file(LAB / ".env.lab")
    ctx = ctx_factory(load_scope(LAB / "scope.juiceshop.yaml"), resolver=None)
    # Recon can't tie the SPA's /api/Users XHR to the sign-up flow, so give the module that one fact.
    sm = SiteMap(target="http://127.0.0.1:3000", run_id="r", started_at=datetime.now(UTC), mode="http",
                 features={Feature.LOGIN.name: ["x"], Feature.REGISTRATION.name: ["x"]},
                 flows=[Flow(kind="registration", endpoints=["POST /api/Users"])])  # fmt: skip
    orch = Orchestrator(ctx, registry=ModuleRegistry([AccessControlModule()]), env=env, approver=APPROVE)
    res = run(orch.run(sm))
    c33 = [f for f in res.findings if f.check_id == "C3.3"]
    assert c33 and "mass_assignment" in c33[0].tags, res.outcome("C3.3").reason
