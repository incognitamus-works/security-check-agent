"""C2.7, C2.9, C2.12, C2.14 (B17c part 1) against a small shop with accounts, in weak and hardened versions."""

from __future__ import annotations

import base64
import hashlib
import json
from urllib.parse import parse_qs

import httpx
import pytest

from seccheck.checks import signup
from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError, RunContext
from seccheck.checks.new_accounts import NewAccountModule
from seccheck.evidence import EvidenceStore, verify_evidence
from seccheck.lab.inbox import TestInbox
from seccheck.models.findings import Finding
from seccheck.recon.sitemap import Endpoint, Flow, Form, FormField
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

USER, PW = "alice@lab.test", "pw-Alice-77"
ENV = {"U1": USER, "P1": PW}
ACCOUNTS = [{"role": "user", "username_env": "U1", "password_env": "P1"}]
INBOX = {"api_url": "http://127.0.0.1:8025", "domain": "lab.test"}
BASE = "https://shop.test"


def approver():
    return CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))


class Shop:
    """JSON sign-up, login, profile, password change and reset. Every flaw is an option."""

    def __init__(self, *, min_length=0, blocklist=(), limit=None, confirm=False, revoke=False, leak=None, mail=None,
                 change="POST", refuse_all=False):  # fmt: skip
        self.min_length, self.blocklist, self.limit, self.confirm = min_length, set(blocklist), limit, confirm
        self.revoke, self.leak, self.mail, self.change, self.refuse_all = revoke, leak, mail, change, refuse_all
        self.users = {USER: PW}
        self.sessions: dict[str, str] = {}
        self.logins = 0
        self.signups: list[str] = []
        self.changed: list[str] = []
        self.messages: list[dict] = []

    def send(self, to: str, body: str) -> None:
        self.messages.append({"ID": str(len(self.messages) + 1), "From": {"Address": "shop@lab.test"}, "To": [{"Address": to}],
                              "Subject": "Hello", "Created": "2026-12-25T10:00:00Z", "_body": body})  # fmt: skip

    def _token(self, email: str) -> str:
        self.logins += 1
        if self.leak == "jwt-md5":
            part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
            digest = hashlib.md5(self.users[email].encode()).hexdigest()
            return f"{part({'alg': 'RS256'})}.{part({'data': {'email': email, 'password': digest}, 'n': self.logins})}.sig"
        return f"tok-{self.logins}-{len(email)}"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        body = json.loads(request.content or b"{}") if "json" in request.headers.get("content-type", "") else {}
        who = self.sessions.get(request.headers.get("authorization", "").removeprefix("Bearer "))
        if path == "/api/register" and method == "POST":
            email, pw = body["email"], body["password"]
            self.signups.append(pw)
            if self.limit is not None and len(self.signups) > self.limit:
                return httpx.Response(429, json={"error": "slow down"})
            if self.refuse_all or len(pw) < self.min_length or pw in self.blocklist:
                return httpx.Response(400, json={"error": "password too weak"})
            self.users[email] = pw
            if self.mail == "signup":
                self.send(email, f"Welcome! Your password is {pw}")
            return httpx.Response(201, json={"id": len(self.users), "email": email})
        if path == "/rest/user/login" and method == "POST":
            email = body.get("email", "")
            if self.users.get(email) != body.get("password") or (self.confirm and email != USER):
                return httpx.Response(401, json={"error": "no"})
            tok = self._token(email)
            self.sessions[tok] = email
            extra = {"echo": body} if self.leak == "echo" else {}
            return httpx.Response(200, json={"token": tok, **extra})
        if path == "/api/me":
            if not who:
                return httpx.Response(401, json={"error": "log in"})
            extra = {"password": self.users[who]} if self.leak == "plain" else {}
            return httpx.Response(200, json={"email": who, "name": "A customer with a long enough name", **extra})
        if path == "/api/change-password" and method == self.change and who:
            args = dict(request.url.params) if method == "GET" else body
            if args.get("current") != self.users[who]:
                return httpx.Response(401, json={"error": "current password is wrong"})
            self.users[who] = args["new"]
            self.changed.append(who)
            if self.revoke:
                self.sessions = {t: e for t, e in self.sessions.items() if e != who}
            return httpx.Response(200, json={"ok": True})
        if path == "/api/reset" and method == "POST":
            email = body.get("email", "")
            self.send(email, f"Your password: {self.users.get(email)}" if self.mail == "reset" else "Click https://shop.test/r?token=" + "x" * 40)
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404, text="nothing here")

    def inbox(self) -> TestInbox:
        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/v1/search":
                to = request.url.params["query"].removeprefix("to:")
                return httpx.Response(200, json={"messages": [m for m in self.messages if m["To"][0]["Address"] == to]})
            mid = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"Text": next(m["_body"] for m in self.messages if m["ID"] == mid)})

        return TestInbox(transport=httpx.MockTransport(handle))


def shop_map(change="POST", *, signup_seen=True, reset=True):
    sm = site_map(BASE, Feature.LOGIN, Feature.REGISTRATION, Feature.PASSWORD_RESET)
    ep = lambda m, p: Endpoint(method=m, path=p, host="shop.test", api=True)  # noqa: E731
    sm.endpoints += [ep("GET", "/api/me")]
    if change:
        sm.endpoints.append(ep(change, "/api/change-password"))
    if signup_seen:
        sm.endpoints.append(ep("POST", "/api/register"))
        sm.flows.append(Flow(kind="registration", endpoints=["POST /api/register"]))
    if reset:
        sm.flows.append(Flow(kind="password_reset", endpoints=["POST /api/reset"]))
    return sm


def drive(ctx_factory, shop, *checks, sm=None, approve=None, env=ENV, **scope_kw):
    """Run the checks in order in one run. Returns (drafts per check, rc, ctx)."""

    async def go():
        ctx = ctx_factory(make_scope(test_accounts=ACCOUNTS, test_inbox=INBOX, **scope_kw))
        async with make_http_client(ctx, inner=httpx.MockTransport(shop)) as client:
            evidence = EvidenceStore.for_run(ctx, env)
            gate = HarmGate(ctx, approve or approver())
            rc = RunContext(ctx, env, sm or shop_map(), client, gate, evidence, scratch={"inbox": shop.inbox()})
            out = {}
            try:
                for c in checks:
                    out[c] = await NewAccountModule().run(c, rc)
                    for d in out[c]:
                        f = Finding(id="F1", check_id=c, title=d.title, severity=d.severity, description=d.description,
                                    business_impact="b", recommendation="r", url=d.url, found_at="2026-12-25T00:00:00Z")  # fmt: skip
                        before = len(shop.signups)
                        rc.scratch[f"verified:{d.title}"] = await NewAccountModule().verify(c, f, rc)
                        assert len(shop.signups) == before  # verifying never signs anybody up
            finally:
                evidence.close()
            return out, rc, ctx

    return run(go())


def titles(drafts):
    return [d.title for d in drafts]


def notes(rc, check):
    return " ".join(rc.notes.get(check, []))


# -- C2.7 ------------------------------------------------------------------------------------------


def test_c2_7_trivial_password_accepted(ctx_factory):
    out, rc, _ = drive(ctx_factory, shop := Shop(), "C2.7")
    assert titles(out["C2.7"]) == ["Sign-up accepts a trivial password"]
    assert len(shop.signups) == 2 and shop.signups[1] == "123456"  # a strong one first; stops at the first weak one
    assert rc.scratch["verified:Sign-up accepts a trivial password"].reproduced


def test_c2_7_length_only(ctx_factory):
    out, _, _ = drive(ctx_factory, Shop(min_length=8), "C2.7")
    assert titles(out["C2.7"]) == ["Sign-up accepts very common passwords"] and out["C2.7"][0].severity.value == "low"


def test_c2_7_good_policy(ctx_factory):
    out, rc, _ = drive(ctx_factory, Shop(min_length=8, blocklist={"password123"}), "C2.7")
    assert out["C2.7"] == [] and "were refused" in notes(rc, "C2.7") and "C2.7" not in rc.unjudged


def test_c2_7_a_sign_up_that_never_works_is_not_a_good_policy(ctx_factory):
    out, rc, _ = drive(ctx_factory, shop := Shop(refuse_all=True), "C2.7")
    assert out["C2.7"] == [] and "C2.7" in rc.unjudged and len(shop.signups) == 1


def test_c2_7_needs_approval_and_a_sign_up(ctx_factory):
    out, _, _ = drive(ctx_factory, shop := Shop(), "C2.7", approve=NoApprover())
    assert out["C2.7"] == [] and shop.signups == []
    with pytest.raises(NotApplicableError, match="no sign-up"):
        drive(ctx_factory, Shop(), "C2.7", sm=shop_map(signup_seen=False))


# -- C2.9 ------------------------------------------------------------------------------------------


def test_c2_9_no_limit_and_no_confirmation(ctx_factory):
    out, rc, _ = drive(ctx_factory, shop := Shop(), "C2.9")
    assert titles(out["C2.9"]) == ["Many accounts can be created in a row without a limit or challenge",
                                   "A new account works without confirming the email address"]  # fmt: skip
    assert len(shop.signups) == 5
    assert all(rc.scratch[f"verified:{t}"].reproduced for t in titles(out["C2.9"]))


def test_c2_9_limited_and_confirmed(ctx_factory):
    out, rc, _ = drive(ctx_factory, shop := Shop(limit=3, confirm=True), "C2.9")
    assert out["C2.9"] == [] and len(shop.signups) == 4  # stops at the first refusal
    assert "began refusing" in notes(rc, "C2.9") and "could not log in before" in notes(rc, "C2.9")


def test_all_checks_together_stay_under_the_production_cap(ctx_factory):
    shop = Shop()
    out, rc, _ = drive(ctx_factory, shop, "C2.9", "C2.7", "C2.12", "C2.14", environment="production")
    assert len(shop.signups) == 3 == signup.state(rc).sent
    assert "Many accounts" not in " ".join(titles(out["C2.9"]))  # two are too few to say so
    assert titles(out["C2.7"]) == ["Sign-up accepts a trivial password"]  # one was left for it


def test_a_decline_is_not_asked_again_by_the_next_check(ctx_factory):
    asked = CallbackApprover(lambda r: ApprovalAnswer(False, "tester"))
    _, rc, _ = drive(ctx_factory, shop := Shop(), "C2.12", "C2.14", approve=asked)
    assert shop.signups == [] and len(asked.asked) == 1 and "C2.12" in rc.unjudged


# -- C2.12 -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_c2_12_old_session_survives(ctx_factory, method):
    out, rc, ctx = drive(ctx_factory, shop := Shop(change=method), "C2.12", sm=shop_map(method))
    assert titles(out["C2.12"]) == ["Old sessions keep working after a password change"]
    assert rc.scratch["verified:Old sessions keep working after a password change"].reproduced
    assert shop.changed and USER not in shop.changed and shop.users[USER] == PW  # never the owner's account
    secrets = [*shop.users.values(), *shop.signups]
    assert verify_evidence(ctx.run_dir / "evidence.sqlite", secrets) == []
    log = json.dumps(ctx.audit.events(ctx.run_id))
    assert not [s for s in secrets if s in log]  # also not when the form is sent with GET


def test_c2_12_sessions_are_ended(ctx_factory):
    out, rc, _ = drive(ctx_factory, shop := Shop(revoke=True), "C2.12")
    assert out["C2.12"] == [] and shop.changed and "no longer worked" in notes(rc, "C2.12")


def test_c2_12_never_uses_the_configured_account(ctx_factory):
    with pytest.raises(NotApplicableError, match="throwaway"):
        drive(ctx_factory, Shop(), "C2.12", sm=shop_map(signup_seen=False))
    _, rc, _ = drive(ctx_factory, shop := Shop(refuse_all=True), "C2.12")
    assert shop.changed == [] and "C2.12" in rc.unjudged


def test_c2_12_html_form(ctx_factory):
    """A classic change form with a CSRF token and three password fields."""
    shop = Shop()

    def site(request: httpx.Request) -> httpx.Response:
        who = shop.sessions.get(request.headers.get("authorization", "").removeprefix("Bearer "))
        if request.url.path == "/account/password" and request.method == "GET":
            return httpx.Response(200, html='<form method="post" action="/account/change-password"><input type="hidden" name="_t" value="T1">'
                '<input type="password" name="old_pw"><input type="password" name="pw1"><input type="password" name="pw2"></form>')  # fmt: skip
        if request.url.path == "/account/change-password" and who:
            sent = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            if sent.get("_t") != "T1" or sent["old_pw"] != shop.users[who] or sent["pw1"] != sent["pw2"]:
                return httpx.Response(400)
            shop.users[who] = sent["pw1"]
            shop.changed.append(who)
            return httpx.Response(200, html="ok")
        return shop(request)

    site.signups, site.inbox = shop.signups, shop.inbox
    sm = shop_map(change=None)
    pw = lambda n: FormField(name=n, type="password")  # noqa: E731
    sm.forms.append(Form(page=BASE + "/account/password", action=BASE + "/account/change-password", method="POST",
                         kinds=["password_change"], fields=[pw("old_pw"), pw("pw1"), pw("pw2")]))  # fmt: skip
    out, _, _ = drive(ctx_factory, site, "C2.12", sm=sm)
    assert shop.changed and titles(out["C2.12"]) == ["Old sessions keep working after a password change"]


# -- C2.14 -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(("kw", "title", "severity"), [
    ({"leak": "jwt-md5"}, "An unsalted password hash is sent to the browser", "high"),
    ({"leak": "plain"}, "The site can read stored passwords", "high"),
    ({"leak": "echo"}, "The login answer repeats the password", "low"),
    ({"mail": "reset"}, "Password reset emails the existing password", "high"),
    ({"mail": "signup"}, "The site emails passwords", "medium"),
])  # fmt: skip
def test_c2_14_signs_of_bad_storage(ctx_factory, kw, title, severity):
    out, rc, ctx = drive(ctx_factory, shop := Shop(**kw), "C2.14")
    assert titles(out["C2.14"]) == [title] and out["C2.14"][0].severity.value == severity
    assert rc.scratch[f"verified:{title}"].reproduced
    secrets = [p for p in shop.users.values()]
    assert not [s for s in secrets if s in repr(out)]
    assert verify_evidence(ctx.run_dir / "evidence.sqlite", secrets) == []


def test_c2_14_nothing_to_see(ctx_factory):
    out, rc, _ = drive(ctx_factory, Shop(), "C2.14")
    assert out["C2.14"] == [] and "can't be seen from outside" in notes(rc, "C2.14")


def test_c2_14_an_ordinary_word_as_password_proves_nothing(ctx_factory):
    """DVWA's admin password is the word "password", which is on every login page."""
    shop = Shop(leak="plain")
    shop.users[USER] = "password"
    out, rc, _ = drive(ctx_factory, shop, "C2.14", sm=shop_map(signup_seen=False), env={"U1": USER, "P1": "password"})
    assert out["C2.14"] == [] and "ordinary word" in notes(rc, "C2.14") and "C2.14" in rc.unjudged
