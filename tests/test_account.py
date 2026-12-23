"""C2 account checks C2.4, C2.5, C2.11, C2.13 (B13a), against mock sites.

Each check must fire on a weak mock, stay quiet on a hardened one, send only
what it declared (gated), and leak no secret into evidence.
"""

from __future__ import annotations

import itertools
import json
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest

from seccheck.checks.account import ATTACKER_HOST, DEFAULT_LOGINS, OTP_ATTEMPTS, AccountModule
from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError
from seccheck.evidence import EvidenceStore, verify_evidence
from seccheck.lab.inbox import TestInbox
from seccheck.recon.sitemap import Endpoint, Flow, Form, FormField, SiteMap
from seccheck.safety import ActionIntent, ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

USER, PW = "alice@lab.test", "pw-Alice-77"
ENV = {"U1": USER, "P1": PW}
ACCOUNTS = [{"role": "user", "username_env": "U1", "password_env": "P1"}]
INBOX = {"api_url": "http://127.0.0.1:8025", "domain": "lab.test"}
APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))


def scope(**kw):
    return make_scope(test_accounts=ACCOUNTS, test_inbox=INBOX, **kw)


def drive(ctx_factory, site, sm, fn, *, approver=APPROVE, env=ENV, inbox=None, real_evidence=False):
    async def go():
        ctx = ctx_factory(scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(site)) as client:
            evidence = EvidenceStore.for_run(ctx, env) if real_evidence else SimpleNamespace(record_http=lambda *a, **k: "ev")
            scratch = {"inbox": inbox} if inbox is not None else {}
            rc = SimpleNamespace(scope=ctx.scope, env=env, sitemap=sm, http=client,
                                 gate=HarmGate(ctx, approver), evidence=evidence, scratch=scratch,
                                 notes={}, note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            try:
                return await fn(rc), ctx, rc
            finally:
                if real_evidence:
                    evidence.close()

    return run(go())


# -- C2.13 default / demo accounts -------------------------------------------------------------


class LoginShop:
    """JSON login. Authenticates any pair in ``accepts``. Records every attempt."""

    def __init__(self, accepts):
        self.accepts = set(accepts)
        self.attempts: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/rest/user/login":
            return httpx.Response(404)
        body = json.loads(request.content or b"{}")
        ident, pw = body.get("email") or body.get("username"), body.get("password")
        self.attempts.append((ident, pw))
        if (ident, pw) in self.accepts:
            return httpx.Response(200, json={"authentication": {"token": f"tok-{ident}"}})
        return httpx.Response(401, json={"error": "bad"})


def login_map():
    return site_map("https://shop.test", Feature.LOGIN)


def test_c2_13_finds_an_active_default_account(ctx_factory):
    shop = LoginShop({("admin", "password")})
    out, _, rc = drive(ctx_factory, shop, login_map(), lambda rc: AccountModule().run("C2.13", rc))
    assert [d.title for d in out] == ["A default/demo account is still active (a username login)"]
    assert out[0].severity.value == "high" and "default_credentials" in out[0].tags
    # the finding names the standard list as illustration, not which specific pair worked
    assert "standard pairs" in out[0].description and "audit log" in out[0].description


def test_c2_13_quiet_when_no_default_works(ctx_factory):
    shop = LoginShop({(USER, PW)})  # only the real account works
    out, _, rc = drive(ctx_factory, shop, login_map(), lambda rc: AccountModule().run("C2.13", rc))
    assert out == [] and "none of" in rc.notes["C2.13"][0]
    assert len(shop.attempts) <= len(DEFAULT_LOGINS) * 2 + 1  # capped, and all under one burst


def test_c2_13_skipped_when_not_approved(ctx_factory):
    shop = LoginShop({("admin", "admin")})
    out, _, _ = drive(ctx_factory, shop, login_map(), lambda rc: AccountModule().run("C2.13", rc), approver=NoApprover())
    assert out == [] and shop.attempts == []  # doubtful + no approval => nothing sent


def test_c2_13_tries_email_form_at_the_mail_domain(ctx_factory):
    shop = LoginShop({("admin@lab.test", "admin")})
    out, _, _ = drive(ctx_factory, shop, login_map(), lambda rc: AccountModule().run("C2.13", rc))
    assert [d.title for d in out] == ["A default/demo account is still active (an email login)"]


# -- C2.11 change without re-auth --------------------------------------------------------------


class ChangePwShop:
    """Login for the test account, plus a password-change endpoint. ``require_current`` toggles the flaw."""

    def __init__(self, *, require_current: bool, method: str = "GET", path: str = "/rest/user/change-password"):
        self.require_current, self.method, self.path = require_current, method, path
        self.changes: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/rest/user/login":
            body = json.loads(request.content or b"{}")
            if body.get("email") == USER and body.get("password") == PW:
                return httpx.Response(200, json={"authentication": {"token": "sess-tok"}})
            return httpx.Response(401)
        if p == self.path and request.headers.get("authorization") == "Bearer sess-tok":
            params = dict(request.url.params) if self.method == "GET" else {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.changes.append(params)
            if self.require_current and not params.get("current"):
                return httpx.Response(401, json={"error": "current password required"})
            return httpx.Response(200, json={"status": "success"})
        return httpx.Response(404)


def change_map(method="GET", path="/rest/user/change-password"):
    sm = site_map("https://shop.test", Feature.LOGIN)
    sm.endpoints.append(Endpoint(method=method, path=path, host="shop.test", api=True))
    return sm


def test_c2_11_flags_change_without_current_password(ctx_factory):
    shop = ChangePwShop(require_current=False)
    out, _, _ = drive(ctx_factory, shop, change_map(), lambda rc: AccountModule().run("C2.11", rc))
    assert [d.title for d in out] == ["Password can be changed without confirming the current one"]
    assert "change_without_reauth" in out[0].tags
    # the "change" set the password to its current value: nothing really changed
    assert all(c.get("new") == PW for c in shop.changes) and shop.changes


def test_c2_11_quiet_when_current_password_required(ctx_factory):
    shop = ChangePwShop(require_current=True)
    out, _, rc = drive(ctx_factory, shop, change_map(), lambda rc: AccountModule().run("C2.11", rc))
    assert out == [] and "require re-authentication" in rc.notes["C2.11"][0]


def test_c2_11_handles_a_post_endpoint(ctx_factory):
    shop = ChangePwShop(require_current=False, method="POST")
    out, _, _ = drive(ctx_factory, shop, change_map(method="POST"), lambda rc: AccountModule().run("C2.11", rc))
    assert len(out) == 1 and shop.changes


def test_c2_11_not_applicable_without_a_change_endpoint(ctx_factory):
    from seccheck.checks.base import NotApplicableError

    with pytest.raises(NotApplicableError, match="change"):
        drive(ctx_factory, ChangePwShop(require_current=False), login_map(), lambda rc: AccountModule().run("C2.11", rc))


# -- C2.4 password reset ----------------------------------------------------------------------


class ResetShop:
    """POST /session/reset 'emails' a reset link. Flaws are configurable."""

    def __init__(self, *, token="a" * 32, reuse=False, host_from_header=False, numeric=False):
        self.token, self.reuse, self.host_from_header, self.numeric = token, reuse, host_from_header, numeric
        self.messages: list[dict] = []
        self.n = itertools.count(1)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/session/reset":
            return httpx.Response(404)
        email = json.loads(request.content or b"{}").get("email", "")
        tok = self.token if self.reuse else (f"{next(self.n):04d}" if self.numeric else f"{self.token}{next(self.n)}")
        host = request.headers.get("host") if self.host_from_header else "shop.test"
        link = f"https://{host}/reset?token={tok}"
        self.messages.append({
            "ID": str(len(self.messages) + 1), "From": {"Address": "shop@lab.test"},
            "To": [{"Address": email}], "Subject": "Reset your password", "Created": "2026-12-20T10:00:00Z",
            "_body": f"Hello, click to reset: {link}",
        })  # fmt: skip
        return httpx.Response(200, json={"status": "sent"})


def reset_inbox(shop: ResetShop) -> TestInbox:
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/search":
            to = request.url.params["query"].removeprefix("to:")
            return httpx.Response(200, json={"messages": [m for m in shop.messages if any(t["Address"] == to for t in m["To"])]})
        if path.startswith("/api/v1/message/"):
            mid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"Text": next(m["_body"] for m in shop.messages if m["ID"] == mid)})
        return httpx.Response(404)

    return TestInbox(transport=httpx.MockTransport(handle))


def reset_map():
    sm = site_map("https://shop.test", Feature.LOGIN, Feature.PASSWORD_RESET)
    sm.flows.append(Flow(kind="password_reset", endpoints=["POST /session/reset"]))
    return sm


def run_reset(ctx_factory, shop, **kw):
    inbox = reset_inbox(shop)
    return drive(ctx_factory, shop, reset_map(), lambda rc: AccountModule().run("C2.4", rc), inbox=inbox, **kw)


def test_c2_4_strong_token_no_finding(ctx_factory):
    out, _, rc = run_reset(ctx_factory, ResetShop(token="Z9x" * 12))
    assert out == [] and "long and random" in rc.notes["C2.4"][0]


def test_c2_4_flags_reused_token(ctx_factory):
    out, _, _ = run_reset(ctx_factory, ResetShop(reuse=True))
    assert any("same every time" in d.title for d in out)


def test_c2_4_flags_weak_numeric_token(ctx_factory):
    out, _, _ = run_reset(ctx_factory, ResetShop(numeric=True))
    assert any(d.title == "Password-reset token is weak" for d in out)


def test_c2_4_flags_host_header_poisoning(ctx_factory):
    shop = ResetShop(host_from_header=True)
    out, _, _ = run_reset(ctx_factory, shop)
    titles = [d.title for d in out]
    assert "Password-reset link is built from the Host header (host-header poisoning)" in titles
    # the reset link really was built from the forged Host the check sent
    assert any(ATTACKER_HOST in m["_body"] for m in shop.messages)


def test_c2_4_only_sends_reset_requests(ctx_factory):
    shop = ResetShop(numeric=True)
    _, ctx, _ = run_reset(ctx_factory, shop)
    writes = [e for e in ctx.audit.events(ctx.run_id, "request") if e["method"] != "GET"]
    assert writes and all("/session/reset" in e["target"] for e in writes)  # never completes the reset


# -- C2.5 2FA / OTP ---------------------------------------------------------------------------


class OtpShop:
    def __init__(self, *, throttle_after=None, leak=False):
        self.throttle_after, self.leak = throttle_after, leak
        self.tries = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/rest/2fa/verify":
            return httpx.Response(404)
        self.tries += 1
        if self.throttle_after is not None and self.tries > self.throttle_after:
            return httpx.Response(429, json={"error": "too many"})
        body = {"error": "invalid code"}
        if self.leak:
            body["otp"] = "428913"  # the real code, leaked back to the client
        return httpx.Response(401, json=body)


def otp_map():
    sm = site_map("https://shop.test", Feature.LOGIN, Feature.OTP)
    sm.flows.append(Flow(kind="otp", endpoints=["POST /rest/2fa/verify"]))
    return sm


def test_c2_5_flags_no_rate_limit(ctx_factory):
    shop = OtpShop()
    out, _, _ = drive(ctx_factory, shop, otp_map(), lambda rc: AccountModule().run("C2.5", rc))
    assert any("guessed without limit" in d.title for d in out)
    assert shop.tries == OTP_ATTEMPTS


def test_c2_5_flags_code_in_response(ctx_factory):
    out, _, _ = drive(ctx_factory, shop := OtpShop(leak=True), otp_map(), lambda rc: AccountModule().run("C2.5", rc))
    assert any("returned in the server's response" in d.title for d in out)


def test_c2_5_quiet_when_throttled(ctx_factory):
    shop = OtpShop(throttle_after=3)
    out, _, rc = drive(ctx_factory, shop, otp_map(), lambda rc: AccountModule().run("C2.5", rc))
    assert not any("guessed without limit" in d.title for d in out)
    assert "began refusing" in rc.notes["C2.5"][0]


# -- secrets never reach evidence -------------------------------------------------------------


def test_no_secrets_in_evidence(ctx_factory):
    shop = ChangePwShop(require_current=False)
    _, ctx, _ = drive(ctx_factory, shop, change_map(), lambda rc: AccountModule().run("C2.11", rc), real_evidence=True)
    assert verify_evidence(ctx.run_dir / "evidence.sqlite", [PW]) == []


# -- against the running lab ------------------------------------------------------------------


@pytest.mark.lab
def test_dvwa_default_account_found(ctx_factory):
    """DVWA ships with admin/password, a classic default; C2.13 should find it."""
    from seccheck.checks.base import ModuleRegistry
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope
    from seccheck.orchestrator import Orchestrator
    from seccheck.recon import ReconLimits
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    env = load_env_file(LAB / ".env.lab")
    ctx = ctx_factory(load_scope(LAB / "scope.dvwa.yaml"), resolver=None)
    orch = Orchestrator(ctx, registry=ModuleRegistry([AccountModule()]), env=env, approver=APPROVE)
    res = run(orch.run(browser=False, login=False, limits=ReconLimits(max_pages=8)))
    c213 = [f for f in res.findings if f.check_id == "C2.13"]
    assert c213 and any("default_credentials" in f.tags for f in c213), [f.title for f in res.findings]
    assert verify_evidence(ctx.run_dir / "evidence.sqlite", [env["SC_DVWA_ADMINPASS"]]) == []


def otp_run(ctx_factory, answer, endpoints=("POST /rest/2fa/verify",)):
    asked = []

    def site(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        return answer(request)

    sm = site_map("https://shop.test", Feature.LOGIN, Feature.OTP)
    sm.flows.append(Flow(kind="otp", endpoints=list(endpoints)))
    out, _, rc = drive(ctx_factory, site, sm, lambda rc: AccountModule().run("C2.5", rc))
    return out, " ".join(rc.notes.get("C2.5", [])), asked


def test_c2_5_not_logged_in_is_not_a_wrong_code(ctx_factory):
    out, notes, _ = otp_run(ctx_factory, lambda r: httpx.Response(401, json={"error": "No Authorization header was found"}))
    assert out == [] and "not assessed" in notes


@pytest.mark.parametrize("headers", [{"X-RateLimit-Limit": "100"}, {"RateLimit": "limit=20, remaining=19, reset=60"},
                                     {"RateLimit-Policy": '"login";q=50;w=60'}])  # fmt: skip
def test_c2_5_announced_limit_counts(ctx_factory, headers):
    out, notes, _ = otp_run(ctx_factory, lambda r: httpx.Response(401, json={"error": "invalid code"}, headers=headers))
    assert out == [] and "announces a limit" in notes


def test_c2_5_a_very_high_limit_does_not_count(ctx_factory):
    out, _, _ = otp_run(ctx_factory, lambda r: httpx.Response(401, json={"error": "invalid code"}, headers={"X-RateLimit-Limit": "50000"}))
    assert [d.title for d in out] == ["One-time codes can be guessed without limit"]


def test_c2_5_uses_the_endpoint_that_checks_codes(ctx_factory):
    def wrong(_):
        return httpx.Response(400, json={"error": "The code is incorrect"})

    out, _, asked = otp_run(ctx_factory, wrong, ("POST /account/otp/disable", "POST /account/otp/send", "POST /account/otp/verify"))
    assert len(out) == 1 and set(asked) == {"/account/otp/verify"}
    with pytest.raises(NotApplicableError):
        otp_run(ctx_factory, wrong, ("POST /rest/2fa/disable", "POST /rest/2fa/setup"))
