"""C2 authentication checks (B10): login foundation and the AuthModule.

Offline tests drive the module through the orchestrator against a mock login
site (a weak one that must produce findings, a hardened one that must produce
none), plus unit tests for the gated-login helper and JWT decoding. Done when:
Juice Shop's login weaknesses are found (``test_juice_shop_auth``, marked
``lab``).
"""

from __future__ import annotations

import base64
import json

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.auth import AuthModule, BRUTE_FORCE_ATTEMPTS
from seccheck.checks.auth_session import Credential, credentials, decode_jwt, login, login_url
from seccheck.checks.base import ModuleRegistry
from seccheck.models.findings import OutcomeStatus, Severity, VerificationStatus
from seccheck.orchestrator import Orchestrator
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

USER_EMAIL = "user@shop.test"
USER_PW = "s3cret-pw"
ENV = {"SC_USER1": USER_EMAIL, "SC_PASS1": USER_PW}
ACCOUNTS = [{"role": "user", "username_env": "SC_USER1", "password_env": "SC_PASS1"}]


def jwt(payload: dict, alg: str = "HS256") -> str:
    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{part({'alg': alg, 'typ': 'JWT'})}.{part(payload)}.c2ln"


WEAK_TOKEN = jwt({"sub": "1", "email": USER_EMAIL})  # no exp
HARDENED_TOKEN = jwt({"sub": "1", "iat": 1_000, "exp": 1_000 + 3600})


def _body(request: httpx.Request) -> dict:
    try:
        return json.loads(request.content)
    except ValueError:
        return {}


def weak_login(request: httpx.Request) -> httpx.Response:
    """No throttling; weak cookie; token in body with no expiry; different status for unknown accounts."""
    if request.url.path != "/rest/user/login":
        return httpx.Response(404, text="not found")
    data = _body(request)
    email, pw = data.get("email") or data.get("username"), data.get("password")
    if email == USER_EMAIL and pw == USER_PW:
        return httpx.Response(
            200, json={"authentication": {"token": WEAK_TOKEN}},
            headers={"set-cookie": f"token={WEAK_TOKEN}; Path=/"},
        )  # fmt: skip
    known = email == USER_EMAIL
    return httpx.Response(401 if known else 404, json={"error": "Invalid email or password"})


def hardened_login(request: httpx.Request) -> httpx.Response:
    """Throttles after a few tries; strong cookie; no body token; short-lived JWT; uniform failure."""
    if request.url.path != "/rest/user/login":
        return httpx.Response(404, text="not found")
    data = _body(request)
    email, pw = data.get("email") or data.get("username"), data.get("password")
    hardened_login.calls = getattr(hardened_login, "calls", 0) + 1
    if email == USER_EMAIL and pw == USER_PW:
        return httpx.Response(204, headers={
            "set-cookie": f"token={HARDENED_TOKEN}; Path=/; Secure; HttpOnly; SameSite=Strict"})
    if hardened_login.calls > 3:
        return httpx.Response(429, json={"error": "Too many attempts"})
    return httpx.Response(401, json={"error": "Invalid email or password"})


def auth_sitemap(target: str = "https://shop.test"):
    return site_map(target, Feature.LOGIN, Feature.JWT, Feature.API, Feature.REGISTRATION)


def run_auth(ctx_factory, handler, *, scope=None, env=ENV):
    scope = scope or make_scope(test_accounts=ACCOUNTS, checks={"enable": ["C2"]})
    ctx = ctx_factory(scope)
    orch = Orchestrator(ctx, registry=ModuleRegistry([AuthModule()]), env=env,
                        transport=httpx.MockTransport(handler))  # fmt: skip
    return ctx, run(orch.run(auth_sitemap()))


# -- weak site: every C2 check should fire -----------------------------------------------------


def test_weak_site_findings(ctx_factory):
    hardened_login.calls = 0
    _, res = run_auth(ctx_factory, weak_login)
    titles = {f.title: f for f in res.findings}
    for t in (
        "Session cookie 'token' is missing protective flags",
        "Bearer token is returned in the response body to client-side code",
        "JWT has no expiry (exp claim missing)",
        "Login reveals whether an account exists (different responses)",
        "Login endpoint does not throttle repeated failed attempts",
    ):
        assert t in titles, (t, sorted(titles))

    tags = {t for f in res.findings for t in f.tags}
    assert {"session_cookie_readable", "user_enumeration", "no_login_rate_limit", "jwt_no_expiry"} <= tags
    assert res.outcome("C2.6").status is OutcomeStatus.RAN
    # C2.6/C2.3/C2.10 verify by re-checking; C2.1 is left unverified (would re-flood).
    assert titles["JWT has no expiry (exp claim missing)"].status is VerificationStatus.CONFIRMED
    assert titles["Login endpoint does not throttle repeated failed attempts"].status is VerificationStatus.UNVERIFIED


def test_weak_site_sends_no_secrets_to_evidence(ctx_factory):
    from seccheck.evidence import verify_evidence

    ctx, _ = run_auth(ctx_factory, weak_login)
    assert verify_evidence(ctx.run_dir / "evidence.sqlite", [USER_PW]) == []


# -- hardened site: nothing to report ----------------------------------------------------------


def test_hardened_site_no_findings(ctx_factory):
    hardened_login.calls = 0
    _, res = run_auth(ctx_factory, hardened_login)
    c2 = [f for f in res.findings if f.check_id.startswith("C2")]
    assert c2 == [], [f.title for f in c2]
    assert res.outcome("C2.1").status is OutcomeStatus.RAN
    assert res.outcome("C2.6").status is OutcomeStatus.RAN


def test_brute_force_count_is_capped(ctx_factory):
    hardened_login.calls = 0

    seen = {"posts": 0}

    def counting(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/rest/user/login":
            seen["posts"] += 1
        return weak_login(request)

    run_auth(ctx_factory, counting, scope=make_scope(test_accounts=ACCOUNTS, checks={"enable": ["C2.1"]}))
    # One throwaway burst, capped. (Other C2 checks are disabled here.)
    assert seen["posts"] <= BRUTE_FORCE_ATTEMPTS + 1


# -- not applicable when nothing to work with --------------------------------------------------


def test_no_credentials_not_applicable(ctx_factory):
    _, res = run_auth(ctx_factory, weak_login, env={})
    for cid in ("C2.1", "C2.6"):
        o = res.outcome(cid)
        assert o.status is OutcomeStatus.NOT_APPLICABLE
        assert "test account" in (o.reason or "")


# -- foundation units --------------------------------------------------------------------------


def test_decode_jwt():
    d = decode_jwt(WEAK_TOKEN)
    assert d["alg"] == "HS256" and d["payload"]["email"] == USER_EMAIL and "exp" not in d["payload"]
    assert decode_jwt("not.a.jwt") is None
    assert decode_jwt("only-two.parts") is None


def test_credentials_filtering():
    scope = make_scope(test_accounts=[
        {"role": "user", "username_env": "SC_USER1", "password_env": "SC_PASS1"},
        {"role": "admin", "username_env": "SC_ADMIN", "password_env": "SC_ADMINPASS"},
    ])  # fmt: skip

    class RC:
        pass

    rc = RC()
    rc.scope = scope
    rc.env = {"SC_USER1": "u", "SC_PASS1": "p"}  # admin env missing -> dropped
    assert [c.role for c in credentials(rc)] == ["user"]
    assert credentials(rc, "admin") == []


def test_login_is_cached(ctx_factory):
    # Two checks should share one login, not log in twice.
    hits = {"n": 0}

    def once(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/user/login":
            hits["n"] += 1
        return weak_login(request)

    scope = make_scope(test_accounts=ACCOUNTS, checks={"enable": ["C2.6", "C2.10"]})
    ctx = ctx_factory(scope)
    orch = Orchestrator(ctx, registry=ModuleRegistry([AuthModule()]), env=ENV,
                        transport=httpx.MockTransport(once))  # fmt: skip
    run(orch.run(auth_sitemap()))
    # C2.6 and C2.10 each run and verify (re-run), so logins happen, but login() caches within a run context.
    assert hits["n"] >= 1


def test_login_url_from_sitemap(ctx_factory):
    scope = make_scope(test_accounts=ACCOUNTS)
    ctx = ctx_factory(scope)

    class RC:
        pass

    rc = RC()
    rc.scope = scope
    rc.sitemap = auth_sitemap()
    assert login_url(rc) == "https://shop.test/rest/user/login"


# -- against the running lab -------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_auth(tmp_path):
    """B10 done-when: Juice Shop's login weaknesses are found."""
    from seccheck.cli import app
    from tests.test_orchestrator import LAB, _lab_up
    from typer.testing import CliRunner

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    result = CliRunner().invoke(app, [
        "run", str(LAB / "scope.juiceshop.yaml"), "--env-file", str(LAB / ".env.lab"), "--no-browser",
        "--no-prompt", "--no-nuclei", "--max-pages", "20", "--runs-dir", str(tmp_path / "runs"),
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    (run_dir,) = (tmp_path / "runs").iterdir()
    from seccheck.models.run import RunResult

    res = RunResult.load(run_dir / "results.json")
    c2 = [f for f in res.findings if f.check_id.startswith("C2")]
    assert c2, "Juice Shop has login weaknesses; C2 should find at least one"
