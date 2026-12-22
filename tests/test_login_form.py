"""Classic form + CSRF logins for the checks' own HTTP login (B13a).

``FormSite`` behaves like DVWA: a session cookie for every visitor, a one-time
CSRF token in the form, a submit button whose name must be sent, HTTP 200 for a
failed login. Done when: the C2 checks log in to it, and to DVWA itself.
"""

from __future__ import annotations

import itertools
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.auth import BRUTE_FORCE_ATTEMPTS, AuthModule
from seccheck.checks.auth_session import Credential, attempt_login, identity_headers, isolated_jar, login
from seccheck.checks.base import ModuleRegistry
from seccheck.checks.login_form import find_login_form, form_page
from seccheck.evidence import verify_evidence
from seccheck.models.findings import OutcomeStatus
from seccheck.orchestrator import Orchestrator
from seccheck.recon import run_recon
from seccheck.recon.sitemap import Form, FormField
from seccheck.safety import HarmGate
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import LAB, _lab_up, run, site_map

USERS = {"gordon": "pw-Gordon-11", "pablo": "pw-Pablo-22"}
ENV = {"U1": "gordon", "P1": USERS["gordon"], "U2": "pablo", "P2": USERS["pablo"]}
ACCOUNTS = [
    {"role": "user", "username_env": "U1", "password_env": "P1"},
    {"role": "user", "username_env": "U2", "password_env": "P2"},
]
GORDON, PABLO = (Credential("user", u, p) for u, p in USERS.items())


class FormSite:
    def __init__(self, *, action="/login.php", landing="menu", lock_after=None, page_429_after=None, redirect=302):
        self.action, self.landing, self.redirect = action, landing, redirect
        self.lock_after, self.page_429_after = lock_after, page_429_after
        self.n = itertools.count(1)
        self.sessions: dict[str, dict] = {}
        self.posts: list[tuple[str, dict[str, str]]] = []
        self.failures = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        cookies = dict(c.strip().split("=", 1) for c in request.headers.get("cookie", "").split(";") if "=" in c)
        sid, headers = cookies.get("PHPSESSID", ""), {"content-type": "text/html"}
        if sid not in self.sessions:  # like PHP: every visitor gets a session
            sid = f"sess-{next(self.n):04d}"
            self.sessions[sid] = {}
            headers["set-cookie"] = f"PHPSESSID={sid}; Path=/"
        sess, path = self.sessions[sid], request.url.path

        def page(text: str, status: int = 200) -> httpx.Response:
            return httpx.Response(status, headers=headers, text=text)

        def go(where: str, status: int = 302) -> httpx.Response:
            return httpx.Response(status, headers={**headers, "location": where})

        if request.method == "POST":
            data = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.posts.append((path, data))
            if path != "/login.php":
                return page("no", 404)
            if data.get("Login") != "Login" or data.get("user_token") != sess.pop("csrf", None):
                sess["msg"] = "CSRF token is incorrect"
                return go("/login.php")
            if USERS.get(data.get("username", "")) == data.get("password"):
                sess["user"] = data["username"]
                return go("/index.php", self.redirect)
            self.failures += 1
            locked = self.lock_after is not None and self.failures > self.lock_after
            sess["msg"] = "Too many failed logins, try again in 15 minutes" if locked else "Login failed"
            return go("/login.php")
        if path == "/login.php":
            if self.page_429_after is not None and self.failures >= self.page_429_after:
                return page("slow down", 429)
            if "user" in sess and self.landing == "bare":
                return page("already logged in")
            sess["csrf"] = f"csrf-{next(self.n):04d}"
            return page(f"""{sess.pop('msg', '')}<form action="{self.action}" method="post">
                <input type="text" name="username"><input type="password" name="password">
                <input type="submit" value="Login" name="Login"></fieldset>
                <input type='hidden' name='user_token' value='{sess["csrf"]}'></form>""")
        if "user" not in sess:
            return go("/login.php")
        if path == "/index.php":
            if self.landing == "otp":
                return page('<form action="/otp" method="post"><input name="otp_code"></form><a href="/logout.php">Log out</a>')
            return page("Welcome" + (' <a href="/logout.php">Logout</a>' if self.landing != "bare" else ""))
        return page(f"hello {sess['user']}")


def form_map(target="https://shop.test"):
    sm = site_map(target, Feature.LOGIN)
    fields = [FormField(name="username", type="text"), FormField(name="password", type="password")]
    sm.forms.append(Form(page=f"{target}/login.php", action=f"{target}/login.php", method="POST", fields=fields, kinds=["login"]))
    return sm


def with_rc(ctx_factory, site, fn):
    async def go():
        ctx = ctx_factory(make_scope(test_accounts=ACCOUNTS))
        evidence = SimpleNamespace(record_http=lambda *a, **k: "ev")
        async with make_http_client(ctx, inner=httpx.MockTransport(site)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env=ENV, sitemap=form_map(), http=client, gate=HarmGate(ctx),
                                 evidence=evidence, scratch={})  # fmt: skip
            return await fn(rc)

    return run(go())


def run_c2(ctx_factory, site, *checks):
    ctx = ctx_factory(make_scope(test_accounts=ACCOUNTS, checks={"enable": list(checks)}))
    orch = Orchestrator(ctx, registry=ModuleRegistry([AuthModule()]), env=ENV, transport=httpx.MockTransport(site))
    return ctx, run(orch.run(form_map()))


# -- reading the form --------------------------------------------------------------------------


def test_sends_what_a_browser_would():
    form = find_login_form("""<form method="post" action="?step=1"><input type=hidden name=t value="a&amp;b">
        <input name="user"><input type=password name=pw><input type=checkbox name=remember>
        <input type=checkbox name=tos checked><input name=off value=1 disabled>
        <select name=lang><option value=en>E<option value=de selected>D</select>
        <button name=go value=1>Go</button><button name=forgot value=1>Forgot</button></form>""", "https://x.test/in")
    assert form.action == "https://x.test/in?step=1"
    assert parse_qs(form.body("me@x", "p&w=1")) == {
        "t": ["a&b"], "user": ["me@x"], "pw": ["p&w=1"], "tos": ["on"], "lang": ["de"], "go": ["1"]}  # fmt: skip
    assert form.headers()["Origin"] == "https://x.test" and form.headers()["Referer"] == "https://x.test/in"


@pytest.mark.parametrize("html", [
    '<form><input name=u><input type=password name=p></form>',  # GET: would put the password in the URL
    '<form method=post><input name=u><input type=password name=p><input type=password name=p2></form>',  # sign-up
    '<form method=post><input type=password name=p></form>',  # no username
    '<input name=u><input type=password name=p>',  # no form: a JavaScript app
])  # fmt: skip
def test_forms_that_are_not_used(html):
    assert find_login_form(html, "https://x.test/") is None


def test_json_sites_have_no_form_page():
    assert form_page(site_map("https://shop.test", Feature.LOGIN)) is None


# -- logging in --------------------------------------------------------------------------------


@pytest.mark.parametrize("landing", ["menu", "bare"])
def test_logs_in_with_csrf_token(ctx_factory, landing):
    site = FormSite(landing=landing)
    s = with_rc(ctx_factory, site, lambda rc: login(rc, GORDON))
    assert s.authenticated and s.confirmed, s.detail
    assert len(site.posts) == 1
    assert [c["name"] for c in s.set_cookies] == ["PHPSESSID"]  # set on the login page, before the login itself


@pytest.mark.parametrize("site, cred, why", [
    (FormSite(), Credential("user", "gordon", "wrong"), "still shows its login form"),
    (FormSite(landing="otp"), GORDON, "second factor"),
    (FormSite(action="/account/delete"), GORDON, "destructive"),
    (FormSite(action="https://evil.example/login.php"), GORDON, "out of scope"),
    (FormSite(redirect=307), GORDON, "no permit"),
    (FormSite(page_429_after=0), GORDON, "HTTP 429"),
], ids=["wrong-password", "2fa", "destructive", "off-scope", "307", "page-refused"])  # fmt: skip
def test_not_logged_in(ctx_factory, site, cred, why):
    s = with_rc(ctx_factory, site, lambda rc: attempt_login(rc, "C2.6", cred))
    assert not s.ok and not s.authenticated and why in s.detail, s.detail
    assert len(site.posts) == (0 if why in ("destructive", "out of scope", "HTTP 429") else 1)


def test_two_accounts_stay_apart(ctx_factory):
    async def go(rc):
        out = []
        with isolated_jar(rc):
            sessions = [await login(rc, c) for c in (GORDON, PABLO)]
            for s in (*sessions, None):
                out.append((await rc.http.get("https://shop.test/me", headers=identity_headers(rc, s))).text)
        return out

    first, second, anon = with_rc(ctx_factory, FormSite(), go)
    assert (first, second) == ("hello gordon", "hello pablo") and "hello" not in anon


# -- the C2 checks on a form site --------------------------------------------------------------


def test_c2_on_a_form_site(ctx_factory):
    site = FormSite()
    ctx, res = run_c2(ctx_factory, site, "C2.1", "C2.3", "C2.6")
    titles = {f.title for f in res.findings}
    assert "Session cookie 'PHPSESSID' is missing protective flags" in titles
    assert "Login endpoint does not throttle repeated failed attempts" in titles
    assert not any("reveals whether" in t for t in titles)
    tokens = [d["user_token"] for _, d in site.posts]
    assert len(tokens) == len(set(tokens))  # every attempt used its own CSRF token
    assert sum(d["username"].startswith("bruteprobe-") for _, d in site.posts) == BRUTE_FORCE_ATTEMPTS
    assert verify_evidence(ctx.run_dir / "evidence.sqlite", list(USERS.values())) == []


@pytest.mark.parametrize("site", [FormSite(lock_after=2), FormSite(page_429_after=3)], ids=["message", "page-429"])
def test_lockout_on_a_form_site_is_noticed(ctx_factory, site):
    _, res = run_c2(ctx_factory, site, "C2.1")
    assert res.findings == [] and res.outcome("C2.1").status is OutcomeStatus.RAN


def test_failed_probes_leave_the_shared_session_alone(ctx_factory):
    async def go(rc):
        rc.note = lambda *_a: None
        module = AuthModule()
        await login(rc, GORDON)
        await module.run("C2.3", rc)
        await module.run("C2.1", rc)
        return (await rc.http.get("https://shop.test/me")).text

    assert with_rc(ctx_factory, FormSite(), go) == "hello gordon"


def test_http_recon_logs_in_through_the_form(ctx_factory):
    site = FormSite()
    ctx = ctx_factory(make_scope(test_accounts=ACCOUNTS))
    sm = run(run_recon(ctx, transport=httpx.MockTransport(site), env=ENV, gate=HarmGate(ctx)))
    assert sm.logged_in, sm.notes
    assert len(site.posts) == 1


# -- against the running lab -------------------------------------------------------------------


@pytest.mark.lab
def test_dvwa_auth(tmp_path):
    """The C2 checks and HTTP-mode recon log in to DVWA's form."""
    from typer.testing import CliRunner

    from seccheck.cli import app
    from seccheck.lab.setup import load_env_file
    from seccheck.models.run import RunResult

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    result = CliRunner().invoke(app, [
        "run", str(LAB / "scope.dvwa.yaml"), "--env-file", str(LAB / ".env.lab"), "--no-browser",
        "--no-prompt", "--no-nuclei", "--max-pages", "15", "--runs-dir", str(tmp_path / "runs"),
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    (run_dir,) = (tmp_path / "runs").iterdir()
    res = RunResult.load(run_dir / "results.json")
    assert res.recon.logged_in and res.recon.login_only_pages
    text = res.model_dump_json()
    assert "could not establish a session" not in text and "could not log in" not in text
    assert any("does not throttle" in f.title for f in res.findings)
    env = load_env_file(LAB / ".env.lab")
    assert verify_evidence(run_dir / "evidence.sqlite", [env["SC_DVWA_PASS1"], env["SC_DVWA_PASS2"]]) == []
