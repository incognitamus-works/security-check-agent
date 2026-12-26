"""Signing in for the logged-in crawl (B13a).

Recon first crawls logged out. If the scope has a *user* test account whose
credentials are set and the site has a login, it then signs in once and crawls
again. This module only does the signing in:

* ``browser_login`` types the credentials into the site's own login form, so
  the app stores its session the way it normally does (cookie, localStorage).
* ``http_login`` sends the same gated login the C2/C3/C4 checks use (the site's form, or JSON).

Rules:

* One attempt, with a user account, never the admin one: a crawler shouldn't
  walk around an admin area.
* The login request goes through the do-no-harm gate. In the browser, only a
  POST that carries *both* the typed username and password, to a URL in scope,
  is put to the gate, and only once. Anything else the page tries to send still
  has no permit and is refused by the proxy.
* A request that would put the password in a URL is aborted.
* If it isn't clear that the login worked, it counts as failed.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit

import httpx

from seccheck.language import with_english
from seccheck.recon import parse
from seccheck.safety.harm import SAFE_METHODS, ActionIntent, Effect, looks_destructive

if TYPE_CHECKING:
    from seccheck.checks.auth_session import Credential
    from seccheck.models.scope import Scope
    from seccheck.recon.sitemap import SiteMap
    from seccheck.safety import HarmGate, SafetyContext

LOGIN_CHECK = "C2.6"  # the gate and the audit log need a check id; this is the one that owns sessions

LOGOUT_RE = re.compile(r"(?:^|[^a-z])(?:log-?_?out|sign-?_?out|logoff)(?:[^a-z]|$)", re.I)
_OTP_RE = re.compile(r"otp|2fa|mfa|two.?factor|one.?time|verification.?code|authenticator", re.I)
_LOGIN_BUTTON_RE = re.compile(
    r"^\s*(?:log ?in|sign ?in|submit|continue|prijav(?:a|i se|ite se)|uloguj(?:te)? se|ulogiraj(?:te)? se|nastavi|пријава|пријави(?:те)? се|"
    r"anmelden|einloggen|weiter|iniciar sesi[oó]n|inicia sesi[oó]n|acceder|entrar|ingresar|continuar)\s*$", re.I)  # fmt: skip
# For any other language: the button that submits the form the password field is in.
_SUBMIT_BUTTON = "xpath=ancestor::form[1]//*[self::button[not(@type) or @type='submit'] or self::input[@type='submit']]"
_USER_FIELD = "xpath=preceding::input[not(@type) or @type='text' or @type='email' or @type='tel'][1]"


@dataclass
class LoginResult:
    ok: bool
    reason: str = ""  # why not, never with a credential in it
    headers: dict[str, str] = field(default_factory=dict)  # HTTP mode: auth header for the target's origin


def pick_account(scope: Scope, env: Mapping[str, str]) -> Credential | None:
    """The first *user* test account with both variables set."""
    from seccheck.checks.auth_session import credentials

    found = credentials(SimpleNamespace(scope=scope, env=env), "user")
    return found[0] if found else None


def login_page(sm: SiteMap) -> str | None:
    """URL of the page with the login form, as recon saw it logged out."""
    return next((f.page for f in sm.forms if "login" in f.kinds and "[REDACTED" not in f.page), None)


def is_logout(address: str) -> bool:
    return LOGOUT_RE.search(with_english(address)) is not None


def shows_password_field(html: str, url: str) -> bool:
    return any(f.type == "password" for form in parse.parse_html(html, url).forms for f in form.fields)


def shows_logout(html: str, url: str) -> bool:
    page = parse.parse_html(html, url)
    return any(is_logout(f"{urlsplit(u).path} {urlsplit(u).fragment}") for u in page.links) or any(
        is_logout(urlsplit(f.action).path) for f in page.forms if f.action
    )


def asks_second_factor(html: str, url: str) -> bool:
    p = urlsplit(url)
    if _OTP_RE.search(with_english(f"{p.path} {p.fragment}")):
        return True
    return any(
        _OTP_RE.search(with_english(f"{f.name} {f.hint}")) for form in parse.parse_html(html, url).forms for f in form.fields
    )


def _login_intent(url: str) -> ActionIntent:
    return ActionIntent(
        check_id=LOGIN_CHECK, method="POST", url=url,
        what="Log in once with a user test account, to crawl the pages behind the login",
        risk="Creates a session for the run's own test account.",
        effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True,
    )  # fmt: skip


# -- HTTP mode ------------------------------------------------------------------------


class _NoEvidence:
    """Recon keeps no evidence; the request itself is in the audit log."""

    def record_http(self, *_a: object, **_k: object) -> None:
        return None


async def http_login(
    ctx: SafetyContext, gate: HarmGate, client: httpx.AsyncClient, sm: SiteMap, env: Mapping[str, str], cred: Credential
) -> LoginResult:
    """Sign ``client`` in. Its cookie jar must be empty, so an anonymous session isn't mistaken for a login."""
    from seccheck.checks.auth_session import login

    rc: Any = SimpleNamespace(
        scope=ctx.scope, env=env, sitemap=sm, http=client, gate=gate, evidence=_NoEvidence(), scratch={}
    )
    s = await login(rc, cred, LOGIN_CHECK)
    if not s.authenticated:
        return LoginResult(False, s.detail or "no session")
    if s.token:
        return LoginResult(True, headers={"Authorization": f"Bearer {s.token}"})
    if s.confirmed:
        return LoginResult(True)
    # JSON login: a cookie alone proves little: many sites hand one to every visitor. Look at a page.
    url = login_page(sm) or ctx.scope.target
    r = await client.get(url)
    if r.status_code < 400 and (
        shows_logout(r.text, str(r.url)) or (login_page(sm) and not shows_password_field(r.text, str(r.url)))
    ):
        return LoginResult(True)
    return LoginResult(False, "the site set a cookie but still shows its login form")


# -- browser mode ---------------------------------------------------------------------


def _forms_of(value: str) -> set[str]:
    return {value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1], quote(value, safe=""), quote_plus(value)}


def _carries(body: str, cred: Credential) -> bool:
    return any(v in body for v in _forms_of(cred.username)) and any(v in body for v in _forms_of(cred.password))


async def browser_login(
    ctx: SafetyContext, gate: HarmGate, page: Any, url: str, cred: Credential, *, timeout_s: float, settle_s: float
) -> LoginResult:
    """Fill in and submit the login form at ``url`` in ``page``."""
    sent: list[Any] = []  # the one login request let through
    problems: list[str] = []
    done = asyncio.Event()

    async def on_route(route: Any) -> None:
        req = route.request
        if any(v == cred.password for _, v in parse_qsl(urlsplit(req.url).query)):
            problems.append("the form would send the password in the URL; not sent")
            await route.abort("blockedbyclient")
            return
        if req.method.upper() in SAFE_METHODS or not ctx.guard.check_url(req.url):
            await route.fallback()  # reads, and off-scope requests, get the normal scope checks
            return
        body = (req.post_data_buffer or b"").decode("utf-8", errors="replace")
        if req.method.upper() != "POST" or not _carries(body, cred):
            await route.fallback()  # no permit: the proxy refuses it
            return
        if sent or looks_destructive(req.url):
            await route.abort("blockedbyclient")
            return
        sent.append(req)
        if not await gate.authorize(_login_intent(req.url)):
            problems.append("login request not permitted by the do-no-harm gate")
            await route.abort("blockedbyclient")
            return
        await route.fallback()

    statuses: list[int] = []

    def on_response(resp: Any) -> None:
        if sent and resp.request.method == "POST" and resp.request.url == sent[0].url:
            statuses.append(resp.status)
            done.set()

    async def submitted(wait_s: float) -> bool:
        try:
            await asyncio.wait_for(done.wait(), wait_s)
        except TimeoutError:
            pass
        return bool(sent or problems)

    await page.route("**/*", on_route)
    page.on("response", on_response)
    try:
        await page.goto(url, wait_until="load", timeout=timeout_s * 1000)
        password = page.locator("input[type=password]:visible").first
        await password.wait_for(timeout=timeout_s * 1000)
        user = password.locator(_USER_FIELD)
        if not await user.count():
            return LoginResult(False, "found no username field next to the password field")
        await user.fill(cred.username)
        await password.fill(cred.password)
        await password.press("Enter")
        if not await submitted(3.0):
            # Not every form submits on Enter. dispatch_event, so a cookie banner on top doesn't matter.
            button = page.get_by_role("button", name=_LOGIN_BUTTON_RE).first
            if not await button.count():
                button = password.locator(_SUBMIT_BUTTON).first
            if await button.count():
                await button.dispatch_event("click")
            await submitted(5.0)
        if sent and not statuses and not problems:
            await submitted(timeout_s)
        if problems:
            return LoginResult(False, problems[0])
        if not sent:
            return LoginResult(False, "submitting the form sent no recognisable login request")
        if not statuses:
            return LoginResult(False, "the login request got no answer")
        if statuses[0] >= 400:
            return LoginResult(False, f"the login was refused (HTTP {statuses[0]})")
        await asyncio.sleep(0.3)
        try:
            await page.wait_for_load_state("networkidle", timeout=settle_s * 1000)
        except Exception:  # noqa: BLE001 - apps that poll never go idle
            pass
        if await page.locator("input[type=password]:visible").count():
            return LoginResult(False, "the site still shows its login form")
        if asks_second_factor(await page.content(), page.url):
            return LoginResult(False, "the site asks for a second factor")
        return LoginResult(True)
    except Exception as e:  # noqa: BLE001 - Playwright timeouts and navigation errors; the text may quote the page
        return LoginResult(False, f"{type(e).__name__} while logging in")
    finally:
        page.remove_listener("response", on_response)
        try:
            await page.unroute("**/*", on_route)
        except Exception:  # noqa: BLE001 - the page may be gone
            pass


async def stored_tokens(page: Any) -> list[str]:
    """Values the app keeps in web storage, so recon can scrub them from what it saves."""
    try:
        values = await page.evaluate("() => [...Object.values(localStorage), ...Object.values(sessionStorage)]")
    except Exception:  # noqa: BLE001
        return []
    return [v for v in values if isinstance(v, str) and 16 <= len(v) <= 8192 and re.search(r"\d", v) and " " not in v]
