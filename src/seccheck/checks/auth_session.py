"""Authenticated-session foundation for the C2 checks (B10).

Logging in is a state-changing request (a POST), so it goes through the
do-no-harm gate like anything else (R8): ``login`` builds an ``ActionIntent``
for the login request and only sends it if the gate issues a permit. With the
run's own test account the action is read-as-safe on staging (own test data,
reversible), so no prompt is needed; the gate still records it.

If recon saw a classic HTML login form, that form is filled in and posted, CSRF
token included (``login_form``); otherwise the login is a JSON POST.

Credentials come only from the environment (``rc.env``), never from the scope
file or the site, and are never put in a finding or evidence (the redactor
knows them, B5). The site's responses are data: a module may quote them, never
act on them (R11).

``login`` caches the result in ``rc.scratch`` so several C2 checks share one
session instead of logging in again and again. The scoped HTTP client keeps a
cookie jar, so once a login succeeds its cookies ride on later requests for the
same client automatically.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from seccheck.checks._common import origin
from seccheck.checks.login_form import LoginForm, find_login_form, form_page
from seccheck.language import id_kind, translate, with_english
from seccheck.models.scope import TestAccount
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.errors import UngatedActionError
from seccheck.safety.harm import looks_destructive

# Response body keys various stacks use for a bearer token.
_TOKEN_KEYS = ("token", "access_token", "accessToken", "jwt", "id_token", "authToken")
# Cookie names that usually hold a session or bearer token.
_SESSION_COOKIE_HINTS = ("token", "session", "sess", "auth", "sid", "jwt", "connect.sid")


@dataclass(frozen=True)
class Credential:
    """A test account whose username and password are both set in the environment."""

    role: str
    username: str
    password: str

    @classmethod
    def resolve(cls, account: TestAccount, env: Any) -> Credential | None:
        u, p = env.get(account.username_env), env.get(account.password_env)
        return cls(account.role, u, p) if u and p else None


def credentials(rc: Any, role: str | None = None) -> list[Credential]:
    """Test accounts with both env vars set, optionally only one role, scope order kept."""
    out = []
    for acct in rc.scope.test_accounts:
        if role is not None and acct.role != role:
            continue
        if (c := Credential.resolve(acct, rc.env)) is not None:
            out.append(c)
    return out


@dataclass
class Session:
    """The outcome of one login attempt. ``ok`` says whether it signed us in."""

    credential: Credential
    ok: bool
    status: int | None = None
    token: str | None = None  # a bearer token returned in the body, if any
    token_source: str = ""  # "body:<key>" or "cookie:<name>"
    cookies: dict[str, str] = field(default_factory=dict)  # name -> value; kept in memory only, never in findings
    set_cookies: list[dict[str, Any]] = field(default_factory=list)  # name + flags only (no values), safe to report
    evidence_id: str | None = None
    detail: str = ""
    # Id-like values the login response gave this account (e.g. Juice Shop's basket id "bid").
    # Used by C3 to know which objects belong to which test account; never enumerated past.
    ids: dict[str, str] = field(default_factory=dict)
    text: str = field(default="", repr=False)  # the login answer's body; kept in memory only (C2.14 searches it)
    confirmed: bool = False  # a page on the site showed us as logged in (form logins only)

    @property
    def authenticated(self) -> bool:
        return self.ok and (self.token is not None or bool(self.cookies))


def login_url(rc: Any) -> str:
    """Best guess at the login endpoint from recon, else a conventional default."""
    flow = rc.sitemap.flow("login")
    if flow:
        for ep in flow.endpoints:  # "METHOD /path"
            parts = ep.split(" ", 1)
            if len(parts) == 2 and parts[0].upper() == "POST" and "login" in with_english(parts[1]).lower():
                return origin(rc.scope.target) + parts[1]
        for form in flow.forms:  # "page -> action"
            action = form.split("->", 1)[-1].strip()
            if action.startswith(("http://", "https://")):
                return action
            if action.startswith("/"):
                return origin(rc.scope.target) + action
    return origin(rc.scope.target) + "/rest/user/login"


def _extract_token(body: Any) -> tuple[str | None, str]:
    """Pull a bearer token out of a parsed JSON body. Juice Shop nests it under 'authentication'."""
    if not isinstance(body, dict):
        return None, ""
    containers = [body]
    for nest in ("authentication", "data", "result"):
        if isinstance(body.get(nest), dict):
            containers.append(body[nest])
    for c in containers:
        for key in _TOKEN_KEYS:
            val = c.get(key)
            if isinstance(val, str) and val:
                return val, f"body:{key}"
    return None, ""


def _extract_ids(body: Any) -> dict[str, str]:
    """Id-like scalar values in a login body (top level and the usual nests): ``id``, ``bid``, ``userId``..."""
    if not isinstance(body, dict):
        return {}
    containers = [body] + [body[n] for n in ("authentication", "data", "result", "user") if isinstance(body.get(n), dict)]
    containers += [v for k, v in body.items() if isinstance(v, dict) and translate(k) == "user"]
    out: dict[str, str] = {}
    for c in containers:
        for key, val in c.items():
            k = key.lower()
            if not (k == "id" or k.endswith("id") or id_kind(key)) or isinstance(val, bool):
                continue
            if isinstance(val, int) or (isinstance(val, str) and 0 < len(val) <= 64 and val.replace("-", "").isalnum()):
                out.setdefault(key, str(val))
    return out


def _identifier_field(rc: Any) -> str:
    """Field name a login form uses for the account identifier (email/username); default 'email'."""
    for form in rc.sitemap.forms:
        if "login" not in form.kinds:
            continue
        non_password = [fld.name for fld in form.fields if fld.type != "password" and "pass" not in with_english(fld.name).lower()]
        for want in ("email", "username", "user", "login"):
            match = next((n for n in non_password if want in with_english(n).lower()), None)
            if match:
                return match
        if non_password:
            return non_password[0]
    return "email"


def _password_field(rc: Any) -> str:
    """"password", or what the site's own login form calls it in another language (``lozinka``)."""
    names = [x.name for form in rc.sitemap.forms if "login" in form.kinds for x in form.fields if x.type == "password"]
    return next((n for n in names if translate(n) == "password"), "password")


class LoginUnavailableError(Exception):
    """The login page didn't load or can't be used, so no login was sent. ``status`` is what it answered, if anything."""

    def __init__(self, detail: str, status: int | None = None):
        super().__init__(detail)
        self.detail, self.status = detail, status


@dataclass
class PreparedLogin:
    """One login request, ready to send. ``form`` is set for a classic form, else it is a JSON login."""

    url: str
    content: bytes
    headers: dict[str, str]
    form: LoginForm | None = None
    page: httpx.Response | None = None  # the response the form came in


async def prepare_login(
    rc: Any, check_id: str, cred: Credential, *, id_field: str = "email", url: str | None = None
) -> PreparedLogin:
    """Build one login request: the site's own form if recon saw a classic one, else JSON.

    For a form this loads the login page (a GET) with an empty cookie jar, since a page loaded while
    logged in often has no form. Wrap probes in ``isolated_jar`` so the run's session survives.
    """
    if page_url := form_page(rc.sitemap):
        rc.http.cookies.clear()
        try:
            page = await rc.http.request("GET", page_url, follow_redirects=True, extensions=tag(check_id))
        except OutOfScopeError:
            raise LoginUnavailableError("login page is out of scope") from None
        except httpx.HTTPError as e:
            raise LoginUnavailableError(f"login page did not load: {type(e).__name__}") from None
        if page.status_code >= 400:
            raise LoginUnavailableError(f"login page answered HTTP {page.status_code}", page.status_code)
        if form := find_login_form(page.text, str(page.url)):
            if looks_destructive(form.action):
                raise LoginUnavailableError("the login form posts to a destructive-looking URL")
            body = form.body(cred.username, cred.password).encode()
            return PreparedLogin(form.action, body, form.headers(), form, page)
        rc.http.cookies.clear()  # the form is built by JavaScript; an anonymous cookie must not pass for a login
    body = json.dumps({id_field: cred.username, _password_field(rc): cred.password}).encode()
    return PreparedLogin(url or login_url(rc), body, {"Content-Type": "application/json"})


async def send_login(rc: Any, check_id: str, p: PreparedLogin) -> httpx.Response:
    """Send a prepared login. The caller must hold a permit from the gate for it."""
    return await rc.http.request(
        "POST", p.url, content=p.content, headers=p.headers, follow_redirects=True, extensions=tag(check_id)
    )


async def _form_login_problem(rc: Any, check_id: str, p: PreparedLogin, resp: httpx.Response) -> str:
    """Why a form login didn't work, or "" if the site clearly shows us as logged in."""
    from seccheck.recon.login import asks_second_factor, shows_logout, shows_password_field

    url = str(resp.url)
    if resp.status_code >= 400:
        return f"the login was refused (HTTP {resp.status_code})"
    if asks_second_factor(resp.text, url):
        return "the site asks for a second factor"
    if shows_logout(resp.text, url):
        return ""
    if shows_password_field(resp.text, url):
        return "the site still shows its login form"
    # Neither a logout link nor a form (an error page? a bare landing page?): see if the login page changed.
    assert p.form is not None
    try:
        again = await rc.http.request("GET", p.form.page, follow_redirects=True, extensions=tag(check_id))
    except (OutOfScopeError, UngatedActionError, httpx.HTTPError):
        return "could not tell whether the login worked"
    seen = str(again.url)
    if again.status_code < 400 and (shows_logout(again.text, seen) or not shows_password_field(again.text, seen)):
        return ""
    return "could not tell whether the login worked"


async def attempt_login(
    rc: Any, check_id: str, cred: Credential, *, id_field: str = "email", url: str | None = None, label: str = "login",
) -> Session:
    """One gated login POST (form or JSON). Returns a Session describing the outcome, authenticated or not."""
    try:
        p = await prepare_login(rc, check_id, cred, id_field=id_field, url=url)
    except LoginUnavailableError as e:
        return Session(cred, ok=False, detail=e.detail)
    intent = ActionIntent(
        check_id=check_id, method="POST", url=p.url,
        what=f"Send a login request for the test account {cred.username}",
        risk="Logs in with the run's own test account; may create a session and, after repeats, lock that account.",
        effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True,
    )
    if not await rc.gate.authorize(intent):
        return Session(cred, ok=False, detail="login request not permitted by the do-no-harm gate")
    return await send_prepared(rc, check_id, cred, p, label=label)


async def send_prepared(rc: Any, check_id: str, cred: Credential, p: PreparedLogin, *, label: str = "login") -> Session:
    """Send an already-gated prepared login and read the outcome. The caller holds the permit.

    Burst checks (C2.1, C2.13) gate one permit for several attempts to the same URL and call this in a loop.
    """
    try:
        resp = await send_login(rc, check_id, p)
    except OutOfScopeError:
        return Session(cred, ok=False, detail="login URL is out of scope, or redirects out of scope")
    except UngatedActionError:  # a 307/308 would send the credentials on to a URL nobody approved
        return Session(cred, ok=False, detail="the login redirects to a request that has no permit")
    except httpx.HTTPError as e:
        return Session(cred, ok=False, detail=f"login request failed: {type(e).__name__}")

    ev = rc.evidence.record_http(resp, check_id=check_id, label=label)
    parsed: Any = None
    if "json" in resp.headers.get("content-type", "").lower():
        try:
            parsed = resp.json()
        except ValueError:
            parsed = None
    token, source = _extract_token(parsed)
    if p.form is not None and token is None:
        problem = await _form_login_problem(rc, check_id, p, resp)
        # The jar was empty before this login, so every cookie in it belongs to this session.
        cookies = {c.name: c.value or "" for c in rc.http.cookies.jar}
        ok = not problem and bool(cookies)
        detail = problem or ("" if ok else "the site set no cookie")
    else:
        cookies = {n: v for n, v in rc.http.cookies.items() if _session_like(n)}
        ok = resp.status_code < 400 and (token is not None or bool(cookies))
        detail = "" if ok else f"no session established (HTTP {resp.status_code})"
    if token is None and cookies:
        source = "cookie:" + next((n for n in cookies if _session_like(n)), next(iter(cookies)))
    # A form site often sets the session cookie on the login page or on the redirect, not on the last response.
    set_cookies = _set_cookie_flags(*([p.page] if p.page is not None else []), *resp.history, resp)
    return Session(cred, ok=ok, status=resp.status_code, token=token, token_source=source,
                   cookies=cookies, set_cookies=set_cookies, evidence_id=ev, ids=_extract_ids(parsed) if ok else {},
                   detail=detail, confirmed=ok and p.form is not None, text=resp.text[:200_000] if ok else "")  # fmt: skip


def _session_like(name: str) -> bool:
    """A cookie name that usually holds a session. CSRF cookies don't, and scripts are meant to read them."""
    low = name.lower()
    return any(h in low for h in _SESSION_COOKIE_HINTS) and "csrf" not in low and "xsrf" not in low


def _set_cookie_flags(*responses: httpx.Response) -> list[dict[str, Any]]:
    """Set-Cookie headers as name + flags only (never the value), for session-like cookies; the last one per name."""
    out: dict[str, dict[str, Any]] = {}
    for raw in (h for r in responses for h in r.headers.get_list("set-cookie")):
        name = raw.split("=", 1)[0].strip()
        if not _session_like(name):
            continue
        attrs = [a.strip().lower() for a in raw.split(";")[1:]]
        same_site = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), "")
        out[name] = {
            "name": name,
            "secure": "secure" in attrs,
            "http_only": "httponly" in attrs,
            "same_site": same_site,
        }  # fmt: skip
    return list(out.values())


async def login(rc: Any, cred: Credential, check_id: str = "C2.6") -> Session:
    """Log in as ``cred`` once per run, cached in ``rc.scratch``. Tries email then username field names."""
    key = f"session:{cred.username}"
    cached = rc.scratch.get(key)
    if isinstance(cached, Session):
        return cached
    url = login_url(rc)
    first = _identifier_field(rc)
    tried = [first] + [f for f in ("email", "username") if f != first]
    session = Session(cred, ok=False, detail="no login attempt made")
    for field_name in tried:
        session = await attempt_login(rc, check_id, cred, id_field=field_name, url=url)
        if session.authenticated or not session.ok:
            break
    rc.scratch[key] = session
    return session


@contextlib.contextmanager
def isolated_jar(rc: Any) -> Iterator[None]:
    """Run a block with an empty cookie jar on ``rc.http`` and put the old cookies back afterwards.

    The scoped client has one jar for the whole run. Checks that act as several test accounts (C3)
    use this so one account's cookies never ride on another account's (or a logged-out) request,
    and so the rest of the run sees the jar as it was.
    """
    saved = list(rc.http.cookies.jar)
    rc.http.cookies.clear()
    try:
        yield
    finally:
        rc.http.cookies.clear()
        for c in saved:
            rc.http.cookies.jar.set_cookie(c)


async def login_isolated(rc: Any, cred: Credential, check_id: str) -> Session:
    """``login`` with an empty jar, so the Session's cookie snapshot holds only this account's cookies.

    Call inside ``isolated_jar``. A session already cached by another check is reused as is.
    """
    if isinstance(rc.scratch.get(f"session:{cred.username}"), Session):
        return await login(rc, cred, check_id)
    rc.http.cookies.clear()
    return await login(rc, cred, check_id)


def identity_headers(rc: Any, session: Session | None) -> dict[str, str]:
    """Load ``session``'s cookies into the (isolated) jar and return its auth headers. None: logged out.

    Call inside ``isolated_jar``; every request after it until the next call goes out as this identity.
    """
    rc.http.cookies.clear()
    if session is None:
        return {}
    host = urlsplit(rc.scope.target).hostname or ""
    for name, value in session.cookies.items():
        rc.http.cookies.set(name, value, domain=host)
    return {"Authorization": f"Bearer {session.token}"} if session.token else {}


def session_cookie_names(rc: Any) -> list[str]:
    return [n for n in rc.http.cookies.keys() if _session_like(n)]


def decode_jwt(token: str) -> dict[str, Any] | None:
    """Decode a JWT's header and payload without verifying the signature (local only, no network).

    Returns ``{"alg", "typ", "header", "payload"}`` or None if it isn't a readable JWT. Signature
    verification and any forged-token test belong to an active check, not here.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None

    def seg(s: str) -> Any:
        pad = "=" * (-len(s) % 4)
        try:
            raw = base64.urlsafe_b64decode(s + pad)
        except (binascii.Error, ValueError):
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None

    header, payload = seg(parts[0]), seg(parts[1])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {"alg": header.get("alg"), "typ": header.get("typ"), "header": header, "payload": payload}
