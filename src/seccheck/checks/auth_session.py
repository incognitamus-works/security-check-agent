"""Authenticated-session foundation for the C2 checks (B10).

Logging in is a state-changing request (a POST), so it goes through the
do-no-harm gate like anything else (R8): ``login`` builds an ``ActionIntent``
for the login request and only sends it if the gate issues a permit. With the
run's own test account the action is read-as-safe on staging (own test data,
reversible), so no prompt is needed; the gate still records it.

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
from seccheck.models.scope import TestAccount
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag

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

    @property
    def authenticated(self) -> bool:
        return self.ok and (self.token is not None or bool(self.cookies))


def login_url(rc: Any) -> str:
    """Best guess at the login endpoint from recon, else a conventional default."""
    flow = rc.sitemap.flow("login")
    if flow:
        for ep in flow.endpoints:  # "METHOD /path"
            parts = ep.split(" ", 1)
            if len(parts) == 2 and parts[0].upper() == "POST" and "login" in parts[1].lower():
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
    out: dict[str, str] = {}
    for c in containers:
        for key, val in c.items():
            k = key.lower()
            if not (k == "id" or k.endswith("id")) or isinstance(val, bool):
                continue
            if isinstance(val, int) or (isinstance(val, str) and 0 < len(val) <= 64 and val.replace("-", "").isalnum()):
                out.setdefault(key, str(val))
    return out


def _identifier_field(rc: Any) -> str:
    """Field name a login form uses for the account identifier (email/username); default 'email'."""
    for form in rc.sitemap.forms:
        if "login" not in form.kinds:
            continue
        non_password = [fld.name for fld in form.fields if "pass" not in fld.name.lower()]
        for want in ("email", "username", "user", "login"):
            match = next((n for n in non_password if want in n.lower()), None)
            if match:
                return match
        if non_password:
            return non_password[0]
    return "email"


async def attempt_login(
    rc: Any, check_id: str, cred: Credential, *, id_field: str = "email", url: str | None = None, label: str = "login",
) -> Session:
    """One gated login POST (JSON). Returns a Session describing the outcome, authenticated or not."""
    url = url or login_url(rc)
    body = {id_field: cred.username, "password": cred.password}
    intent = ActionIntent(
        check_id=check_id, method="POST", url=url,
        what=f"Send a login request for the test account {cred.username}",
        risk="Logs in with the run's own test account; may create a session and, after repeats, lock that account.",
        effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True,
    )
    if not await rc.gate.authorize(intent):
        return Session(cred, ok=False, detail="login request not permitted by the do-no-harm gate")
    try:
        resp = await rc.http.request(
            "POST", url, json=body, headers={"Content-Type": "application/json"},
            follow_redirects=True, extensions=tag(check_id),
        )  # fmt: skip
    except OutOfScopeError:
        return Session(cred, ok=False, detail="login URL is out of scope")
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
    cookies = {n: v for n, v in rc.http.cookies.items() if any(h in n.lower() for h in _SESSION_COOKIE_HINTS)}
    if token is None and cookies:
        source = "cookie:" + next(iter(cookies))
    set_cookies = _set_cookie_flags(resp)
    ok = resp.status_code < 400 and (token is not None or bool(cookies))
    return Session(cred, ok=ok, status=resp.status_code, token=token, token_source=source,
                   cookies=cookies, set_cookies=set_cookies, evidence_id=ev, ids=_extract_ids(parsed) if ok else {},
                   detail="" if ok else f"no session established (HTTP {resp.status_code})")  # fmt: skip


def _set_cookie_flags(resp: httpx.Response) -> list[dict[str, Any]]:
    """Parse Set-Cookie headers into name + flags only (never the value), for session-like cookies."""
    out: list[dict[str, Any]] = []
    for raw in resp.headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        if not name or not any(h in name.lower() for h in _SESSION_COOKIE_HINTS):
            continue
        attrs = [a.strip().lower() for a in raw.split(";")[1:]]
        same_site = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), "")
        out.append({
            "name": name,
            "secure": "secure" in attrs,
            "http_only": "httponly" in attrs,
            "same_site": same_site,
        })  # fmt: skip
    return out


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
    return [n for n in rc.http.cookies.keys() if any(h in n.lower() for h in _SESSION_COOKIE_HINTS)]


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
