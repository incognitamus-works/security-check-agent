"""Throwaway sign-ups for the C2 checks that need a new account (B17c).

A sign-up can't be undone from outside, so every one is a doubtful action: the
expert approves it, or it isn't sent. The number per run is capped for all
checks together (``MAX_SIGNUPS``), and an account one check made is used again
by the next. Addresses are at our own test domain, or at ``.invalid``, which
can't receive mail.

Only a form or endpoint that takes an account name *and* a password counts as a
sign-up. A form with nothing but two password fields changes the password of
whoever is logged in, so it is never used; sign-ups are also sent logged out.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from seccheck.checks._common import announced_limit, fetch, origin
from seccheck.checks.auth_session import Credential, Session, attempt_login, isolated_jar
from seccheck.checks.login_form import _FormReader
from seccheck.language import answer, fold, plain_name, with_english
from seccheck.models.scope import Environment
from seccheck.recon.features import FLOW_WORDS, words
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.errors import UngatedActionError
from seccheck.safety.harm import looks_destructive

MAX_SIGNUPS = {Environment.STAGING: 10, Environment.PRODUCTION: 3}  # per run, all checks together

_NAME_FIELD = re.compile(r"e-?mail|user|login|account", re.I)
_TERMS = re.compile(r"terms|agree|accept|privacy|consent|(?<![a-z])tos(?![a-z])|gdpr", re.I)
_NEWS = re.compile(r"news|marketing|promo|offer|ofert|angebot|werbung|ponud|obavijest|obavest", re.I)
_CAPTCHA = re.compile(r"captcha|turnstile", re.I)
_REST_USERS = re.compile(r" (?:users|user|accounts|customers|members) $")  # POST /api/Users: the usual REST sign-up


@dataclass(frozen=True)
class SignupTarget:
    url: str
    page: str | None = None  # the page of an HTML form; None: a JSON endpoint
    names: tuple[str, ...] = ()  # field names recon saw a script send


@dataclass
class Signup:
    credential: Credential
    accepted: bool | None  # None: the answer doesn't say
    status: int | None = None
    evidence_id: str | None = None
    throttled: bool = False
    limit: int | None = None
    captcha: bool = False
    detail: str = ""


@dataclass
class Signups:
    """What this run signed up so far. Passwords stay in memory."""

    sent: int = 0
    tried: list[Signup] = field(default_factory=list)  # every sign-up that got an answer, for C2.9
    declined: bool = False  # the expert was asked and said no: don't ask again for the next check
    good: list[Signup] = field(default_factory=list)  # accepted, with a strong password


def state(rc: Any) -> Signups:
    return rc.scratch.setdefault("signups", Signups())


def left(rc: Any) -> int:
    return MAX_SIGNUPS[rc.scope.environment] - state(rc).sent


def signup_target(rc: Any) -> SignupTarget | None:
    base = origin(rc.scope.target)
    host = urlsplit(base).netloc
    forms = [f for f in rc.sitemap.forms if "registration" in f.kinds]
    for f in forms:
        named = any(_NAME_FIELD.search(with_english(f"{x.name} {x.hint}")) for x in f.fields if x.type not in ("password", "hidden", "checkbox"))
        if f.action and f.method.upper() == "POST" and named and origin(f.action) == base and "[REDACTED" not in f.page:
            if not looks_destructive(f.action):
                return SignupTarget(f.action, page=f.page)
    rest: SignupTarget | None = None
    for e in rc.sitemap.endpoints:
        if e.host != host or "{" in e.path or e.method not in (None, "POST") or looks_destructive(base + e.path):
            continue
        w = words(e.path)
        if e.method == "POST" and FLOW_WORDS["registration"].search(w):
            return SignupTarget(base + e.path, names=tuple(e.body_params))
        if e.api and rc.sitemap.flow("registration") and _REST_USERS.search(w) and (rest is None or e.method == "POST"):
            rest = SignupTarget(base + e.path, names=tuple(e.body_params))
    return rest


def new_credential(rc: Any, password: str | None = None) -> Credential:
    inbox = getattr(rc.scope, "test_inbox", None)
    domain = getattr(inbox, "domain", None) or "seccheck-test.invalid"
    return Credential("user", f"sc-new-{secrets.token_hex(5)}@{domain}", password or f"Sc!9a{secrets.token_urlsafe(12)}")


async def approve(rc: Any, check_id: str, target: SignupTarget, count: int, why: str) -> bool:
    allowed = bool(await rc.gate.authorize(ActionIntent(
        check_id=check_id, method="POST", url=target.url, repeat=count,
        what=f"Create up to {count} throwaway account(s) at our own test address, {why}",
        risk="The accounts can't be deleted from outside, so they stay behind; the site may mail our test address.",
        effects=frozenset({Effect.WRITE, Effect.SEND}), own_test_data=True, reversible=False,
    )))  # fmt: skip
    state(rc).declined = not allowed
    return allowed


def _fill(name: str, kind: str, value: str, cred: Credential) -> str:
    low = with_english(name).lower()
    if kind == "password" or "pass" in low:
        return cred.password
    if kind == "email" or "mail" in low:
        return cred.username
    if kind in ("hidden", "submit", "select", "radio", "checkbox"):
        return value
    if re.search(r"user|login|account|nick", low):
        return cred.username.split("@")[0]
    if kind == "tel" or "phone" in low:
        return "+10000000000"
    if kind == "number":
        return value or "30"
    if kind == "date":
        return value or "1990-01-01"
    return value or "Seccheck"


def _json_body(target: SignupTarget, cred: Credential) -> dict[str, Any]:
    pw = cred.password
    body: dict[str, Any] = {
        "email": cred.username, "username": cred.username.split("@")[0], "password": pw, "passwordRepeat": pw,
        "repeatPassword": pw, "passwordConfirm": pw, "password_confirmation": pw,
        "securityQuestion": {"id": 2}, "securityAnswer": secrets.token_hex(6),
    }  # fmt: skip
    for name in target.names:
        body.setdefault(name, _fill(name, "text", "", cred))
    return body


async def _form_request(rc: Any, check_id: str, target: SignupTarget, cred: Credential) -> tuple[bytes, dict[str, str], bool] | str:
    """(body, headers, page shows a CAPTCHA), or why the form can't be sent."""
    page = await fetch(rc, check_id, target.page or "")
    if page is None or page.status_code >= 400:
        return "the sign-up page did not load"
    reader = _FormReader()
    reader.feed(page.text)
    reader.close()
    for attrs, fields in reader.forms:
        action = urljoin(str(page.url), attrs.get("action", "").strip() or str(page.url))
        if urlsplit(action).path != urlsplit(target.url).path or not any(f.type == "password" for f in fields):
            continue
        pairs, pressed = [], False
        for f in fields:
            if f.type == "submit":
                if pressed:
                    continue  # a browser sends only the button that was pressed
                pressed = True
            if f.name:
                pairs.append((f.name, _fill(f.name, f.type, f.value, cred)))
        sent = {n for n, _ in pairs}
        for form in rc.sitemap.forms:  # tick "I accept the terms", never a newsletter box
            if form.page == target.page:
                pairs += [(x.name, "on") for x in form.fields
                          if x.type == "checkbox" and x.name and x.name not in sent
                          and _TERMS.search(said := with_english(f"{x.name} {x.hint}")) and not _NEWS.search(said)]  # fmt: skip
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Origin": origin(str(page.url)), "Referer": str(page.url)}
        return urlencode(pairs).encode(), headers, bool(_CAPTCHA.search(page.text))
    return "the sign-up form was not on its page any more"


_SUCCESS = frozenset({"uspjeh", "uspeh", "uspjesno", "uspesno", "erfolg", "erfolgreich", "exito", "exitoso"})


def says_failed(resp: httpx.Response) -> bool:
    """A JSON answer that reports a failure, whatever its status says."""
    if "json" not in resp.headers.get("content-type", "").lower():
        return False
    try:
        body = resp.json()
    except ValueError:
        return False
    if not isinstance(body, dict):
        return False
    low = {plain_name(answer(k).split("\n")[-1]): v for k, v in body.items()} | {k.lower(): v for k, v in body.items()}
    if any(v is False and fold(k).lower() in _SUCCESS for k, v in body.items()):
        return True
    return bool(low.get("error") or low.get("errors")) or low.get("success") is False or low.get("ok") is False or (
        str(low.get("status", "")).lower() in ("error", "fail", "failed", "failure"))  # fmt: skip


def _accepted(resp: httpx.Response, target: SignupTarget) -> bool | None:
    if resp.status_code >= 400 or says_failed(resp):
        return False
    if target.page is None:
        return True if "json" in resp.headers.get("content-type", "").lower() else None
    reader = _FormReader()
    reader.feed(resp.text)
    reader.close()
    if any(a.get("action") is not None and urlsplit(urljoin(str(resp.url), a["action"])).path == urlsplit(target.url).path
           and any(f.type == "password" for f in fs) for a, fs in reader.forms):  # fmt: skip
        return False  # the form came back
    return None  # many sites answer an error with a normal page; only a login proves the account exists


async def sign_up(rc: Any, check_id: str, target: SignupTarget, cred: Credential, label: str) -> Signup:
    """One sign-up, sent logged out. The caller holds the permit and has checked ``left``."""
    if (redactor := getattr(rc.evidence, "redactor", None)) is not None:
        redactor.learn(cred.username)
        if len(cred.password) >= 12:  # one of ours; a weak one under test (C2.7) is an ordinary word or number
            redactor.learn(cred.password)
    captcha = False
    with isolated_jar(rc):
        if target.page is None:
            kw: dict[str, Any] = {"json": _json_body(target, cred), "headers": {"Accept": "application/json"}}
        else:
            built = await _form_request(rc, check_id, target, cred)
            if isinstance(built, str):
                return Signup(cred, None, detail=built)
            content, headers, captcha = built
            kw = {"content": content, "headers": headers}
        state(rc).sent += 1
        try:
            resp = await rc.http.request("POST", target.url, follow_redirects=True, extensions=tag(check_id), **kw)
        except (OutOfScopeError, UngatedActionError, httpx.HTTPError) as e:
            return Signup(cred, None, detail=f"the sign-up request failed ({type(e).__name__})")
    ev = rc.evidence.record_http(resp, check_id=check_id, label=label)
    ok = _accepted(resp, target)
    out = Signup(cred, ok, resp.status_code, ev, resp.status_code in (423, 429), announced_limit(resp),
                 captcha or (ok is False and bool(_CAPTCHA.search(resp.text[:20000]))),
                 detail=f"HTTP {resp.status_code}")  # fmt: skip
    if out.accepted is None and await works(rc, check_id, cred):
        out.accepted = True
    state(rc).tried.append(out)
    if out.accepted and len(cred.password) >= 12:
        state(rc).good.append(out)
    return out


async def log_in(rc: Any, check_id: str, cred: Credential) -> Session:
    """A new session for ``cred``, never the one other checks share. Call inside ``isolated_jar``."""
    s = Session(cred, ok=False)
    for field_name, ident in (("email", cred.username), ("username", cred.username), ("username", cred.username.split("@")[0])):
        rc.http.cookies.clear()
        s = await attempt_login(rc, check_id, Credential(cred.role, ident, cred.password), id_field=field_name)
        if s.authenticated:
            break
    return s


async def works(rc: Any, check_id: str, cred: Credential) -> bool:
    with isolated_jar(rc):
        return (await log_in(rc, check_id, cred)).authenticated


async def throwaway(rc: Any, check_id: str) -> Credential | None:
    """An account of our own that nothing else depends on: one made earlier in the run, else a new one."""
    if state(rc).good:
        return state(rc).good[0].credential
    target = signup_target(rc)
    if target is None or left(rc) < 1 or (state(rc).declined and rc.gate.mode == "ask"):
        return None
    if not await approve(rc, check_id, target, 1, "for this check to use"):
        return None
    s = await sign_up(rc, check_id, target, new_credential(rc), "throwaway sign-up")
    return s.credential if s.accepted else None
