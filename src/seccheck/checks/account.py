"""C2 account-security checks that act on the test accounts (B13a).

Covered here (the rest of C2 is in ``auth.py``):

* **C2.4 Password reset** - trigger a reset for the run's own test account,
  read the mail that arrives in our own test inbox, and judge the token:
  is it long and random, is it the same token every time, does the link point
  at a host an attacker chose (``Host``-header poisoning)? The reset is never
  completed, so the account's password is left unchanged.
* **C2.5 2FA/OTP** - does requesting a one-time code put the code in the HTTP
  response, and does the verify step let an attacker try codes without being
  slowed down? Wrong codes are sent for a throwaway identifier only.
* **C2.11 Change without re-auth** - can the logged-in account's password be
  changed without proving the current one? Tested by "changing" it to the
  value it already has, so nothing actually changes.
* **C2.13 Default accounts** - do a few well-known default or demo logins
  (``admin/admin``, ``admin/password``, ``test/test`` ...) still work? A short
  fixed list, never a brute-force run.

Safety (R8, P2): every request that writes goes through the gate. C2.4 and
C2.5 send only to our own inbox / a throwaway identifier; C2.11 is a no-op
change; C2.13 is a handful of gated attempts. Credentials and tokens are
treated as data, never echoed into findings (R11, R12).
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from seccheck.checks._common import announced_limit, origin
from seccheck.checks.access import path_words
from seccheck.checks.auth_session import (
    Credential,
    LoginUnavailableError,
    Session,
    credentials,
    identity_headers,
    isolated_jar,
    login_isolated,
    login_url,
    prepare_login,
    send_prepared,
)
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import answer, translate, with_english
from seccheck.models.findings import Finding, Severity
from seccheck.recon.features import words
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.harm import looks_destructive

if TYPE_CHECKING:
    from seccheck.lab.inbox import TestInbox

# C2.13: a short, well-known list. Not a brute-force run (that is C2.1's job, against a throwaway).
DEFAULT_LOGINS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"), ("admin", "changeme"),
    ("administrator", "administrator"), ("administrator", "password"), ("root", "root"), ("root", "toor"),
    ("test", "test"), ("demo", "demo"), ("guest", "guest"), ("user", "user"), ("superadmin", "superadmin"),
)  # fmt: skip
# C2.13 also tries each default username as an email at the site's mail domain (admin@<domain>).
_DEFAULT_EMAIL_USERS = ("admin", "administrator", "test", "demo")

# A reset link / token in an email body.
_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"')]+", re.I)
_TOKEN_IN_URL = re.compile(r"(?:token|code|key|t|reset|rc|kod|codigo)=([A-Za-z0-9._\-]{4,})", re.I)
_TOKENISH_PATH = re.compile(r"/([A-Za-z0-9._\-]{6,})/?$")
_OTP_IN_TEXT = re.compile(r"\b(\d{4,8})\b")

ATTACKER_HOST = "attacker.seccheck-test.invalid"  # a forged Host; .invalid can't resolve, so a real fetch is impossible
OTP_LIMIT_OK = 1000  # an announced limit up to this many tries per window keeps a 6-digit code from being guessed
# Endpoints that manage the second factor; they don't check a login code.
_OTP_MANAGE = re.compile(r" (?:disable|enable|setup|set up|enroll|enrol|register|remove|reset|status|regenerate) ")
_OTP_VERIFY = re.compile(r" (?:verify|validate|check|confirm|login) ")
# The answer says the *code* was wrong, not that the request wasn't logged in.
_CODE_NOUN = r"(?:code|otp|totp|pin|passcode|one[- ]time password)"
_CODE_BAD = r"(?:invalid|wrong|incorrect|expired|not valid|does ?n[o']t match|mismatch)"
_CODE_REJECTED = re.compile(rf"\b{_CODE_BAD}\b.{{0,30}}\b{_CODE_NOUN}\b|\b{_CODE_NOUN}\b.{{0,30}}\b{_CODE_BAD}", re.I)
# What a password-change page in another language says (translated) when it didn't accept the change.
_REFUSED = re.compile(r"\b(?:refused|invalid|incorrect|wrong|required|missing|error|failed|not (?:valid|changed|successful\w*))\b", re.I)
OTP_ATTEMPTS = 6  # wrong one-time codes C2.5 sends before concluding the verify step doesn't throttle


def _https(rc: RunContext) -> bool:
    return rc.scope.target.lower().startswith("https://")


def _mail_domain(rc: RunContext) -> str | None:
    inbox = getattr(rc.scope, "test_inbox", None)
    return getattr(inbox, "domain", None)


class AccountModule(CheckModule):
    check_ids = ("C2.4", "C2.5", "C2.11", "C2.13")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C2.13":
            return await self._default_accounts(rc)
        if check_id == "C2.11":
            return await self._change_without_reauth(rc)
        if check_id == "C2.4":
            return await self._password_reset(rc)
        if check_id == "C2.5":
            return await self._otp(rc)
        return []

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id == "C2.5" and "brute" in " ".join(finding.tags):
            return None  # re-running would send another burst of codes
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- C2.13 default / demo accounts ------------------------------------------------------

    def _default_candidates(self, rc: RunContext) -> list[Credential]:
        out: list[Credential] = []
        seen: set[tuple[str, str]] = set()
        domain = _mail_domain(rc)
        for user, pw in DEFAULT_LOGINS:
            for ident in (user, f"{user}@{domain}" if domain and user in _DEFAULT_EMAIL_USERS else None):
                if ident and (ident, pw) not in seen:
                    seen.add((ident, pw))
                    out.append(Credential("user", ident, pw))
        return out

    async def _default_accounts(self, rc: RunContext) -> list[FindingDraft]:
        candidates = self._default_candidates(rc)
        with isolated_jar(rc):  # logged out; the session other checks share stays as it was
            try:
                probe = await prepare_login(rc, "C2.13", candidates[0])
            except LoginUnavailableError as e:
                rc.partial("C2.13", f"{e.detail}; default-account check not run")
                return []
            url = probe.url
            if looks_destructive(url):
                rc.partial("C2.13", "the login posts to a destructive-looking URL; default-account check not run")
                return []
            intent = ActionIntent(
                check_id="C2.13", method="POST", url=url,
                what=f"Try {len(candidates)} well-known default/demo login(s) (admin/admin, admin/password, ...)",
                risk="A few known default credential pairs against the login; not a brute-force run, but it is a "
                     "login attempt against accounts that may not be ours.",
                effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=True, repeat=len(candidates) + 1,
            )  # fmt: skip
            if not await rc.gate.authorize(intent):
                return []  # the orchestrator records the skip with the gate's reason

            out: list[FindingDraft] = []
            for cred in candidates:
                rc.http.cookies.clear()
                try:
                    p = await prepare_login(rc, "C2.13", cred)
                except LoginUnavailableError:
                    break
                if p.url != url:
                    break  # the approval covers one login URL only
                s = await send_prepared(rc, "C2.13", cred, p, label="default-account attempt")
                if s.authenticated:
                    out.append(self._default_finding(rc, url, cred, s))
                    if len(out) >= 3:
                        break
            if not out:
                rc.note("C2.13", f"none of {len(candidates)} well-known default/demo logins worked")
            return out

    def _default_finding(self, rc: RunContext, url: str, cred: Credential, s: Session) -> FindingDraft:
        kind = "an email" if "@" in cred.username else "a username"
        return FindingDraft(
            title=f"A default/demo account is still active ({kind} login)",
            severity=Severity.HIGH, url=url,
            description="A well-known default or demo login was accepted. The exact credentials are not written here; "
                        "they are one of the standard pairs the check tries (admin/admin, admin/password, test/test "
                        "and similar). The run's audit log records which request was sent.",
            business_impact="Anyone who knows the usual defaults can log in. If the account has admin rights it means "
                            "full control of the shop; even a demo user account exposes whatever it can see.",
            recommendation="Remove or disable default, demo and seed accounts before go-live, and force a password "
                           "change on any that must stay. Never ship fixed credentials.",
            reproduction=(f"POST {url} with a standard default credential pair", "A session is returned"),
            evidence_ids=(s.evidence_id,) if s.evidence_id else (),
            tags=("default_credentials",),
        )  # fmt: skip

    # -- C2.11 password change without re-authentication ------------------------------------

    def _change_action(self, rc: RunContext) -> tuple[str, str] | None:
        """(method, url) of a password-change endpoint recon saw, or None. GET or POST."""
        base = origin(rc.scope.target)
        for e in rc.sitemap.endpoints:
            if {"change", "password"} <= path_words(e.path) and "{" not in e.path and e.method in (None, "GET", "POST", "PUT"):
                return (e.method or "POST", base + e.path)
        for f in rc.sitemap.forms:
            if "password_change" in f.kinds and f.action and f.action.startswith(base):
                return (f.method.upper(), f.action)
        return None

    async def _change_without_reauth(self, rc: RunContext) -> list[FindingDraft]:
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account with credentials set in the environment")
        action = self._change_action(rc)
        if action is None:
            raise NotApplicableError("recon found no password-change endpoint to test")
        method, url = action
        if looks_destructive(url):
            raise NotApplicableError("the password-change endpoint has a destructive-looking URL; not tested")
        cred = users[0]
        with isolated_jar(rc):
            s = await login_isolated(rc, cred, "C2.11")
            if not s.authenticated:
                rc.partial("C2.11", f"could not log in the test account ({s.detail or 'no session'}); not assessed")
                return []
            # "Change" the password to the value it already has, with no current-password field. Nothing
            # really changes, so this is safe even though it is a write. If re-auth were enforced, the
            # missing current password would make the server refuse it.
            resp = await self._send_change(rc, method, url, s, cred.password)
            if resp is None:
                rc.partial("C2.11", "the password-change request could not be sent (gate, scope or network)")
                return []
            if resp.status_code >= 400:
                rc.note("C2.11", f"the password-change endpoint refused the request without the current password "
                                 f"(HTTP {resp.status_code}); it appears to require re-authentication")  # fmt: skip
                return []
            if _REFUSED.search(answer(resp.text)[len(resp.text):]):
                rc.partial("C2.11", "the password-change request was answered without an error status, but the page seems to "
                                    "say it was refused; check by hand")  # fmt: skip
                return []
            ev = rc.evidence.record_http(resp, check_id="C2.11", label="password change without current password")
            return [FindingDraft(
                title="Password can be changed without confirming the current one",
                severity=Severity.HIGH, url=url,
                description="Logged in as the test account, a request that sets the password went through without the "
                            "current password (the new value was set to the existing one, so nothing actually "
                            f"changed). The endpoint answered HTTP {resp.status_code}.",
                business_impact="Anyone who gets a brief hold of a logged-in session - a shared computer, a stolen "
                                "cookie, a CSRF bug - can set a new password and lock the real owner out, a silent "
                                "account takeover. The same gap usually applies to changing the account's email.",
                recommendation="Require the current password (or a fresh re-authentication / step-up) before changing "
                               "the password or email, and email the old address when either changes.",
                reproduction=(f"Log in as the test account", f"{method} {url} with a new password and no current one",
                              "The change is accepted"),
                evidence_ids=(ev,) if ev else (),
                tags=("change_without_reauth",),
            )]  # fmt: skip

    async def _send_change(self, rc: RunContext, method: str, url: str, s: Session, new: str) -> httpx.Response | None:
        intent = ActionIntent(
            check_id="C2.11", method=method, url=url,
            what="Set the test account's password to its current value, with no current-password field",
            risk="Nothing should change, but the site may sign the account out elsewhere or email its owner."
                 + (" The password travels in the address, so the site's access log will hold it." if method == "GET" else ""),
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True, intrusive=True,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        headers = {"Accept": "application/json", **identity_headers(rc, s)}
        params = {"new": new, "repeat": new, "newPassword": new, "newPasswordRepeat": new, "password_new": new, "password_conf": new}
        # On a site in another language, also its own names for the new password. Never the current one's.
        for form in rc.sitemap.forms:
            if form.action == url and "password_change" in form.kinds:
                params |= {x.name: new for x in form.fields if x.type == "password" and x.name
                           and {"new", "repeat", "confirm"} & set(translate(x.name).split())}  # fmt: skip
        try:
            if method == "GET":
                return await rc.http.request("GET", url, params=params, headers=headers,
                                             follow_redirects=False, extensions=tag("C2.11"))  # fmt: skip
            return await rc.http.request(method, url, data=params, headers=headers,
                                         follow_redirects=False, extensions=tag("C2.11"))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None

    # -- C2.4 password reset ----------------------------------------------------------------

    def _reset_endpoint(self, rc: RunContext) -> str | None:
        base = origin(rc.scope.target)
        flow = rc.sitemap.flow("password_reset")
        for ep in flow.endpoints if flow else []:  # "METHOD /path"
            method, _, path = ep.partition(" ")
            if method.upper() == "POST" and any(w in with_english(path).lower() for w in ("reset", "forgot", "recover")):
                return base + path
        for f in rc.sitemap.forms:
            if "password_reset" in f.kinds and f.action and f.method.upper() == "POST" and f.action.startswith(base):
                return f.action
        return None

    def _inbox(self, rc: RunContext) -> TestInbox | None:
        if isinstance(got := rc.scratch.get("inbox"), object) and hasattr(got, "wait_for"):
            return got  # type: ignore[return-value]
        cfg = getattr(rc.scope, "test_inbox", None)
        if cfg is None:
            return None
        from seccheck.lab.inbox import TestInbox

        return TestInbox(cfg.api_url)

    async def _password_reset(self, rc: RunContext) -> list[FindingDraft]:
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account with credentials set in the environment")
        url = self._reset_endpoint(rc)
        if url is None:
            raise NotApplicableError("recon found no email-based password-reset endpoint to test")
        inbox = self._inbox(rc)
        if inbox is None:
            raise NotApplicableError("no test_inbox is configured, so the reset email can't be read")
        account = users[0]
        domain = _mail_domain(rc)
        if domain and "@" in account.username and not account.username.lower().endswith("@" + domain.lower()):
            rc.note("C2.4", "the test account's email is not in the test inbox domain; reset mail may not arrive")
        try:
            return await self._reset_probe(rc, url, account, inbox)
        finally:
            if rc.scratch.get("inbox") is not inbox:
                await inbox.aclose()

    async def _reset_probe(self, rc: RunContext, url: str, account: Credential, inbox: TestInbox) -> list[FindingDraft]:
        links: list[str] = []
        evidence: list[str] = []
        poisoned = False
        for i in range(2):  # two resets, to compare the tokens
            before = {m.id for m in await inbox.messages(account.username)}
            host = ATTACKER_HOST if i == 0 else None  # forge the Host once, to test reset-link poisoning
            resp = await self._trigger_reset(rc, url, account, host)
            if resp is None:
                rc.partial("C2.4", "a reset request could not be sent (gate, scope or network); not fully assessed")
                break
            evidence.append(rc.evidence.record_http(resp, check_id="C2.4", label=f"reset request {i + 1}"))
            fresh = [m for m in await inbox.wait_for(account.username, count=len(before) + 1, timeout=20)
                     if m.id not in before]  # fmt: skip
            if not fresh:
                rc.partial("C2.4", "no reset email arrived in the test inbox within the timeout; not fully assessed")
                break
            body = await inbox.body(fresh[-1].id)
            link = next((u for u in _URL_IN_TEXT.findall(body) if "reset" in with_english(u).lower() or _TOKEN_IN_URL.search(u)), "")
            links.append(link)
            if host and link and (urlsplit(link).hostname or "").lower() == host:
                poisoned = True

        out: list[FindingDraft] = []
        if poisoned:
            out.append(self._reset_finding(
                "Password-reset link is built from the Host header (host-header poisoning)", Severity.HIGH, url,
                f"When the reset was requested with a forged Host header ({ATTACKER_HOST}), the reset link in the "
                "email pointed at that attacker-chosen host. An attacker can trigger a reset for a victim and have "
                "the victim's reset link (with its token) sent to a server the attacker controls.",
                "An attacker can take over any account whose owner opens the reset email, without ever seeing the "
                "token themselves.",
                "Build reset links from a fixed, configured site URL, never from the incoming Host or "
                "X-Forwarded-Host header.", evidence, ("weak_password_reset", "host_header_poisoning"),
            ))
        tokens = [self._token_of(l) for l in links if l]
        tokens = [t for t in tokens if t]
        if len(tokens) == 2 and tokens[0] == tokens[1]:
            out.append(self._reset_finding(
                "Password-reset token is the same every time", Severity.HIGH, url,
                "Two reset requests for the same account produced the same token, so the token is tied to the account "
                "rather than to a single request. A token that leaked once (an old email, a log) keeps working.",
                "A reset token that doesn't change can be reused long after it was issued, helping account takeover.",
                "Issue a fresh, single-use token for every reset request and invalidate older ones.",
                evidence, ("weak_password_reset", "reset_token_reuse"),
            ))
        elif tokens and (weak := self._weak_token(tokens[0])):
            out.append(self._reset_finding(
                "Password-reset token is weak", Severity.HIGH, url,
                f"The reset token looks guessable: {weak}. Guessable or short-lived-only tokens let an attacker try "
                "values until one works.",
                "An attacker can guess or brute-force reset tokens and take over accounts.",
                "Use a long (128-bit+) random token, single-use and short-lived, compared in constant time.",
                evidence, ("weak_password_reset",),
            ))
        if not out and (links or evidence):
            rc.note("C2.4", "a reset email arrived; its token looks long and random, is different each time, and the "
                            "link host was not taken from the Host header (reuse-after-use and expiry are not tested, "
                            "because the reset is never completed)")  # fmt: skip
        return out

    async def _trigger_reset(
        self, rc: RunContext, url: str, account: Credential, host: str | None, check_id: str = "C2.4"
    ) -> httpx.Response | None:
        intent = ActionIntent(
            check_id=check_id, method="POST", url=url,
            what=f"Request a password reset for the test account {account.username}",
            risk="Sends a reset email to our own test inbox; the reset is not completed, so the password is unchanged.",
            effects=frozenset({Effect.WRITE, Effect.SEND}), own_test_data=True, reversible=True,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        headers = {"Content-Type": "application/json"}
        if host:
            headers["Host"] = host
            headers["X-Forwarded-Host"] = host
        try:
            return await rc.http.request("POST", url, json={"email": account.username}, headers=headers,
                                         follow_redirects=True, extensions=tag(check_id))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None

    @staticmethod
    def _token_of(link: str) -> str:
        if m := _TOKEN_IN_URL.search(link):
            return m.group(1)
        if m := _TOKENISH_PATH.search(urlsplit(link).path):
            return m.group(1)
        return ""

    @staticmethod
    def _weak_token(token: str) -> str | None:
        if len(token) < 16:
            return f"only {len(token)} characters long"
        if token.isdigit():
            return "made only of digits"
        if re.fullmatch(r"[0-9a-f]+", token) and len(token) < 24:
            return "a short hex string"
        return None

    def _reset_finding(self, title: str, sev: Severity, url: str, desc: str, impact: str, fix: str,
                       ev: list[str], tags: tuple[str, ...]) -> FindingDraft:  # fmt: skip
        return FindingDraft(
            title=title, severity=sev, url=url, description=desc, business_impact=impact, recommendation=fix,
            reproduction=("Request a password reset for a test account", "Read the reset email", "Inspect the link and token"),
            evidence_ids=tuple(e for e in ev if e), tags=tags,
        )  # fmt: skip

    # -- C2.5 2FA / OTP ---------------------------------------------------------------------

    def _otp_endpoint(self, rc: RunContext) -> str | None:
        base = origin(rc.scope.target)
        flow = rc.sitemap.flow("otp")
        found = []
        for ep in flow.endpoints if flow else []:
            method, _, path = ep.partition(" ")
            if method.upper() == "POST" and (any(w in with_english(path).lower() for w in ("otp", "2fa", "totp", "verify", "mfa"))
                                             or "code" in translate(path)) \
                    and not _OTP_MANAGE.search(words(path)):  # fmt: skip
                found.append(path)
        found.sort(key=lambda p: not _OTP_VERIFY.search(words(p)))  # stable: the one that checks a code comes first
        return base + found[0] if found else None

    async def _otp(self, rc: RunContext) -> list[FindingDraft]:
        url = self._otp_endpoint(rc)
        if url is None:
            raise NotApplicableError("recon found no one-time-code verify endpoint to test")
        if looks_destructive(url):
            raise NotApplicableError("the OTP endpoint has a destructive-looking URL; not tested")
        ticket = f"seccheck-{secrets.token_hex(6)}"  # a throwaway login ticket / identifier, never a real account
        intent = ActionIntent(
            check_id="C2.5", method="POST", url=url,
            what=f"Send {OTP_ATTEMPTS} wrong one-time codes for a throwaway identifier to see if the step throttles",
            risk="Repeated wrong OTP codes against the verify endpoint, for a throwaway ticket, not a real account.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True, repeat=OTP_ATTEMPTS,
            intrusive=True,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        statuses: list[int] = []
        first_ev = last_ev = None
        leaked = judged = False
        limit: int | None = None
        for i in range(OTP_ATTEMPTS):
            code = f"{secrets.randbelow(900000) + 100000}"  # a random 6-digit guess
            try:
                resp = await rc.http.request("POST", url, json={"tmpToken": ticket, "token": code, "totpToken": code},
                                             headers={"Content-Type": "application/json"},
                                             follow_redirects=False, extensions=tag("C2.5"))  # fmt: skip
            except (OutOfScopeError, httpx.HTTPError):
                break
            statuses.append(resp.status_code)
            limit = limit or announced_limit(resp)
            # A refusal that never mentions the code may be about our made-up login ticket instead.
            judged = judged or resp.status_code < 400 or self._code_rejected(resp)
            if i == 0:
                first_ev = rc.evidence.record_http(resp, check_id="C2.5", label="OTP: first wrong code")
                leaked = self._otp_in_body(resp)
            last_ev = rc.evidence.record_http(resp, check_id="C2.5", label=f"OTP: attempt {i + 1}")

        out: list[FindingDraft] = []
        if leaked:
            out.append(FindingDraft(
                title="One-time code is returned in the server's response", severity=Severity.HIGH, url=url,
                description="The response to the OTP step contains the one-time code itself, so anyone who can see the "
                            "response (not just the phone or authenticator) has the code.",
                business_impact="The second factor gives no protection: an attacker with the password reads the code "
                                "straight from the response.",
                recommendation="Never send the OTP back to the client; deliver it only out of band (SMS, email, "
                               "authenticator) and compare it server-side.",
                reproduction=(f"POST {url} to start the OTP step", "The code appears in the response body"),
                evidence_ids=(first_ev,) if first_ev else (), tags=("otp_bypass", "otp_in_response"),
            ))  # fmt: skip
        throttled = any(s in (429, 423) for s in statuses)
        limited = limit is not None and limit <= OTP_LIMIT_OK
        if not throttled and not limited and judged and len(statuses) >= OTP_ATTEMPTS:
            out.append(FindingDraft(
                title="One-time codes can be guessed without limit", severity=Severity.HIGH, url=url,
                description=f"{len(statuses)} wrong codes in quick succession all got the same response "
                            f"(status {sorted(set(statuses))}); none was rate-limited or locked. A short numeric code "
                            "with no limit can be brute-forced.",
                business_impact="The second factor can be brute-forced, so it stops no one who has the password.",
                recommendation="Rate-limit and lock the OTP step per account, expire codes quickly, and invalidate a "
                               "code after a few wrong tries.",
                reproduction=(f"Send many wrong codes to {url}", "None is throttled"),
                evidence_ids=tuple(e for e in (first_ev, last_ev) if e), tags=("otp_bypass", "otp_brute_force"),
            ))  # fmt: skip
        elif throttled:
            rc.note("C2.5", f"the OTP verify step began refusing attempts (status {sorted(set(statuses))}) within "
                            f"{len(statuses)} tries")  # fmt: skip
        elif limited:
            rc.note("C2.5", f"the OTP verify step announces a limit of {limit} requests per window in its rate-limit headers; "
                            "the limit itself was not reached")  # fmt: skip
        elif statuses and not judged:
            rc.partial("C2.5", f"the OTP verify step refused every request (status {sorted(set(statuses))}) without saying the "
                               "code was wrong, probably because the test uses a made-up login ticket; whether codes can be "
                               "guessed was not assessed")  # fmt: skip
        elif not statuses:
            rc.partial("C2.5", "no OTP attempt completed; the second factor was not assessed")
        return out

    @staticmethod
    def _code_rejected(resp: httpx.Response) -> bool:
        if "html" in resp.headers.get("content-type", "").lower():
            return False  # an error page; its scripts and styles say "code" for other reasons
        return bool(_CODE_REJECTED.search(answer(resp.text[:2000])))

    @staticmethod
    def _otp_in_body(resp: httpx.Response) -> bool:
        ct = resp.headers.get("content-type", "").lower()
        if "json" not in ct and "text" not in ct:
            return False
        body = resp.text[:20000]
        for m in _OTP_IN_TEXT.finditer(body):
            start = max(0, m.start() - 40)
            if re.search(r"otp|code|token|2fa|totp|one.?time", with_english(body[start:m.start()]), re.I):
                return True
        return False
