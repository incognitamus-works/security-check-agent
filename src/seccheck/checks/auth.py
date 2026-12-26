"""C2 authentication checks (B10), built on the gated-login foundation (``auth_session``).

Covered here, the production-safer part of C2:

* **C2.6 Session handling** - after a login, are the session cookie's flags set
  (Secure, HttpOnly, SameSite), or is the bearer token handed to client-side JS
  where any XSS can read it?
* **C2.10 JWT flaws** - if login returns a JWT, read its header/payload locally
  (no forged token is sent) and report a missing or very long expiry, or a
  dangerous ``alg``.
* **C2.3 User enumeration** - does a failed login for an existing account look
  different from one for an account that does not exist?
* **C2.1 Brute-force protection** - does the login endpoint throttle, lock or
  challenge after repeated failures? Measured against a throwaway identifier so
  the run's own test account is never locked out. Capped and gated.

The rest of C2 is in ``account`` (C2.4, C2.5, C2.11, C2.13), ``new_accounts``
(C2.7, C2.9, C2.12, C2.14) and ``oauth`` (C2.8). Whether a logout ends the
session isn't tested. Every request that writes goes through the gate; the site's responses
are quoted as data, never acted on (R11).
"""

from __future__ import annotations

import re
import secrets
from typing import Any

import httpx

from seccheck.checks._common import origin
from seccheck.checks.auth_session import (
    Credential,
    LoginUnavailableError,
    attempt_login,
    credentials,
    decode_jwt,
    isolated_jar,
    login,
    login_url,
    prepare_login,
    send_login,
)
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import answer
from seccheck.models.findings import Finding, Severity
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, UngatedActionError

# How many failed attempts C2.1 sends before concluding there is no throttling. Kept small on purpose.
BRUTE_FORCE_ATTEMPTS = 6
# A JWT lifetime longer than this (seconds) is called out. One day.
LONG_JWT_LIFETIME_S = 24 * 3600
# Sites with a login form often announce a lockout in the page and still answer 200.
_THROTTLE_RE = re.compile(
    r"too many|rate.?limit|try again (?:in|later)|(?:account|login)[^.<]{0,40}(?:locked|blocked)|temporarily|captcha", re.I
)


def _https(rc: RunContext) -> bool:
    return rc.scope.target.lower().startswith("https://")


class AuthModule(CheckModule):
    check_ids = ("C2.1", "C2.3", "C2.6", "C2.10")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C2.6":
            return await self._session_handling(rc)
        if check_id == "C2.10":
            return await self._jwt(rc)
        if check_id == "C2.3":
            return await self._enumeration(rc)
        if check_id == "C2.1":
            return await self._brute_force(rc)
        return []

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id == "C2.1":
            return None  # re-running would send another burst of attempts; left unverified on purpose
        again = await self.run(check_id, rc)
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- a session the authenticated checks share -------------------------------------------

    async def _user_session(self, rc: RunContext):
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account with credentials set in the environment")
        return await login(rc, users[0])

    # -- C2.6 session handling --------------------------------------------------------------

    async def _session_handling(self, rc: RunContext) -> list[FindingDraft]:
        session = await self._user_session(rc)
        if not session.authenticated:
            rc.partial("C2.6", f"could not establish a session ({session.detail or 'login did not return one'}); "
                            "session-cookie checks need a working login")  # fmt: skip
            return []

        out: list[FindingDraft] = []
        url = login_url(rc)
        for ck in session.set_cookies:
            problems = []
            if _https(rc) and not ck["secure"]:
                problems.append("no Secure flag (the cookie can be sent over plain HTTP)")
            if not ck["http_only"]:
                problems.append("no HttpOnly flag (client-side JavaScript can read it, so any XSS can steal the session)")
            if not ck["same_site"]:
                problems.append("no SameSite attribute (it rides on cross-site requests, easing CSRF)")
            if not problems:
                continue
            sev = Severity.MEDIUM if any("HttpOnly" in p for p in problems) else Severity.LOW
            tags = ("session_cookie_readable",) if any("HttpOnly" in p for p in problems) else ()
            out.append(FindingDraft(
                title=f"Session cookie '{ck['name']}' is missing protective flags",
                severity=sev, url=url,
                description=f"After a normal login the session cookie '{ck['name']}' was set with: "
                            + "; ".join(problems) + ".",
                business_impact="A session cookie without these flags is easier to steal or misuse, which can lead to "
                                "account takeover.",
                recommendation="Set Secure, HttpOnly and SameSite (Lax or Strict) on session cookies.",
                reproduction=(f"POST {url} with valid test-account credentials", f"Inspect the Set-Cookie header for '{ck['name']}'"),
                evidence_ids=(session.evidence_id,) if session.evidence_id else (),
                tags=tags,
            ))  # fmt: skip

        if session.token is not None and session.token_source.startswith("body:"):
            out.append(FindingDraft(
                title="Bearer token is returned in the response body to client-side code",
                severity=Severity.MEDIUM, url=url,
                description="The login response hands the bearer token back in its body, so it is held by client-side "
                            "JavaScript rather than in an HttpOnly cookie.",
                business_impact="A token readable by JavaScript can be stolen by any cross-site scripting flaw, giving "
                                "an attacker the victim's session.",
                recommendation="Keep the session token in an HttpOnly, Secure, SameSite cookie instead of returning it "
                               "to client-side code.",
                reproduction=(f"POST {url} with valid test-account credentials", "Note the token in the response body"),
                evidence_ids=(session.evidence_id,) if session.evidence_id else (),
                tags=("session_cookie_readable",),
            ))  # fmt: skip
        return out

    # -- C2.10 JWT --------------------------------------------------------------------------

    async def _jwt(self, rc: RunContext) -> list[FindingDraft]:
        session = await self._user_session(rc)
        token = session.token
        if token is None:
            for name, value in rc.http.cookies.items():
                if decode_jwt(value):
                    token = value
                    break
        if token is None:
            raise NotApplicableError("no JWT was returned by the login, so there is nothing to inspect")
        decoded = decode_jwt(token)
        if decoded is None:
            raise NotApplicableError("the login token is not a readable JWT")

        url = login_url(rc)
        out: list[FindingDraft] = []
        alg = str(decoded.get("alg") or "").lower()
        if alg in ("none", ""):
            out.append(FindingDraft(
                title="JWT uses an unsigned algorithm (alg: none)",
                severity=Severity.CRITICAL, url=url,
                description="The JWT returned at login declares no signing algorithm, so its contents are not protected "
                            "by a signature.",
                business_impact="Anyone can forge a token (e.g. change the user id to an admin's) and be trusted.",
                recommendation="Sign tokens with a strong algorithm (e.g. RS256 or ES256) and reject 'none'.",
                reproduction=(f"POST {url} with valid test-account credentials", "Base64-decode the JWT header"),
                evidence_ids=(session.evidence_id,) if session.evidence_id else (),
                tags=("jwt_alg_none",),
            ))  # fmt: skip

        payload = decoded.get("payload") or {}
        exp, iat = payload.get("exp"), payload.get("iat")
        if not isinstance(exp, (int, float)):
            out.append(FindingDraft(
                title="JWT has no expiry (exp claim missing)",
                severity=Severity.HIGH, url=url,
                description="The login JWT carries no 'exp' claim, so as far as the token itself is concerned it never "
                            "expires.",
                business_impact="A leaked token stays valid indefinitely; there is no built-in cutoff.",
                recommendation="Add a short 'exp' claim and reject expired tokens server-side.",
                reproduction=(f"POST {url} with valid test-account credentials", "Base64-decode the JWT payload; note no 'exp'"),
                evidence_ids=(session.evidence_id,) if session.evidence_id else (),
                tags=("jwt_no_expiry",),
            ))  # fmt: skip
        elif isinstance(iat, (int, float)) and exp - iat > LONG_JWT_LIFETIME_S:
            hours = (exp - iat) / 3600
            out.append(FindingDraft(
                title="JWT lifetime is very long",
                severity=Severity.LOW, url=url,
                description=f"The login JWT is valid for about {hours:.0f} hours.",
                business_impact="A long-lived token widens the window in which a leaked token can be abused.",
                recommendation="Shorten token lifetime and use refresh tokens for longer sessions.",
                reproduction=(f"POST {url} with valid test-account credentials", "Compare the 'iat' and 'exp' claims"),
                evidence_ids=(session.evidence_id,) if session.evidence_id else (),
            ))  # fmt: skip
        if not out:
            rc.note("C2.10", f"login JWT uses alg={decoded.get('alg')!r} with an expiry; no structural flaw found "
                             "(signature strength and forged-token acceptance are not tested here)")  # fmt: skip
        return out

    # -- C2.3 user enumeration --------------------------------------------------------------

    async def _enumeration(self, rc: RunContext) -> list[FindingDraft]:
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account to compare an existing login against an unknown one")
        url = login_url(rc)
        existing = Credential("user", users[0].username, "wrong-" + secrets.token_hex(4))
        unknown = Credential("user", f"nobody-{secrets.token_hex(6)}@{self._mail_domain(rc)}", "wrong-" + secrets.token_hex(4))

        with isolated_jar(rc):  # these must not disturb the session the other checks share
            real = await attempt_login(rc, "C2.3", existing, url=url, label="enumeration: existing account, wrong password")
            rc.http.cookies.clear()
            fake = await attempt_login(rc, "C2.3", unknown, url=url, label="enumeration: unknown account, wrong password")
        if real.status is None or fake.status is None:  # a request couldn't be sent (gate/scope/network)
            rc.partial("C2.3", "could not send both comparison logins; enumeration not assessed")
            return []
        if real.status != fake.status:
            return [FindingDraft(
                title="Login reveals whether an account exists (different responses)",
                severity=Severity.MEDIUM, url=url,
                description=f"A failed login for an existing account answered HTTP {real.status}, while one for an "
                            f"account that does not exist answered HTTP {fake.status}. The difference tells an attacker "
                            "which usernames or emails are registered.",
                business_impact="Attackers can harvest valid accounts to target with credential stuffing, phishing or "
                                "password-reset abuse.",
                recommendation="Return an identical response (status, body and timing) whether or not the account "
                               "exists.",
                reproduction=(f"POST {url} with an existing email and a wrong password", f"POST {url} with a random email and a wrong password", "Compare the responses"),
                evidence_ids=tuple(e for e in (real.evidence_id, fake.evidence_id) if e),
                tags=("user_enumeration",),
            )]  # fmt: skip
        rc.note("C2.3", "a wrong-password login looked the same for an existing and an unknown account "
                        "(status compared; response-timing enumeration is not tested here)")  # fmt: skip
        return []

    def _mail_domain(self, rc: RunContext) -> str:
        inbox = getattr(rc.scope, "test_inbox", None)
        return getattr(inbox, "domain", None) or "example.test"

    # -- C2.1 brute-force protection --------------------------------------------------------

    async def _brute_force(self, rc: RunContext) -> list[FindingDraft]:
        if not credentials(rc, "user"):
            raise NotApplicableError("needs a user test account to confirm a login endpoint to probe")
        with isolated_jar(rc):  # logged out, and the session the other checks share stays as it was
            return await self._failed_burst(rc)

    async def _failed_burst(self, rc: RunContext) -> list[FindingDraft]:
        throwaway = f"bruteprobe-{secrets.token_hex(6)}@{self._mail_domain(rc)}"

        def guess() -> Credential:
            return Credential("user", throwaway, "wrong-" + secrets.token_hex(4))

        try:
            prepared = await prepare_login(rc, "C2.1", guess())
        except LoginUnavailableError as e:
            rc.partial("C2.1", f"{e.detail}; brute-force protection not assessed")
            return []
        url = prepared.url
        intent = ActionIntent(
            check_id="C2.1", method="POST", url=url,
            what=f"Send {BRUTE_FORCE_ATTEMPTS} failed login attempts for a throwaway address to see if the endpoint throttles",
            risk="Repeated failed logins against a login endpoint; uses a throwaway identifier so no real account is "
                 "locked out.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=True, repeat=BRUTE_FORCE_ATTEMPTS,
            intrusive=True,
        )
        if not await rc.gate.authorize(intent):
            return []  # the orchestrator records the skip with the gate's reason

        statuses: list[int] = []
        first_ev = last_ev = None
        first_text = ""
        throttled = False
        for i in range(BRUTE_FORCE_ATTEMPTS):
            try:
                if i:  # a form needs a fresh CSRF token for each attempt
                    prepared = await prepare_login(rc, "C2.1", guess())
                    if prepared.url != url:
                        break  # the approval covers one URL only
                resp = await send_login(rc, "C2.1", prepared)
            except LoginUnavailableError as e:
                if e.status is not None and e.status < 500:  # it loaded before; now it refuses us
                    statuses.append(e.status)
                    throttled = True
                break
            except (OutOfScopeError, UngatedActionError, httpx.HTTPError):  # stop here and judge what we have
                break
            statuses.append(resp.status_code)
            if i == 0:
                first_text = resp.text
                first_ev = rc.evidence.record_http(resp, check_id="C2.1", label="brute-force: first attempt")
            elif _THROTTLE_RE.search(answer(resp.text)) and not _THROTTLE_RE.search(answer(first_text)):
                throttled = True
            last_ev = rc.evidence.record_http(resp, check_id="C2.1", label=f"brute-force: attempt {i + 1}")

        throttled = throttled or any(s in (429, 423) for s in statuses)
        if not statuses:
            rc.partial("C2.1", "no attempts completed; brute-force protection not assessed")
            return []
        if throttled:
            rc.note("C2.1", f"the login endpoint began refusing or slowing attempts (status {sorted(set(statuses))}) within "
                            f"{len(statuses)} tries")  # fmt: skip
            return []
        if len(statuses) < BRUTE_FORCE_ATTEMPTS:  # too few tries to say there is no limit
            rc.partial("C2.1", f"only {len(statuses)} of {BRUTE_FORCE_ATTEMPTS} attempts could be sent; "
                            "brute-force protection not assessed")  # fmt: skip
            return []
        return [FindingDraft(
            title="Login endpoint does not throttle repeated failed attempts",
            severity=Severity.HIGH, url=url,
            description=f"{len(statuses)} failed login attempts in quick succession all got the same response "
                        f"(status {sorted(set(statuses))}); none was rate-limited, delayed, locked or challenged.",
            business_impact="Without throttling, attackers can brute-force passwords and run credential-stuffing at "
                            "scale, leading to account takeover.",
            recommendation="Add rate limiting and progressive backoff or lockout on the login endpoint, per account and "
                           "per IP, plus a CAPTCHA after repeated failures.",
            reproduction=(f"Send several failed logins to {url}", "Observe that none is throttled"),
            evidence_ids=tuple(e for e in (first_ev, last_ev) if e),
            tags=("no_login_rate_limit",),
        )]  # fmt: skip
