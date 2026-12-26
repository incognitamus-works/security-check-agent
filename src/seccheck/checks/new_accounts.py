"""C2 checks that need an account nothing else depends on (B17c part 1).

* **C2.7 Password policy** - does sign-up accept ``123456``, or a longer password that is on every list of
  common ones? A sign-up with a strong password comes first: only if that works does a refusal mean anything.
* **C2.9 Registration abuse** - are several sign-ups in a row taken without a limit or a challenge, and can an
  account be used although its address was never confirmed?
* **C2.12 Old sessions after a password change** - two logins of one throwaway account; one changes the
  password; does the other still work?
* **C2.14 Password storage, seen from outside** - does a page, an API answer or an email contain the account's
  password, or an unsalted hash of it?

Safety: accounts are made by ``signup.py`` (each approved, capped per run, 3 on production). The password that
C2.12 changes is always a throwaway account's, never a configured test account's, so nothing the owner set up
stops working. C2.14 only reads, apart from one reset mail to our own inbox. Passwords stay in memory; findings
say what was found, never the value.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from seccheck.checks import signup
from seccheck.checks._common import fetch, origin
from seccheck.checks.access import _own_paths, safe_to_get
from seccheck.checks.account import AccountModule
from seccheck.checks.auth_session import (
    Credential,
    Session,
    credentials,
    decode_jwt,
    identity_headers,
    isolated_jar,
    login_isolated,
)
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.checks.login_form import _FormReader
from seccheck.language import with_english
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.recon.features import words
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.errors import UngatedActionError
from seccheck.safety.harm import looks_destructive

# Short and on every list; long enough for most length rules but still on every list.
WEAK_PASSWORDS = (("123456", "a six-digit password that is on every list of common passwords"),
                  ("password123", "a very common password that only passes a length rule"))  # fmt: skip
SIGNUPS_IN_A_ROW = 5  # C2.9 on staging; on production two, which is too few to call it unlimited
MAX_PAGES = 15  # C2.14: pages and API answers read
_ACCOUNT_WORDS = re.compile(r" (?:me|whoami|profile|account|accounts|user|users|settings|customer|customers|details) ")
_CURRENT = re.compile(r"current|old|existing", re.I)

NO_ACCOUNT = "no throwaway account could be made (sign-up not found, not approved, refused, or the cap was reached)"


class NewAccountModule(CheckModule):
    check_ids = ("C2.7", "C2.9", "C2.12", "C2.14")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C2.7":
            return await self._password_policy(rc)
        if check_id == "C2.9":
            return await self._registration_abuse(rc)
        if check_id == "C2.12":
            return await self._old_sessions(rc)
        return await self._password_storage(rc)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id in ("C2.7", "C2.9"):
            # Signing up again would leave more accounts behind. Logging in to the one that was made is proof enough.
            made = rc.scratch.get(f"{check_id}:proof:{finding.title}")
            if not isinstance(made, Credential) or not await signup.works(rc, check_id, made):
                return None
            return VerifyResult(True, note="the account made for this check can log in")
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- C2.7 password policy ---------------------------------------------------------------

    async def _password_policy(self, rc: RunContext) -> list[FindingDraft]:
        target = signup.signup_target(rc)
        if target is None:
            raise NotApplicableError("recon found no sign-up form or endpoint, so no password can be tried "
                                     "(question K8 of the config review asks the owner)")  # fmt: skip
        have_control = bool(signup.state(rc).good)
        room = signup.left(rc) if have_control else signup.left(rc) - 1
        weak = WEAK_PASSWORDS[: 1 if rc.scope.environment is Environment.PRODUCTION else 2][: max(room, 0)]
        if not weak:
            rc.partial("C2.7", "the cap on sign-ups per run was reached; password policy not assessed")
            return []
        if not await signup.approve(rc, "C2.7", target, len(weak) + (not have_control), "some with a weak password"):
            return []
        if not have_control:
            control = await signup.sign_up(rc, "C2.7", target, signup.new_credential(rc), "sign-up with a strong password")
            if not control.accepted:
                rc.partial("C2.7", f"a sign-up with a strong password did not work either ({control.detail}); not assessed")
                return []
        for password, why in weak:
            s = await signup.sign_up(rc, "C2.7", target, signup.new_credential(rc, password), "sign-up with a weak password")
            if s.throttled:
                rc.partial("C2.7", "sign-up began refusing requests before the weak passwords were judged")
                return []
            if s.accepted is None:
                rc.partial("C2.7", f"could not tell whether a sign-up with a weak password worked ({s.detail})")
                return []
            if not s.accepted:
                continue
            short = password == WEAK_PASSWORDS[0][0]
            title = "Sign-up accepts a trivial password" if short else "Sign-up accepts very common passwords"
            rc.scratch[f"C2.7:proof:{title}"] = s.credential
            return [FindingDraft(
                title=title, severity=Severity.MEDIUM if short else Severity.LOW, url=target.url,
                description=f"An account was created with {why} ('{password}')."
                            + ("" if short else " A six-digit one was refused, so only the length is checked."),
                business_impact="Customers who pick such a password lose their account to the first guess of an "
                                "automated attack, along with their orders, addresses and saved payment methods.",
                recommendation="Require at least 8 characters (12 is better) and refuse passwords from a list of common "
                               "and leaked ones. Check it on the server, not only in the form.",
                reproduction=(f"Sign up at {target.page or target.url} with the password '{password}'", "The account is created"),
                evidence_ids=(s.evidence_id,) if s.evidence_id else (), tags=("weak_password_policy",),
            )]  # fmt: skip
        rc.note("C2.7", f"{len(weak)} weak password(s) were refused at sign-up while a strong one was accepted")
        return []

    # -- C2.9 registration abuse ------------------------------------------------------------

    async def _registration_abuse(self, rc: RunContext) -> list[FindingDraft]:
        target = signup.signup_target(rc)
        if target is None:
            raise NotApplicableError("recon found no sign-up form or endpoint to test")
        prod = rc.scope.environment is Environment.PRODUCTION
        want = 2 if prod else SIGNUPS_IN_A_ROW
        st = signup.state(rc)
        need = min(want - len(st.tried), signup.left(rc))
        if need > 0:
            if not await signup.approve(rc, "C2.9", target, need, "to see if sign-ups are limited"):
                return []
            for i in range(need):
                s = await signup.sign_up(rc, "C2.9", target, signup.new_credential(rc), f"sign-up {i + 1} in a row")
                if s.throttled or not s.accepted:
                    break
        accepted = [s for s in st.tried if s.accepted]
        if not accepted:
            last = st.tried[-1].detail if st.tried else "none could be sent"
            rc.partial("C2.9", f"no sign-up went through ({last}); registration abuse not assessed")
            return []
        out: list[FindingDraft] = []
        limit = next((s.limit for s in st.tried if s.limit is not None), None)
        ev = tuple(dict.fromkeys(s.evidence_id for s in (accepted[0], accepted[-1]) if s.evidence_id))
        shown = " The page mentions a CAPTCHA, but these sign-ups went through without solving one." if any(
            s.captcha for s in accepted) else ""  # fmt: skip
        if any(s.throttled for s in st.tried):
            rc.note("C2.9", f"sign-up began refusing requests after {len(accepted)} account(s)")
        elif limit is not None and limit <= 100:
            rc.note("C2.9", f"sign-up announces a limit of {limit} requests per window; the limit was not reached")
        elif prod or len(accepted) < SIGNUPS_IN_A_ROW:
            rc.note("C2.9", f"{len(accepted)} sign-up(s) in a row were accepted without a limit or challenge; that is too "
                            "few to say there is none" + (" (at most 3 per run on production)" if prod else ""))  # fmt: skip
        else:
            title = "Many accounts can be created in a row without a limit or challenge"
            rc.scratch[f"C2.9:proof:{title}"] = accepted[-1].credential
            out.append(FindingDraft(
                title=title, severity=Severity.MEDIUM, url=target.url,
                description=f"{len(accepted)} accounts were created one after another by a script, from one address. No "
                            f"sign-up was refused, slowed down or challenged.{shown}",
                business_impact="Bots can create accounts in bulk: for fake reviews, to collect welcome offers, trials and "
                                "referral rewards many times over, and to fill the customer database with junk.",
                recommendation="Limit sign-ups per address and device, add a challenge that bots fail when many come in, "
                               "and give out welcome offers only after the email address is confirmed.",
                reproduction=(f"Send {len(accepted)} sign-ups to {target.url} in quick succession", "All are accepted"),
                evidence_ids=ev, tags=("no_signup_limit",),
            ))  # fmt: skip
        fresh = accepted[-1].credential
        if await signup.works(rc, "C2.9", fresh):
            title = "A new account works without confirming the email address"
            rc.scratch[f"C2.9:proof:{title}"] = fresh
            out.append(FindingDraft(
                title=title, severity=Severity.LOW, url=target.url,
                description="An account made with an address nobody confirmed could log in right away. (No link in a "
                            "confirmation mail was opened.) What such an account may do beyond logging in was not tested.",
                business_impact="People can register with someone else's address, or a made-up one. The real owner then "
                                "gets the mail, can't sign up, and orders have no reachable customer.",
                recommendation="Send a confirmation link and hold back orders, reviews and offers until it was opened.",
                reproduction=(f"Sign up at {target.page or target.url} with a new address", "Don't open any mail", "Log in"),
                evidence_ids=ev[-1:], tags=("unverified_email",),
            ))  # fmt: skip
        else:
            rc.note("C2.9", "a new account could not log in before its address was confirmed (or the login could not be read)")
        return out

    # -- C2.12 old sessions after a password change -------------------------------------------

    async def _old_sessions(self, rc: RunContext) -> list[FindingDraft]:
        action = AccountModule()._change_action(rc)
        if action is None:
            raise NotApplicableError("recon found no password-change form or endpoint")
        method, url = action
        if looks_destructive(url):
            raise NotApplicableError("the password-change address looks destructive; not tested")
        if signup.signup_target(rc) is None and not signup.state(rc).good:
            raise NotApplicableError("needs a throwaway account whose password may be changed, and recon found no sign-up "
                                     "(question K10 of the config review asks the owner)")  # fmt: skip
        cred = await signup.throwaway(rc, "C2.12")
        if cred is None:
            rc.partial("C2.12", f"{NO_ACCOUNT}; not assessed")
            return []
        with isolated_jar(rc):
            old = await signup.log_in(rc, "C2.12", cred)
            new = await signup.log_in(rc, "C2.12", cred)
            if not (old.authenticated and new.authenticated):
                rc.partial("C2.12", f"the throwaway account could not log in twice ({new.detail or old.detail}); not assessed")
                return []
            probe = await self._session_probe(rc, old)
            if probe is None:
                rc.partial("C2.12", "found no page or API that answers differently when logged in, so a session can't be tested")
                return []
            changed = signup.new_credential(rc).password
            resp = await self._change_password(rc, method, url, new, cred.password, changed)
            fresh = Credential(cred.role, cred.username, changed)
            if resp is None or not await signup.works(rc, "C2.12", fresh):
                said = f"HTTP {resp.status_code}" if resp is not None else "not sent"
                rc.partial("C2.12", f"the throwaway account's password could not be changed ({said}); not assessed")
                return []
            signup.state(rc).good[0].credential = fresh
            after = await fetch(rc, "C2.12", probe, headers=self._headers(rc, old), follow=False)
            anon = await fetch(rc, "C2.12", probe, headers=self._headers(rc, None), follow=False)
            if after is None or anon is None:
                rc.partial("C2.12", "the old session could not be tried after the change; not assessed")
                return []
            if not self._logged_in_answer(after, anon):
                rc.note("C2.12", "a session from before the password change no longer worked after it")
                return []
            ev = rc.evidence.record_http(after, check_id="C2.12", label="old session after the password change")
            return [FindingDraft(
                title="Old sessions keep working after a password change", severity=Severity.MEDIUM, url=url,
                description="A throwaway account was logged in twice. After one login changed the password, the other one, "
                            f"which knew only the old password, still got its data from {probe}. (\"Remember me\" cookies "
                            "and API keys were not tested separately.)",
                business_impact="A customer who changes the password because someone got into the account does not get rid of "
                                "the intruder, who stays logged in.",
                recommendation="End all other sessions and revoke all tokens when the password changes or is reset. For "
                               "JWTs, store a per-user version or the time of the last change and check it.",
                reproduction=("Log in twice with the same account", "Change the password in one of them",
                              f"Request {probe} with the other: it still answers"),
                evidence_ids=(ev,) if ev else (), tags=("sessions_survive_password_change",),
            )]  # fmt: skip

    @staticmethod
    def _headers(rc: RunContext, s: Session | None) -> dict[str, str]:
        return {"Accept": "application/json, text/html;q=0.9", **identity_headers(rc, s)}

    @staticmethod
    def _logged_in_answer(mine: httpx.Response, anon: httpx.Response) -> bool:
        """``mine`` is a real answer that a visitor doesn't get. A page that only differs in small ways (a token) is not."""
        if mine.status_code != 200:
            return False
        return anon.status_code != 200 or abs(len(mine.content) - len(anon.content)) > max(20, len(anon.content) * 0.02)

    async def _session_probe(self, rc: RunContext, s: Session) -> str | None:
        """A page or API that shows whether a session is alive: 200 when logged in, clearly different when not."""
        for url in account_urls(rc, s)[:MAX_PAGES]:
            mine = await fetch(rc, "C2.12", url, headers=self._headers(rc, s), follow=False)
            if mine is None or mine.status_code != 200:
                continue
            anon = await fetch(rc, "C2.12", url, headers=self._headers(rc, None), follow=False)
            if anon is not None and self._logged_in_answer(mine, anon):
                return url
        return None

    async def _change_password(
        self, rc: RunContext, method: str, url: str, s: Session, current: str, new: str
    ) -> httpx.Response | None:
        headers = self._headers(rc, s)
        form = next((f for f in rc.sitemap.forms if "password_change" in f.kinds and f.action == url and f.action), None)
        kw: dict[str, Any] = {}
        if form is not None:
            page = await fetch(rc, "C2.12", form.page, headers=headers)
            pairs = self._change_fields(page, url, current, new) if page is not None else None
            if not pairs:
                return None
            headers |= {"Origin": origin(url), "Referer": form.page}
            if method == "GET":
                kw["params"] = pairs
            else:
                kw["content"] = urlencode(pairs)
                headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = {"current": current, "currentPassword": current, "oldPassword": current, "current_password": current,
                    "new": new, "newPassword": new, "new_password": new, "password": new, "repeat": new,
                    "newPasswordRepeat": new, "confirmPassword": new, "password_confirmation": new}  # fmt: skip
            kw["params" if method == "GET" else "json"] = body
        intent_url = str(httpx.URL(url, params=kw["params"])) if "params" in kw else url
        if not await rc.gate.authorize(ActionIntent(
            check_id="C2.12", method=method, url=intent_url,
            what="Change the password of the run's own throwaway account",
            risk="Only the throwaway account this run signed up is affected; no configured test account is touched.",
            effects=frozenset({Effect.WRITE, Effect.SEND}), own_test_data=True, reversible=True,
        )):  # fmt: skip
            return None
        try:
            return await rc.http.request(method, url, headers=headers, follow_redirects=True, extensions=tag("C2.12"), **kw)
        except (OutOfScopeError, UngatedActionError, httpx.HTTPError):
            return None

    @staticmethod
    def _change_fields(page: httpx.Response, url: str, current: str, new: str) -> list[tuple[str, str]] | None:
        reader = _FormReader()
        reader.feed(page.text)
        reader.close()
        for attrs, fields in reader.forms:
            action = urljoin(str(page.url), attrs.get("action", "").strip() or str(page.url))
            passwords = [f for f in fields if f.type == "password" and f.name]
            if urlsplit(action).path != urlsplit(url).path or not passwords:
                continue
            old = next((f for f in passwords if _CURRENT.search(with_english(f.name))), passwords[0] if len(passwords) >= 3 else None)
            return [(f.name, (current if f is old else new) if f.type == "password" else f.value) for f in fields if f.name]
        return None

    # -- C2.14 password storage, from outside ---------------------------------------------------

    async def _password_storage(self, rc: RunContext) -> list[FindingDraft]:
        users = credentials(rc, "user")
        cred = await signup.throwaway(rc, "C2.14") or (users[0] if users else None)
        if cred is None:
            raise NotApplicableError("needs a test account, or a sign-up to make one")
        own = signup.state(rc).good
        mine = bool(own) and cred == own[0].credential
        out: list[FindingDraft] = []
        plain = _searchable(cred.password)
        with isolated_jar(rc):
            s = await signup.log_in(rc, "C2.14", cred) if mine else await login_isolated(rc, cred, "C2.14")
            if s.authenticated:
                out += await self._search_answers(rc, cred, s, plain)
            else:
                rc.partial("C2.14", f"could not log in ({s.detail or 'no session'}); API answers not searched for the password")
        if plain:
            out += await self._search_mail(rc, cred)
        else:
            rc.partial("C2.14", "the test account's password is an ordinary word, so finding it in a text proves nothing; "
                                "only hashes of it were searched for")  # fmt: skip
        if not out:
            rc.note("C2.14", "no answer or email held the account's password or a plain hash of it. How passwords are "
                             "stored can't be seen from outside; the config review (K1) asks")  # fmt: skip
        return out

    async def _search_answers(self, rc: RunContext, cred: Credential, s: Session, plain: bool) -> list[FindingDraft]:
        hashes = {h: name for name, h in _hashes(cred.password).items()}
        seen: list[tuple[str, str, str | None]] = [("the login answer", s.text, s.evidence_id)]
        if s.token and (jwt := decode_jwt(s.token)):
            seen.append(("the login token (a JWT, which anyone can decode)", json.dumps(jwt["payload"]), s.evidence_id))
        responses: dict[str, httpx.Response] = {}
        for url in account_urls(rc, s)[:MAX_PAGES]:
            r = await fetch(rc, "C2.14", url, headers=self._headers(rc, s))
            if r is not None and r.status_code == 200:
                responses[url] = r
                seen.append((url, r.text[:500_000], None))
        out: list[FindingDraft] = []
        for where, text, ev in seen:
            low = text.lower()
            if name := next((n for h, n in hashes.items() if h.lower() in low), None):
                if where in responses:
                    ev = rc.evidence.record_http(responses[where], check_id="C2.14", label="answer with a password hash")
                out.append(FindingDraft(
                    title="An unsalted password hash is sent to the browser", severity=Severity.HIGH,
                    url=where if where in responses else None,
                    description=f"The {name} hash of the test account's password was found in {where}. It is the plain hash "
                                "of the password alone, so passwords are stored without a salt and with a fast function.",
                    business_impact="Such hashes are turned back into passwords in seconds with ready-made tables. Anyone who "
                                    "gets hold of one answer, or of the database, has the customers' passwords, which many "
                                    "also use elsewhere.",
                    recommendation="Never send password data to a client. Store passwords with argon2id, scrypt or bcrypt, "
                                   "which salt each one, and re-hash the existing ones at the next login.",
                    reproduction=("Log in as a test account whose password you know", f"Read {where}",
                                  f"Compare with the {name} hash of the password"),
                    evidence_ids=(ev,) if ev else (), tags=("weak_password_storage", "password_hash_exposed"),
                ))  # fmt: skip
                break
        for where, text, ev in seen if plain else []:
            if not any(v in text for v in {cred.password, html.escape(cred.password), json.dumps(cred.password)[1:-1]}):
                continue
            stored = where in responses  # the request didn't contain it, so the site knew it
            if stored:
                ev = rc.evidence.record_http(responses[where], check_id="C2.14", label="answer with the password in it")
            out.append(FindingDraft(
                title="The site can read stored passwords" if stored else "The login answer repeats the password",
                severity=Severity.HIGH if stored else Severity.LOW, url=where if stored else None,
                description=f"The test account's password was found in readable form in {where}."
                            + (" The request did not contain it, so the site stores passwords in a form it can read back."
                               if stored else " The site may only be repeating what was typed; it does not prove how "
                                              "passwords are stored."),
                business_impact="Whoever sees such an answer has the password itself"
                                + (", and a stolen database gives away every customer's password." if stored else "."),
                recommendation="Never return passwords. Store them only as argon2id, scrypt or bcrypt hashes.",
                reproduction=("Log in as a test account", f"Search {where} for the password"),
                evidence_ids=(ev,) if ev else (),
                tags=("weak_password_storage", "plaintext_password") if stored else ("plaintext_password",),
            ))  # fmt: skip
            break
        return out

    async def _search_mail(self, rc: RunContext, cred: Credential) -> list[FindingDraft]:
        """Read the mail this account got (sign-up mail), then ask for one password reset and read that."""
        helper = AccountModule()
        inbox = helper._inbox(rc)
        domain = getattr(getattr(rc.scope, "test_inbox", None), "domain", None)
        if inbox is None or not domain or not cred.username.lower().endswith("@" + domain.lower()):
            rc.note("C2.14", "no test inbox for this account, so emails were not searched for the password")
            return []
        try:
            before = await inbox.messages(cred.username)
            fresh: list[Any] = []
            url = helper._reset_endpoint(rc)
            if url and not looks_destructive(url) and await helper._trigger_reset(rc, url, cred, None, "C2.14") is not None:
                known = {m.id for m in before}
                fresh = [m for m in await inbox.wait_for(cred.username, count=len(before) + 1, timeout=20) if m.id not in known]
                if not fresh:
                    rc.note("C2.14", "no reset mail arrived")
            for m, stored in [(m, True) for m in fresh] + [(m, False) for m in before]:
                if cred.password not in html.unescape(await inbox.body(m.id)):
                    continue
                ev = rc.evidence.record_note("An email to the test account contained its current password.", check_id="C2.14")
                return [FindingDraft(
                    title="Password reset emails the existing password" if stored else "The site emails passwords",
                    severity=Severity.HIGH if stored else Severity.MEDIUM, url=url if stored else None,
                    description="After asking for a password reset, the mail contained the account's current password. The site "
                                "can only do that if it stores passwords in a form it can read back."
                                if stored else "A mail to the new account contained the password chosen at sign-up.",
                    business_impact="A stolen database gives away every customer's password, and many use the same one "
                                    "elsewhere." if stored else
                                    "The password stays readable in the mailbox, and on every server the mail passed.",
                    recommendation="Send a single-use link that expires soon, never a password. Store passwords only as "
                                   "argon2id, scrypt or bcrypt hashes.",
                    reproduction=("Ask for a password reset for a test account" if stored else "Sign up", "Read the mail"),
                    evidence_ids=(ev,) if ev else (),
                    tags=("weak_password_storage", "plaintext_password") if stored else ("plaintext_password",),
                )]  # fmt: skip
        except httpx.HTTPError as e:
            rc.partial("C2.14", f"the test inbox could not be read ({type(e).__name__}); emails not searched")
        finally:
            if rc.scratch.get("inbox") is not inbox:
                await inbox.aclose()
        return []


def _searchable(password: str) -> bool:
    """Finding it in a page means something: long enough, and not an ordinary word."""
    return len(password) >= 8 and not password.isalpha() and not password.isdigit()


def _hashes(password: str) -> dict[str, str]:
    raw = password.encode()
    return {n: hashlib.new(a, raw, usedforsecurity=False).hexdigest()
            for n, a in (("MD5", "md5"), ("SHA-1", "sha1"), ("SHA-256", "sha256"), ("SHA-512", "sha512"))}  # fmt: skip


def account_urls(rc: RunContext, s: Session) -> list[str]:
    """Read-only pages and API answers about the logged-in account, most likely ones first. On the target itself."""
    base = origin(rc.scope.target)
    host = urlsplit(base).netloc
    paths: list[str] = []
    for e in rc.sitemap.endpoints:
        if e.host != host or e.method not in (None, "GET") or not safe_to_get(e.path):
            continue
        if "{" not in e.path:
            if e.api or e.logged_in:
                paths.append(e.path)
        elif _ACCOUNT_WORDS.search(words(e.path)):
            paths += [p for p, _ in _own_paths(e.path, s.ids)]
    paths += [urlsplit(p.url).path for p in rc.sitemap.login_only_pages()
              if origin(p.url) == base and "[REDACTED" not in p.url and safe_to_get(urlsplit(p.url).path)]  # fmt: skip
    unique = list(dict.fromkeys(paths))
    unique.sort(key=lambda p: not _ACCOUNT_WORDS.search(words(p)))  # stable
    return [base + p for p in unique]
