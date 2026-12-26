"""C7.2 Cross-Site Request Forgery, assessed without forging a write (B13a).

A CSRF attack makes a logged-in victim's browser send a state-changing request
from another site. Two things stop it: an anti-CSRF token the attacker can't
know, and a session cookie marked ``SameSite`` so the browser won't attach it
to cross-site requests. This check reports a form that changes something when
*neither* defence is in place.

Forms sent with GET count too when they clearly change something: they set a
password, or their address names a change (``/profile/update``). For those,
``SameSite=Lax`` is no defence, because browsers still send such a cookie when
another site links to the page; only ``Strict`` is.

It is observational: it reads the forms and session cookies recon already saw
and, if needed, logs in once to inspect the session cookie's flags. It never
sends a forged cross-site write - confirming one would mean making a real
change on the site, which belongs to a later, opt-in active check. So findings
are reported as unconfirmed defences, not as an executed attack.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from seccheck.checks.auth_session import Session, credentials, isolated_jar, login_isolated
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.checks.live_form import names_action
from seccheck.language import with_english
from seccheck.models.findings import Finding, Severity
from seccheck.recon.features import words
from seccheck.safety.harm import looks_destructive

# A field that carries an anti-CSRF token.
_TOKEN_FIELD = re.compile(r"csrf|xsrf|authenticity|_token|user_token|nonce|request_?token|__requestverification", re.I)
# Forms whose words say they change something that matters more.
_SENSITIVE = re.compile(r"password|email|account|address|payment|card|transfer|delete|admin|role|setting", re.I)
_SAFE_KINDS = frozenset({"search"})
# Words in a form's address that say sending it changes something, even with GET.
_CHANGE_WORDS = re.compile(r" (?:change|update|save|add) ")


class RequestForgeryModule(CheckModule):
    check_ids = ("C7.2",)

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        forms = [f for f in rc.sitemap.forms if self._state_changing(f)]
        if not forms:
            raise NotApplicableError("recon found no state-changing form to assess for CSRF protection")
        unprotected = [f for f in forms if not self._has_token(f)]
        if not unprotected:
            rc.note("C7.2", f"all {len(forms)} state-changing form(s) carry an anti-CSRF token field")
            return []

        same_site, detail, cookie_name = await self._session_cookie(rc)
        # Strict: no cross-site request carries the cookie. Lax: a cross-site GET navigation still does.
        blocked = [f for f in unprotected if same_site == "strict" or (same_site == "lax" and f.method.upper() != "GET")]
        if blocked:
            rc.note("C7.2", f"{len(blocked)} form(s) have no anti-CSRF token, but the session cookie "
                            f"'{cookie_name}' is {detail}, which blocks the cross-site request")  # fmt: skip
            unprotected = [f for f in unprotected if f not in blocked]
            if not unprotected:
                return []
        if cookie_name is None:
            rc.partial("C7.2", f"{len(unprotected)} state-changing form(s) have no anti-CSRF token field, but no session "
                            "cookie was seen (the site may authenticate with a bearer token, which CSRF can't reach); "
                            "not reported")  # fmt: skip
            return []

        if unclear := [f for f in unprotected if self._unclear(f)]:
            rc.partial("C7.2", f"{len(unclear)} form(s) without a token have no fields, and neither the address nor the button says what they "
                               f"change; check by hand: {', '.join(self._short(f.page) for f in unclear[:5])}")  # fmt: skip
            unprotected = [f for f in unprotected if f not in unclear]
        out: list[FindingDraft] = []
        for f in unprotected[:5]:
            out.append(self._finding(f, detail, cookie_name))
        if len(unprotected) > 5:
            rc.note("C7.2", f"{len(unprotected) - 5} further unprotected form(s) not listed individually")
        return out

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- helpers ---------------------------------------------------------------------------

    def _state_changing(self, form: Any) -> bool:
        if form.action is None or (form.kinds and set(form.kinds) <= _SAFE_KINDS):
            return False
        if form.method.upper() == "GET":
            return self._changes_with_get(form)
        return form.method.upper() in ("POST", "PUT", "PATCH", "DELETE")

    @staticmethod
    def _changes_with_get(form: Any) -> bool:
        """A GET form normally only looks something up. Without a written-out method, a script sends it, not the browser."""
        if not form.explicit_method:
            return False
        sets_password = sum(f.type == "password" for f in form.fields) >= 2  # typed twice: a new one is being set
        return sets_password or bool(_CHANGE_WORDS.search(words(urlsplit(form.action).path))) or looks_destructive(form.action)

    @staticmethod
    def _unclear(form: Any) -> bool:
        """A lone button: it may delete something or only draw a random number, and from outside both look the same."""
        said = f"{urlsplit(form.action).path} {urlsplit(form.action).query} {form.button}"
        return not any(f.name for f in form.fields) and not names_action(said)

    def _has_token(self, form: Any) -> bool:
        return any(f.type == "hidden" and _TOKEN_FIELD.search(f"{f.name} {f.hint}") for f in form.fields) or any(
            _TOKEN_FIELD.search(f"{f.name} {f.hint}") for f in form.fields
        )

    async def _session_cookie(self, rc: RunContext) -> tuple[str, str, str | None]:
        """(SameSite in lower case or "", human detail, cookie name). Prefer a fresh login's cookie, else what recon saw."""
        users = credentials(rc, "user")
        if users:
            with isolated_jar(rc):
                s = await login_isolated(rc, users[0], "C7.2")
            flags = self._from_session(s)
            if flags is not None:
                return flags
        for c in rc.sitemap.cookies:
            if self._session_like(c.name):
                ss = (c.same_site or "").lower()
                return (ss, f"SameSite={c.same_site}" if c.same_site else "set without SameSite", c.name)
        return ("", "no session cookie seen", None)

    def _from_session(self, s: Session) -> tuple[str, str, str | None] | None:
        for ck in s.set_cookies:
            ss = (ck["same_site"] or "").lower()
            return (ss,
                    f"SameSite={ck['same_site']}" if ck["same_site"] else "set without a SameSite attribute",
                    ck["name"])  # fmt: skip
        if s.cookies:
            return ("", "set without a SameSite attribute", next(iter(s.cookies)))
        return None

    @staticmethod
    def _session_like(name: str) -> bool:
        low = name.lower()
        return any(h in low for h in ("session", "sess", "sid", "auth", "token")) and "csrf" not in low and "xsrf" not in low

    def _finding(self, form: Any, cookie_detail: str, cookie_name: str) -> FindingDraft:
        sensitive = bool(_SENSITIVE.search(with_english(f"{form.page} {form.action} " + " ".join(f.name for f in form.fields))))
        return FindingDraft(
            title=f"State-changing form has no CSRF protection ({form.method} {self._short(form.action)})",
            severity=Severity.HIGH if sensitive else Severity.MEDIUM, url=form.page,
            description=f"The form on {form.page} submits {form.method} to {form.action} and carries no anti-CSRF "
                        f"token, while the session cookie '{cookie_name}' is {cookie_detail}. So a browser will attach "
                        "the session to this request even when another site triggers it, and nothing proves the "
                        "request came from your own page. (No forged request was sent; this is from the form and "
                        "cookie as recon saw them.)",
            business_impact="Another website a logged-in customer visits can make this change on their behalf - "
                            "changing their details, placing or cancelling orders - without their knowledge.",
            recommendation="Add a per-session anti-CSRF token to state-changing forms and verify it on the server, "
                           f"and set SameSite=Lax or Strict on the session cookie '{cookie_name}'.",
            reproduction=(f"Log in and open {form.page}", f"Note the {form.method} to {form.action} has no CSRF token",
                          f"Note '{cookie_name}' is {cookie_detail}"),
            tags=("csrf",),
        )  # fmt: skip

    @staticmethod
    def _short(url: str | None) -> str:
        if not url:
            return "(script)"
        return urlsplit(url).path or url
