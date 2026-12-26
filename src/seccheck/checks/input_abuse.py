"""Feature-abuse checks that submit to a feature (B14): the InputAbuseModule.

Checks that each exercise one feature with a *benign* payload and judge what the
server does with it. Each sends a state-changing request, so it goes through the
do-no-harm gate (R8); the ones the catalog marks staging-only never run on
production. The module covers three C5 input-handling checks plus two
feature-abuse checks from C6 and C8 that reuse the same message/content
machinery (C6.5, C8.7).

* **C5.6 File upload** - uploads a small, inert file with a script-capable type
  (an HTML page and an SVG, each carrying only a unique marker, no script). If
  the server stores it and serves it back with an active content-type and the
  marker intact, an attacker could upload a page that runs in visitors'
  browsers. Acceptance of a dangerous extension is reported on its own. No
  working web shell is ever uploaded.
* **C5.8 Email injection** - uses an outgoing-message feature (contact, invite,
  "share") to send one mail to *our own* test inbox, with a CRLF ``Bcc:`` to a
  *second address of ours* smuggled into a header-like field and a marker link
  in the body. If the second inbox receives it, the mailer builds headers from
  unescaped input (header injection); if the marker link reaches the body
  unfiltered, attacker content rides on mail from the owner's domain. Mail only
  ever goes to addresses we control (R8).
* **C5.9 CSV/formula injection** - stores a spreadsheet formula marker
  (``=``/``+``/``-``/``@`` ...) in a field, then downloads an export and checks
  whether the value comes back **formula-leading and unescaped**. The formula is
  inert arithmetic; it would only evaluate in whoever opens the export, which
  the check never does.
* **C6.5 Email/SMS bombing** - triggers an outgoing-message feature a small,
  capped number of times (``SEND_PROBES``, fewer on production) to *our own*
  test inbox, and flags it if the repeat sends are never rate-limited: an
  attacker could point the same feature at a victim's address to flood them or
  run up SMS costs. Every message goes to an address we control (R8).
* **C8.7 Content abuse** - posts one benign marked review/comment (a marker, no
  script) and checks whether it appears publicly straight away, with no
  moderation or verification step: the sign that spam, fake reviews or
  defacement would go live unchecked. Staging-only.

Payloads are built in code and the site's responses are data, never
instructions (R8, R11). Credentials, tokens and inbox contents are treated as
data and never echoed into a finding (R12).
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

import httpx

from seccheck.checks._common import fetch, origin
from seccheck.checks.auth_session import credentials, identity_headers, isolated_jar, login_isolated
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.checks.live_form import form_extras
from seccheck.language import answer, with_english
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.recon.features import words
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag

if TYPE_CHECKING:
    from seccheck.lab.inbox import TestInbox

# C5.6: inert files with a script-capable type. Each carries only a marker; none carries runnable code.
DANGEROUS_EXTS = (".html", ".svg", ".phtml", ".jsp")
_ACTIVE_TYPES = ("text/html", "image/svg+xml", "application/xhtml")

# C5.9: characters a spreadsheet treats as the start of a formula.
FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")
_HEADER_FIELD = re.compile(r"subject|name|from|reply|title", re.I)
_RECIPIENT_FIELD = re.compile(r"\b(to|email|recipient|mail|address)\b", re.I)
_BODY_FIELD = re.compile(r"message|body|comment|text|content|note", re.I)
_CHECKOUT_WORDS = re.compile(r"\b(checkout|order|payment|cart|basket)\b")


def _is_account_form(form) -> bool:  # noqa: ANN001
    """Signing in or up, a password, or a checkout: never a place to leave a test message or value."""
    if {"login", "registration", "password_reset", "password_change", "otp", "coupon"} & set(form.kinds):
        return True
    return any(x.type == "password" for x in form.fields) or bool(_CHECKOUT_WORDS.search(words(form.action or "")))

# C6.5: how many sends to try, and the response signals that mean the server is rate-limiting them.
SEND_PROBES_STAGING = 3
SEND_PROBES_PROD = 2  # the catalog caps email/SMS bombing at 2 messages on production
_RATE_HEADERS = ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit",
                 "ratelimit-remaining")  # fmt: skip

# C8.7: forms that post user-visible content, and the field that holds the body.
_CONTENT_KINDS = frozenset({"review", "comment", "feedback", "post", "listing", "profile", "guestbook", "rating"})
_CONTENT_FIELD = re.compile(r"review|comment|body|content|message|text|post|listing|description|feedback", re.I)
# C8.7: wording in a submit response that means the content is held before it appears.
_MODERATION_HINT = re.compile(r"moderat|pending|awaiting|await approval|before it (is|appears)|"
                              r"not yet (visible|published|approved)|will be reviewed|held for review", re.I)  # fmt: skip


def _mail_domain(rc: RunContext) -> str | None:
    inbox = getattr(rc.scope, "test_inbox", None)
    return getattr(inbox, "domain", None)


class InputAbuseModule(CheckModule):
    check_ids = ("C5.6", "C5.8", "C5.9", "C6.5", "C8.7")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C5.6":
            return await self._file_upload(rc)
        if check_id == "C5.8":
            return await self._email_injection(rc)
        if check_id == "C5.9":
            return await self._csv_injection(rc)
        if check_id == "C6.5":
            return await self._email_bombing(rc)
        return await self._content_abuse(rc)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id in ("C5.8", "C6.5", "C8.7"):
            return None  # re-running would send more mail or post content again; leave it as first seen
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- C5.6 file upload -------------------------------------------------------------------

    def _upload_form(self, rc: RunContext):  # noqa: ANN202
        base = origin(rc.scope.target)
        for f in rc.sitemap.forms:
            if f.method.upper() != "POST" or not f.action or not f.action.startswith(base):
                continue
            field = next((fld.name for fld in f.fields if fld.type == "file" and fld.name), None)
            if field:
                return f, field
        return None

    async def _file_upload(self, rc: RunContext) -> list[FindingDraft]:
        """The upload test, as the user test account if recon could log in with it."""
        users = credentials(rc, "user") if rc.sitemap.logged_in and self._upload_form(rc) else []
        if not users:
            return await self._try_upload(rc, {})
        with isolated_jar(rc):
            session = await login_isolated(rc, users[0], "C5.6")
            return await self._try_upload(rc, identity_headers(rc, session if session.authenticated else None))

    async def _try_upload(self, rc: RunContext, headers: dict[str, str]) -> list[FindingDraft]:
        sink = self._upload_form(rc)
        if sink is None:
            raise NotApplicableError("recon found no file-upload form to test")
        form, field = sink
        url = form.action
        token = "sc" + secrets.token_hex(5)
        files = [
            (f"seccheck-{token}.html", f"<!--{token}--><html><body>{token}</body></html>".encode(), "text/html"),
            (f"seccheck-{token}.svg", f'<svg xmlns="http://www.w3.org/2000/svg"><!--{token}--></svg>'.encode(),
             "image/svg+xml"),  # fmt: skip
        ]
        intent = ActionIntent(
            check_id="C5.6", method="POST", url=url,
            what=f"Upload {len(files)} small inert test files with script-capable types (.html, .svg)",
            risk="Stores test files on the server. They carry only a marker, no runnable code, but they are left "
                 "behind (upload is not auto-reversible).",
            effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=False, repeat=len(files),
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        # The hidden fields and button a browser would send with the file; many servers ignore the upload without them.
        extras, _ = await form_extras(rc, "C5.6", form, headers=headers)
        accepted: list[str] = []
        for name, content, ctype in files:
            resp = await self._post_file(rc, "C5.6", url, field, name, content, ctype, extras, headers)
            if resp is None or resp.status_code >= 400:
                continue
            accepted.append(name)
            ev_up = rc.evidence.record_http(resp, check_id="C5.6", label=f"upload {name}")
            served = await self._served_active(rc, resp, name, token, headers)
            if served is not None:
                served_url, served_ct = served
                return [self._upload_served_finding(url, name, served_url, served_ct, (ev_up,))]
        if accepted:
            rc.note("C5.6", f"the server accepted uploads with script-capable extensions ({', '.join(accepted)}) but "
                            "none could be retrieved to confirm it is served as active content")  # fmt: skip
            return [self._upload_accept_finding(url, accepted)]
        rc.note("C5.6", "the upload form rejected the script-capable test files")
        return []

    async def _served_active(
        self, rc: RunContext, resp: httpx.Response, name: str, token: str, headers: dict[str, str]
    ) -> tuple[str, str] | None:
        """If the upload response reveals where the file is served, fetch it; return (url, ctype) if it is
        served with an active content-type and still carries the marker."""
        served_url = self._find_served_url(resp, name, origin(rc.scope.target))
        if served_url is None:
            return None
        got = await fetch(rc, "C5.6", served_url, headers=headers)
        if got is None or got.status_code >= 400 or token not in got.text:
            return None
        ctype = got.headers.get("content-type", "").split(";")[0].strip().lower()
        return (served_url, ctype) if any(ctype.startswith(a) for a in _ACTIVE_TYPES) else None

    @staticmethod
    def _find_served_url(resp: httpx.Response, name: str, base: str) -> str | None:
        text = resp.text
        if (m := re.search(r'https?://[^\s"\'<>]*' + re.escape(name), text)) is not None:
            return m.group(0)
        if (m := re.search(r'["\'(]((?:/[^\s"\'<>)]*)?' + re.escape(name) + r')["\')]', text)) is not None:
            return urljoin(base + "/", m.group(1))
        # A path in plain text ("../../uploads/x.html uploaded!"), relative to the page that said so.
        if (m := re.search(r"[\w./~%-]*/" + re.escape(name), text)) is not None:
            return urljoin(str(resp.url), m.group(0))
        return None

    def _upload_served_finding(self, url, name, served_url, ctype, ev) -> FindingDraft:  # noqa: ANN001
        return FindingDraft(
            title="Uploaded file is served as active content (unrestricted file upload)",
            severity=Severity.HIGH, url=url,
            description=f"A file uploaded with a script-capable type was stored and served back from {served_url} "
                        f"as {ctype}, with its marker intact. A page or SVG uploaded this way runs in the browser of "
                        "anyone who opens it. Only an inert marker file was uploaded.",
            business_impact="An attacker can upload a page that runs script against other users or staff (stored "
                            "XSS), deface content, or host malware on the owner's domain.",
            recommendation="Validate the file type by content, store uploads off the web root or on a separate "
                           "origin, serve them with a non-active content-type and Content-Disposition: attachment.",
            reproduction=(f"Upload an .html/.svg file to {url}", f"Fetch {served_url} and see it served as {ctype}"),
            evidence_ids=tuple(ev), tags=("file_upload", "xss"),
        )  # fmt: skip

    def _upload_accept_finding(self, url, accepted) -> FindingDraft:  # noqa: ANN001
        return FindingDraft(
            title="Upload accepts script-capable file types", severity=Severity.MEDIUM, url=url,
            description=f"The upload form accepted files with script-capable extensions ({', '.join(accepted)}). "
                        "They could not be retrieved to confirm how they are served, so this is weak validation "
                        "rather than a confirmed stored-XSS/RCE path.",
            business_impact="Accepting dangerous file types is the first half of a file-upload attack; combined with "
                            "serving them as active content it leads to stored XSS or code execution.",
            recommendation="Allow only the extensions and content types you need, check by content, and store and "
                           "serve uploads so they can never be executed or rendered as a page.",
            reproduction=(f"Upload a file with a script-capable extension to {url}", "The server accepts it"),
            tags=("file_upload",),
        )  # fmt: skip

    async def _post_file(self, rc, check_id, url, field, name, content, ctype, extras, headers):  # noqa: ANN001
        try:
            return await rc.http.request("POST", url, files={field: (name, content, ctype)}, data=extras, headers=headers,
                                         follow_redirects=False, extensions=tag(check_id))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None

    # -- C5.8 email injection ---------------------------------------------------------------

    def _inbox(self, rc: RunContext) -> TestInbox | None:
        got = rc.scratch.get("inbox")
        if got is not None and hasattr(got, "wait_for"):
            return got  # type: ignore[return-value]
        cfg = getattr(rc.scope, "test_inbox", None)
        if cfg is None:
            return None
        from seccheck.lab.inbox import TestInbox

        return TestInbox(cfg.api_url)

    def _message_sink(self, rc: RunContext):  # noqa: ANN202
        base = origin(rc.scope.target)
        kinds = {"contact", "invite", "share", "newsletter", "feedback", "free_text"}
        for f in rc.sitemap.forms:
            if f.method.upper() != "POST" or not f.action or not f.action.startswith(base):
                continue
            names = [fld.name for fld in f.fields if fld.name]
            if _is_account_form(f):
                continue
            looks_mail = (set(f.kinds) & kinds) or any(_RECIPIENT_FIELD.search(with_english(n)) for n in names)
            if looks_mail and names:
                return f.action, names
        return None

    async def _email_injection(self, rc: RunContext) -> list[FindingDraft]:
        domain = _mail_domain(rc)
        if domain is None:
            raise NotApplicableError("no test_inbox is configured, so sent mail can't be read")
        sink = self._message_sink(rc)
        if sink is None:
            raise NotApplicableError("recon found no outgoing-message form (contact / invite / share) to test")
        inbox = self._inbox(rc)
        if inbox is None:
            raise NotApplicableError("no test_inbox is configured, so sent mail can't be read")
        url, names = sink
        try:
            return await self._email_probe(rc, url, names, domain, inbox)
        finally:
            if rc.scratch.get("inbox") is not inbox:
                await inbox.aclose()

    async def _email_probe(self, rc, url, names, domain, inbox) -> list[FindingDraft]:  # noqa: ANN001
        from seccheck.lab.inbox import TestInbox

        token = secrets.token_hex(5)
        primary = TestInbox.address(f"c5.8-{token}", domain)
        bcc = TestInbox.address(f"c5.8-bcc-{token}", domain)
        marker = f"https://seccheck-test.invalid/{token}"  # an attacker-style link that can never resolve
        params: dict[str, str] = {}
        header_field = next((n for n in names if _HEADER_FIELD.search(with_english(n))), None)
        recipient_field = next((n for n in names if _RECIPIENT_FIELD.search(with_english(n))), None)
        body_field = next((n for n in names if _BODY_FIELD.search(with_english(n))), None)
        for n in names:
            params[n] = "SecCheck test"
        if recipient_field:
            params[recipient_field] = primary
        if header_field:
            params[header_field] = f"SecCheck\r\nBcc: {bcc}"  # CRLF header-injection probe
        if body_field:
            params[body_field] = f"SecCheck test message {marker}"
        before = {m.id for m in await inbox.messages(primary)}
        intent = ActionIntent(
            check_id="C5.8", method="POST", url=url,
            what="Send one message through the site to our own test inbox, with a CRLF Bcc to a second address of "
                 "ours and a marker link in the body",
            risk="Makes the site send one email. Every address we fill in is our own, but a contact form also mails the "
                 "site's staff, and what was sent can't be taken back.",
            effects=frozenset({Effect.WRITE, Effect.SEND}), own_test_data=True, reversible=False,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        resp = await self._post_form(rc, "C5.8", url, params)
        if resp is None:
            rc.partial("C5.8", "the message could not be sent (gate, scope or network); not assessed")
            return []
        ev = rc.evidence.record_http(resp, check_id="C5.8", label="message sent")
        out: list[FindingDraft] = []
        if header_field and (await inbox.wait_for(bcc, timeout=20)):
            out.append(FindingDraft(
                title="Outgoing email adds a recipient from unescaped input (header injection)",
                severity=Severity.HIGH, url=url,
                description=f"A CRLF and a Bcc header placed in the '{header_field}' field caused a copy of the mail "
                            "to be delivered to a second address, so email headers are built from unescaped input.",
                business_impact="An attacker can add hidden recipients to mail the site sends, or forge headers to "
                                "send spam and phishing from the owner's domain.",
                recommendation="Strip CR/LF from any value that goes into an email header; use a mail library that "
                               "separates headers from content and rejects embedded newlines.",
                reproduction=(f"Submit {url} with a newline and a Bcc header in '{header_field}'",
                              "A second address receives the mail"),
                evidence_ids=(ev,), tags=("email_injection", "header_injection"),
            ))  # fmt: skip
        fresh = [m for m in await inbox.wait_for(primary, count=len(before) + 1, timeout=15) if m.id not in before]
        if body_field and fresh and marker in (await inbox.body(fresh[-1].id)):
            out.append(FindingDraft(
                title="Outgoing email carries attacker-controlled content unfiltered",
                severity=Severity.MEDIUM, url=url,
                description="A link placed in the message field arrived unchanged in the delivered mail, so an "
                            "attacker can put their own links or text into mail the site sends.",
                business_impact="Phishing sent from the owner's own domain is far more convincing and can get the "
                                "domain blacklisted.",
                recommendation="Treat user-supplied message content as untrusted: constrain or clearly quote it, and "
                               "don't let it set links or markup in templated mail.",
                reproduction=(f"Submit {url} with a link in the message body", "The link arrives unfiltered"),
                evidence_ids=(ev,), tags=("email_injection",),
            ))  # fmt: skip
        if not out and not fresh:
            rc.partial("C5.8", "the message was sent, but no mail arrived within the timeout; not assessed")
        elif not out:
            rc.note("C5.8", "the message was sent; no injected recipient arrived and the body link was not delivered "
                            "unfiltered")  # fmt: skip
        return out

    # -- C5.9 CSV / formula injection -------------------------------------------------------

    def _export_url(self, rc: RunContext) -> str | None:
        base = origin(rc.scope.target)
        for e in rc.sitemap.endpoints:
            if e.method in (None, "GET") and "{" not in e.path and _is_export(e.path):
                return base + e.path
        for p in rc.sitemap.pages:
            if _is_export(urlsplit(p.url).path):
                return p.url
        return None

    def _settable_field(self, rc: RunContext):  # noqa: ANN202
        base = origin(rc.scope.target)
        for f in rc.sitemap.forms:
            if f.method.upper() != "POST" or not f.action or not f.action.startswith(base):
                continue
            if _is_account_form(f):
                continue
            field = next((fld.name for fld in f.fields
                          if fld.type in ("text", "textarea", "email", "search") and fld.name), None)  # fmt: skip
            if field:
                return f.action, field, [fld.name for fld in f.fields if fld.name]
        return None

    async def _csv_injection(self, rc: RunContext) -> list[FindingDraft]:
        export = self._export_url(rc)
        if export is None:
            raise NotApplicableError("recon found no export (CSV/report) endpoint to download")
        sink = self._settable_field(rc)
        if sink is None:
            raise NotApplicableError("recon found no field whose value could be placed into an export")
        url, field, names = sink
        token = secrets.token_hex(4)
        payload = f"=1+2+cmd|{token}"  # inert arithmetic, formula-leading, with a unique marker
        params = {n: "SecCheck" for n in names}
        params[field] = payload
        intent = ActionIntent(
            check_id="C5.9", method="POST", url=url,
            what=f"Store a spreadsheet-formula value in the '{field}' field, then download the export to see if it is "
                 "escaped",
            risk="Writes a benign formula string into a field. The formula is inert arithmetic and only evaluates in "
                 "a spreadsheet the check never opens. It stays stored on the site until someone removes it.",
            effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=False,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        resp = await self._post_form(rc, "C5.9", url, params)
        if resp is None:
            rc.partial("C5.9", "the value could not be stored (gate, scope or network); not assessed")
            return []
        dump = await fetch(rc, "C5.9", export)
        if dump is None:
            rc.partial("C5.9", "the export could not be downloaded; not assessed")
            return []
        if token not in dump.text:
            rc.partial("C5.9", "the stored value did not appear in the downloaded export, so input and export could not "
                            "be correlated; not assessed")  # fmt: skip
            return []
        ev = rc.evidence.record_http(dump, check_id="C5.9", label="export download")
        if _formula_leading(dump.text, token):
            return [FindingDraft(
                title="Export keeps a leading spreadsheet formula unescaped (CSV/formula injection)",
                severity=Severity.MEDIUM, url=export,
                description="A value beginning with a spreadsheet formula character was stored and then exported "
                            "without a leading quote or other neutralisation, so it stays a live formula in the file.",
                business_impact="When a staff member opens the export, the formula runs in their spreadsheet: it can "
                                "exfiltrate data or run commands on their machine.",
                recommendation="Prefix any cell value that starts with =, +, -, @, tab or CR with a single quote, or "
                               "quote and sanitise exported fields.",
                reproduction=(f"Store a value starting with '=' via {url}", f"Download {export}; the cell is still a "
                              "formula"),
                evidence_ids=(ev,), tags=("csv_injection", "formula_injection"),
            )]  # fmt: skip
        rc.note("C5.9", "the stored formula value was neutralised in the export (quoted or escaped)")
        return []

    # -- C6.5 email / SMS bombing -----------------------------------------------------------

    async def _email_bombing(self, rc: RunContext) -> list[FindingDraft]:
        domain = _mail_domain(rc)
        if domain is None:
            raise NotApplicableError("no test_inbox is configured, so repeated sends can't be observed")
        sink = self._message_sink(rc)
        if sink is None:
            raise NotApplicableError("recon found no outgoing-message feature (contact / invite / send-code) to test")
        inbox = self._inbox(rc)
        if inbox is None:
            raise NotApplicableError("no test_inbox is configured, so repeated sends can't be observed")
        url, names = sink
        try:
            return await self._bombing_probe(rc, url, names, domain, inbox)
        finally:
            if rc.scratch.get("inbox") is not inbox:
                await inbox.aclose()

    async def _bombing_probe(self, rc, url, names, domain, inbox) -> list[FindingDraft]:  # noqa: ANN001
        from seccheck.lab.inbox import TestInbox

        token = secrets.token_hex(5)
        target = TestInbox.address(f"c6.5-{token}", domain)  # one address, ours
        n = SEND_PROBES_PROD if rc.scope.environment is Environment.PRODUCTION else SEND_PROBES_STAGING
        params = {nm: "SecCheck test" for nm in names}
        if recipient_field := next((nm for nm in names if _RECIPIENT_FIELD.search(with_english(nm))), None):
            params[recipient_field] = target
        if body_field := next((nm for nm in names if _BODY_FIELD.search(with_english(nm))), None):
            params[body_field] = f"SecCheck bombing probe {token}"
        before = {m.id for m in await inbox.messages(target)}
        intent = ActionIntent(
            check_id="C6.5", method="POST", url=url,
            what=f"Trigger the outgoing-message feature {n} times to our own test inbox, to see if repeat sends are "
                 "rate-limited",
            risk=f"Makes the site send up to {n} emails. The address we fill in is our own, but a contact form also mails "
                 "the site's staff, and what was sent can't be taken back.",
            effects=frozenset({Effect.WRITE, Effect.SEND}), own_test_data=True, reversible=False, repeat=n,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        accepted = 0
        throttled = False
        last: httpx.Response | None = None
        for _ in range(n):
            resp = await self._post_form(rc, "C6.5", url, params)
            if resp is None:
                break
            last = resp
            if resp.status_code == 429 or any(h in resp.headers for h in _RATE_HEADERS):
                throttled = True
                break
            if resp.status_code < 400:
                accepted += 1
        delivered = 0
        if accepted:
            got = await inbox.wait_for(target, count=len(before) + accepted, timeout=20)
            delivered = len([m for m in got if m.id not in before])
        if throttled or accepted < 2:
            rc.note("C6.5", f"outgoing messages were rate-limited or not repeatable "
                            f"(accepted {accepted}, throttled={throttled}); no bombing finding")  # fmt: skip
            return []
        ev = rc.evidence.record_http(last, check_id="C6.5", label=f"{accepted} sends accepted, no throttle")
        return [FindingDraft(
            title="No rate limit on an outgoing-message feature (email/SMS bombing)",
            severity=Severity.MEDIUM, url=url,
            description=f"The feature accepted {accepted} back-to-back send requests to the same address with no "
                        f"throttling (no 429, Retry-After or RateLimit header){'' if not delivered else f'; {delivered} messages arrived'}. "
                        "Every message went to an address we control. An attacker can put a victim's address (or a "
                        "premium-rate number) here and repeat it at will.",
            business_impact="Unlimited sends let an attacker bury a victim's inbox, run up per-SMS costs, or get the "
                            "sending domain flagged as a spam source.",
            recommendation="Rate-limit outgoing messages per account, per recipient and per IP, add a short cooldown "
                           "on resend, and use a CAPTCHA or proof-of-work on anonymous send features.",
            reproduction=(f"POST {url} to the same recipient {n} times", "Every request is accepted; none is throttled."),
            evidence_ids=(ev,), tags=("email_bombing", "availability", "dos"),
        )]  # fmt: skip

    # -- C8.7 content abuse -----------------------------------------------------------------

    def _content_sink(self, rc: RunContext):  # noqa: ANN202
        base = origin(rc.scope.target)
        for f in rc.sitemap.forms:
            if f.method.upper() != "POST" or not f.action or not f.action.startswith(base):
                continue
            names = [fld.name for fld in f.fields if fld.name]
            if not names:
                continue
            is_content = bool(set(f.kinds) & _CONTENT_KINDS) or any(_CONTENT_FIELD.search(with_english(n)) for n in names)
            is_mail = any(_RECIPIENT_FIELD.search(with_english(n)) for n in names)  # leave message/mail forms to C5.8/C6.5
            if is_content and not is_mail:
                field = next((n for n in names if _CONTENT_FIELD.search(with_english(n))), names[0])
                return f.action, field, names, f.page
        return None

    async def _content_abuse(self, rc: RunContext) -> list[FindingDraft]:
        sink = self._content_sink(rc)
        if sink is None:
            raise NotApplicableError("recon found no user-content form (review, comment, listing) to test")
        url, field, names, page = sink
        token = secrets.token_hex(5)
        marker = f"SecCheck test {token}"  # benign text, no markup or script
        params = {n: "SecCheck" for n in names}
        params[field] = marker
        intent = ActionIntent(
            check_id="C8.7", method="POST", url=url,
            what="Post one benign test review/comment (a marker, no script) to see if it is published without "
                 "moderation or verification",
            risk="Creates one public piece of content carrying only a marker; it stays visible until someone removes "
                 "it (not auto-reversible).",
            effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=False,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        resp = await self._post_form(rc, "C8.7", url, params)
        if resp is None:
            rc.partial("C8.7", "the content could not be posted (gate, scope or network); not assessed")
            return []
        ev = rc.evidence.record_http(resp, check_id="C8.7", label="content posted")
        where = page if page and page.startswith(("http://", "https://")) else origin(rc.scope.target) + "/"
        shown = await fetch(rc, "C8.7", where)
        if shown is not None and shown.status_code < 400 and marker in shown.text:
            return [FindingDraft(
                title="User content is published without moderation or verification",
                severity=Severity.MEDIUM, url=url,
                description="A review/comment posted through this form appeared publicly straight away, with no "
                            "moderation or verification step. Only a benign marker was posted.",
                business_impact="Content that goes live unchecked invites spam, SEO spam, fake or planted reviews, "
                                "and defacement, all under the owner's brand.",
                recommendation="Hold new user content for moderation or require a verified account, add anti-spam "
                               "(rate limits, CAPTCHA), and let staff take content down quickly.",
                reproduction=(f"POST a comment to {url}", f"It appears at {where} with no approval step."),
                evidence_ids=(ev,), tags=("content_abuse", "user_content"),
            )]
        if _MODERATION_HINT.search(answer(resp.text)):
            rc.note("C8.7", "posted content is held for moderation or approval before it appears")
            return []
        rc.partial("C8.7", "could not confirm the posted content appears publicly on the page checked; not assessed")
        return []

    async def _post_form(self, rc, check_id, url, params):  # noqa: ANN001
        try:
            return await rc.http.request("POST", url, data=params, follow_redirects=False, extensions=tag(check_id))
        except (OutOfScopeError, httpx.HTTPError):
            return None


def _is_export(path: str) -> bool:
    low = path.lower()
    return low.endswith((".csv", ".xlsx", ".tsv")) or any(w in with_english(path).lower() for w in ("export", "download", "report"))


def _formula_leading(text: str, token: str) -> bool:
    """True if the token appears in a value whose first character is a formula lead and isn't quote-escaped."""
    for line in text.splitlines():
        if token not in line:
            continue
        for cell in line.split(","):
            cell = cell.strip()
            raw = cell[1:-1] if len(cell) >= 2 and cell[0] == cell[-1] == '"' else cell
            if token in raw and raw[:1] in FORMULA_LEADS:
                return True
    return False
