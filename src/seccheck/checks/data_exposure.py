"""The rest of C8: data exposure and customer trust, read-only (B14): the DataExposureModule.

Three checks that read the site and judge what it gives away. None of them
writes or deletes anything; C8.7 (content abuse) and C8.8 (account
deletion/export) send writes and are left to a later, separately-gated part.

* **C8.1 PII in API responses** - logs in as the run's own user test account
  and reads the account's API endpoints, then flags any JSON response that
  carries a **sensitive field** the client should never see: a password, hash,
  salt, secret or token, or a raw PII field (card number, CVV, SSN, passport,
  date of birth ...). Field *names* are reported; the values are never put in a
  finding or evidence (B5). It only reads the logged-in account's own data.
* **C8.2 Data leaks in exports / invoices / share links** - fetches
  export, invoice, receipt and share-link resources **logged out** and flags
  any that return data to an anonymous caller (a document, a list of records,
  or a sensitive field). An export that anyone can pull without signing in is a
  data leak by access, not just by content.
* **C8.6 Search-engine exposure** - fetches ``robots.txt`` and flags
  ``Disallow`` entries that advertise sensitive paths (an admin area, a backup,
  a config file), and checks whether sensitive pages, or a staging site, are
  left **indexable** (no ``noindex`` in the header or the page), so they can
  turn up in search results.

Targets come from recon; templated and destructive-looking URLs are skipped,
each check is capped, and the site's responses are data, never instructions.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx

from seccheck.checks._common import fetch, join, origin, record
from seccheck.checks.auth_session import (
    credentials,
    identity_headers,
    isolated_jar,
    login_isolated,
)
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import english_name, english_words
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.safety.dns import is_internal
from seccheck.safety.harm import looks_destructive

# -- sensitive-field scanner (C8.1 / C8.2) --------------------------------------------------
MAX_API = 20  # account API endpoints read for C8.1
MAX_EXPORT = 8  # export/share resources read for C8.2


def _norm(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


# A field that returns one of these to the client is a leak whatever the UI shows.
SECRET_KEYS = frozenset(_norm(k) for k in (
    "password", "passwd", "pwd", "passwordhash", "pwhash", "hash", "salt", "secret",
    "apikey", "privatekey", "clientsecret", "securityanswer", "mfasecret", "totpsecret", "otpsecret",
    "sessionsecret", "recoverycode",
))  # fmt: skip
# Raw personal / financial identifiers that should not be echoed in bulk.
PII_KEYS = frozenset(_norm(k) for k in (
    "ssn", "socialsecurity", "taxid", "nationalid", "creditcard", "cardnumber", "ccnumber",
    "pan", "cvv", "cvc", "iban", "passport", "passportnumber", "driverslicense", "dateofbirth", "dob",
))  # fmt: skip

# In shop data these are usually an article number or a lookup key, not a password.
_TWO_MEANINGS = frozenset({"sifra", "sifre", "clave"})

# Document content-types that mean "this is a downloadable data file".
_DOC_TYPES = ("text/csv", "application/csv", "application/vnd.ms-excel", "spreadsheet",
              "application/pdf", "application/octet-stream", "application/zip")  # fmt: skip

EXPORT_WORDS = frozenset({
    "export", "exports", "download", "downloads", "invoice", "invoices", "receipt", "receipts",
    "report", "reports", "statement", "statements", "backup", "backups", "dump", "share", "shared",
})  # fmt: skip

# C8.8: path words for a logged-in account's own data-export / "download my data" (GDPR) feature.
ACCOUNT_EXPORT_WORDS = frozenset({
    "gdpr", "takeout", "mydata", "datadownload", "dataexport", "exportdata", "downloaddata",
    "privacy", "dsar", "datarequest", "mydata",
})  # fmt: skip

SENSITIVE_PATH_WORDS = frozenset({
    "admin", "administrator", "internal", "backup", "backups", "config", "configuration", "private",
    "secret", "secrets", "staging", "stage", "debug", "phpmyadmin", "wpadmin", "git", "env",
    "dump", "console", "dashboard", "manage", "management",
})  # fmt: skip


def _words(text: str) -> set[str]:
    return {w for w in re.split(r"[^a-z0-9]+", text.lower()) if w} | english_words(text)


def _is_label_catalogue(obj: object) -> bool:
    """True for a translation file: many texts for people and nothing else (no numbers, flags, ids or lists)."""
    texts: list[str] = []

    def only_texts(o: object) -> bool:
        if isinstance(o, dict):
            return all(only_texts(v) for v in o.values())
        if isinstance(o, str):
            texts.append(o)
            return True
        return False

    if not isinstance(obj, dict) or not only_texts(obj) or len(texts) < 20:
        return False
    return sum(" " in t.strip() or not t.isascii() for t in texts) >= len(texts) / 3


# Two-factor setup: the app has to show a new secret (as a QR code) until the account has switched it on.
_TWO_FACTOR = re.compile(r"2fa|mfa|totp|otp|two[-_]?factor|authenticator", re.I)
_TWO_FACTOR_ON = frozenset({"setup", "setupcomplete", "enabled", "isenabled", "active", "activated", "enrolled", "confirmed",
                            "verified", "configured"})  # fmt: skip
_SETUP_SECRETS = frozenset({"secret", "mfasecret", "totpsecret", "otpsecret"})


def _is_pending_setup(o: dict, key: str, path: str) -> bool:
    """A 2FA secret next to a flag that says 2FA is still off. Once it is on, sending the secret again is a leak."""
    flags = [v for k, v in o.items() if _norm(str(k)) in _TWO_FACTOR_ON]
    return (_norm(key) in _SETUP_SECRETS and bool(_TWO_FACTOR.search(f"{path} {' '.join(map(str, o))}"))
            and False in flags and True not in flags)  # fmt: skip


def scan_sensitive(obj: object, path: str = "") -> tuple[set[str], set[str]]:
    """(secret field names, PII field names) that carry a non-empty value anywhere in a parsed body.

    ``path`` is where the body came from; it helps to recognise a two-factor setup answer.
    """
    if _is_label_catalogue(obj):
        return set(), set()
    secrets_found: set[str] = set()
    pii_found: set[str] = set()

    def walk(o: object) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if v:  # non-empty value only
                    n = _norm(str(k))
                    if n not in SECRET_KEYS | PII_KEYS | _TWO_MEANINGS:
                        n = english_name(str(k)) or n
                    if n in SECRET_KEYS:
                        if not _is_pending_setup(o, str(k), path):
                            secrets_found.add(str(k))
                    elif n in PII_KEYS:
                        pii_found.add(str(k))
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(obj)
    return secrets_found, pii_found


def _json(r: httpx.Response) -> object | None:
    try:
        return r.json()
    except (ValueError, httpx.HTTPError):
        return None


def _endpoint_url(base: str, e) -> str | None:  # noqa: ANN001
    example = next((x for x in e.examples if x.startswith(("http://", "https://")) and "[REDACTED" not in x), None)
    if example:
        return example
    if "{" in e.path:
        return None
    return base + e.path


class DataExposureModule(CheckModule):
    check_ids = ("C8.1", "C8.2", "C8.6", "C8.8")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C8.1":
            return await self._api_pii(rc, check_id)
        if check_id == "C8.2":
            return await self._export_leaks(rc, check_id)
        if check_id == "C8.6":
            return await self._search_exposure(rc, check_id)
        return await self._account_export(rc, check_id)

    # -- C8.1 PII in API responses ----------------------------------------------------------

    def _api_targets(self, rc: RunContext) -> list[tuple[str, str]]:
        base = origin(rc.scope.target)
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for e in rc.sitemap.endpoints:
            if e.method not in (None, "GET") or not e.api:
                continue
            url = _endpoint_url(base, e)
            if url is None or looks_destructive(url):
                continue
            path = urlsplit(url).path
            if path in seen:
                continue
            seen.add(path)
            out.append((url, e.label()))
        return out[:MAX_API]

    async def _api_pii(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        creds = credentials(rc, role="user") or credentials(rc)
        if not creds:
            raise NotApplicableError("no user test account is configured, so logged-in API responses can't be read")
        targets = self._api_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no API endpoint to read as the logged-in user")
        out: list[FindingDraft] = []
        with isolated_jar(rc):
            session = await login_isolated(rc, creds[0], check_id)
            if not session.authenticated:
                raise NotApplicableError(f"could not log in the user test account ({session.detail or 'no session'})")
            headers = identity_headers(rc, session)
            rc.note(check_id, f"read {len(targets)} API endpoint(s) as the logged-in user test account")
            for url, label in targets:
                out += await self._scan_api(rc, check_id, url, label, headers)
        return _merge(out)

    async def _scan_api(self, rc: RunContext, check_id: str, url: str, label: str,
                        headers: dict[str, str]) -> list[FindingDraft]:  # fmt: skip
        r = await fetch(rc, check_id, url, headers=headers)
        if r is None or r.status_code >= 400:
            return []
        body = _json(r)
        if body is None:
            return []
        secret_fields, pii_fields = scan_sensitive(body, urlsplit(url).path)
        if not secret_fields and not pii_fields:
            return []
        ev = record(rc, check_id, r, f"sensitive fields in {label}")
        return [self._pii_finding(url, label, secret_fields, pii_fields, ev)]

    def _pii_finding(self, url: str, label: str, secret_fields: set[str], pii_fields: set[str],
                    ev: str) -> FindingDraft:  # fmt: skip
        fields = sorted(secret_fields | pii_fields)
        high = bool(secret_fields)
        kind = "secret/credential" if high else "personal/financial"
        return FindingDraft(
            title=f"Sensitive fields in an API response: {label}",
            severity=Severity.HIGH if high else Severity.MEDIUM, url=url,
            description=f"The response for the logged-in account carries {kind} field(s) the client should not need: "
                        f"{', '.join(fields)}. Field names are shown; their values are not stored. Returning these to "
                        "the browser exposes them to anyone who can read the response or the device.",
            business_impact=("Leaked credentials or secrets let an attacker impersonate the account or move to other "
                             "systems." if high else "Returning raw personal or financial data widens what a single "
                             "stolen response or compromised device exposes."),
            recommendation="Return only the fields the UI needs. Never send password hashes, salts, secrets or tokens "
                           "to the client, and mask or omit raw PII (card numbers, SSNs) in API responses.",
            reproduction=(f"GET {url}  (as a logged-in user)", f"The JSON includes: {', '.join(fields)}."),
            evidence_ids=(ev,), tags=("pii_exposure", "data_exposure") + (("secret_exposure",) if high else ()),
        )  # fmt: skip

    # -- C8.2 export / invoice / share-link leaks -------------------------------------------

    def _export_targets(self, rc: RunContext) -> list[tuple[str, str]]:
        base = origin(rc.scope.target)
        out: list[tuple[str, str]] = []
        seen: set[str] = set()

        def add(url: str, label: str) -> None:
            path = urlsplit(url).path
            if path in seen or looks_destructive(url):
                return
            seen.add(path)
            out.append((url, label))

        for e in rc.sitemap.endpoints:
            if e.method not in (None, "GET"):
                continue
            url = _endpoint_url(base, e)
            if url is not None and _words(e.path) & EXPORT_WORDS:
                add(url, e.label())
        for pg in rc.sitemap.pages:
            if pg.url.startswith(("http://", "https://")) and "[REDACTED" not in pg.url \
                    and _words(urlsplit(pg.url).path) & EXPORT_WORDS:
                add(pg.url, "GET " + (urlsplit(pg.url).path or "/"))
        return out[:MAX_EXPORT]

    async def _export_leaks(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        targets = self._export_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no export, invoice, receipt or share-link resource to check")
        rc.note(check_id, f"fetched {len(targets)} export/share resource(s) logged out")
        out: list[FindingDraft] = []
        with isolated_jar(rc):  # anonymous: an empty cookie jar, no auth header
            for url, label in targets:
                out += await self._probe_export(rc, check_id, url, label)
        return _merge(out)

    async def _probe_export(self, rc: RunContext, check_id: str, url: str, label: str) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or r.status_code >= 400 or not r.content:
            return []
        ctype = r.headers.get("content-type", "").lower()
        body = _json(r)
        secret_fields, pii_fields = scan_sensitive(body, urlsplit(url).path) if body is not None else (set(), set())
        is_document = any(t in ctype for t in _DOC_TYPES)
        is_record_list = isinstance(body, list) and len(body) >= 1
        if not (secret_fields or pii_fields or is_document or is_record_list):
            return []
        ev = record(rc, check_id, r, f"anonymous export fetch: {label}")
        return [self._export_finding(url, label, secret_fields, pii_fields, ctype, ev)]

    def _export_finding(self, url: str, label: str, secret_fields: set[str], pii_fields: set[str],
                       ctype: str, ev: str) -> FindingDraft:  # fmt: skip
        fields = sorted(secret_fields | pii_fields)
        high = bool(secret_fields)
        detail = (f" It includes sensitive field(s): {', '.join(fields)}." if fields
                  else f" It returned a {ctype.split(';')[0] or 'data'} document to an anonymous caller.")
        return FindingDraft(
            title=f"Export/share resource readable without signing in: {label}",
            severity=Severity.HIGH if high else Severity.MEDIUM, url=url,
            description="This export, invoice or share-link resource returned data when fetched with no session at "
                        "all." + detail + " Field names are shown; values are not stored.",
            business_impact="Documents meant for one customer that anyone can fetch are a data breach: invoices, "
                            "exports and share links can expose names, addresses, orders and payment details.",
            recommendation="Require the owner's session on every export, invoice and share-link URL; make share "
                           "tokens long, random and expiring; and don't put personal data in guessable URLs.",
            reproduction=(f"GET {url}  (no cookies, no auth)", "The resource returns data instead of 401/403."),
            evidence_ids=(ev,), tags=("data_exposure", "share_link") + (("pii_exposure",) if fields else ()),
        )  # fmt: skip

    # -- C8.6 search-engine exposure --------------------------------------------------------

    async def _search_exposure(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        out += await self._robots_disclosure(rc, check_id)
        if _not_public(urlsplit(rc.scope.target).hostname or ""):
            rc.note(check_id, "search engines can't reach this address (this machine or an internal network); whether pages "
                              "can be indexed is judged on the deployed site")  # fmt: skip
        elif rc.scratch.get("robots_blocks_all"):
            rc.note(check_id, "robots.txt keeps all search engines out (Disallow: /), so indexable pages are not reported")
        else:
            out += await self._indexable_pages(rc, check_id)
        return out

    async def _robots_disclosure(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        r = await fetch(rc, check_id, join(rc.scope.target, "robots.txt"))
        disallows: list[str] = []
        if r is not None and r.status_code < 400 and "text" in r.headers.get("content-type", "").lower():
            rc.scratch["robots_blocks_all"] = blocks_everyone(r.text)
            for line in r.text.splitlines():
                if line.strip().lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        disallows.append(path)
        disallows = disallows or list(rc.sitemap.robots_disallow)
        sensitive = [p for p in disallows if _words(p) & SENSITIVE_PATH_WORDS]
        if not sensitive:
            if disallows:
                rc.note(check_id, "robots.txt has Disallow entries but none name a sensitive path")
            return []
        shown = ", ".join(sorted(set(sensitive))[:10])
        ev = record(rc, check_id, r, "robots.txt discloses sensitive paths") if r is not None else ""
        return [FindingDraft(
            title="robots.txt advertises sensitive paths",
            severity=Severity.LOW, url=join(rc.scope.target, "robots.txt"),
            description=f"robots.txt lists sensitive path(s) under Disallow: {shown}. robots.txt is public, so a "
                        "Disallow entry tells an attacker exactly where an admin area, backup or config path is "
                        "rather than hiding it.",
            business_impact="Pointing attackers straight at admin, backup or internal paths makes those the first "
                            "things probed, and search engines may still index what is only Disallowed.",
            recommendation="Don't rely on robots.txt to hide anything. Protect sensitive paths with authentication "
                           "and network rules, and keep them out of robots.txt.",
            reproduction=(f"GET {join(rc.scope.target, 'robots.txt')}", f"Disallow entries include: {shown}."),
            evidence_ids=(ev,) if ev else (), tags=("search_exposure", "information_disclosure"),
        )]  # fmt: skip

    def _sensitive_pages(self, rc: RunContext) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for pg in rc.sitemap.pages:
            path = urlsplit(pg.url).path
            if pg.url.startswith(("http://", "https://")) and "[REDACTED" not in pg.url and path not in seen \
                    and (pg.status or 200) < 400 and _words(path) & SENSITIVE_PATH_WORDS:
                seen.add(path)
                out.append(pg.url)
        return out[:MAX_EXPORT]

    async def _indexable_pages(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        staging = rc.scope.environment is Environment.STAGING
        if staging:
            home = await fetch(rc, check_id, origin(rc.scope.target) + "/")
            if home is not None and home.status_code < 400 and not _noindex(home):
                ev = record(rc, check_id, home, "staging home is indexable")
                out.append(self._indexable_finding(origin(rc.scope.target) + "/", ev, staging=True))
        for url in self._sensitive_pages(rc):
            r = await fetch(rc, check_id, url)
            if r is not None and r.status_code < 400 and not _noindex(r):
                ev = record(rc, check_id, r, "sensitive page is indexable")
                out.append(self._indexable_finding(url, ev, staging=False))
        return _merge(out)

    def _indexable_finding(self, url: str, ev: str, *, staging: bool) -> FindingDraft:
        what = "This staging site" if staging else "A sensitive page"
        return FindingDraft(
            title=("Staging site is indexable by search engines" if staging
                   else "Sensitive page is indexable by search engines"),
            severity=Severity.LOW, url=url,
            description=f"{what} is served without a noindex directive (no 'X-Robots-Tag: noindex' header and no "
                        "robots meta tag), so a crawler is free to index it and it can surface in search results.",
            business_impact=("A staging copy indexed by search engines leaks pre-release content and an extra attack "
                             "surface." if staging else "Private or administrative pages turning up in search results "
                             "hand attackers a map and can expose customer data."),
            recommendation="Send 'X-Robots-Tag: noindex' (or a robots meta tag) on non-public pages, and put staging "
                           "behind authentication so it is neither reachable nor indexable.",
            reproduction=(f"GET {url}", "The response carries no noindex header or meta tag."),
            evidence_ids=(ev,), tags=("search_exposure", "information_disclosure"),
        )  # fmt: skip

    # -- C8.8 account data export (export side only) ----------------------------------------

    def _account_export_url(self, rc: RunContext) -> str | None:
        base = origin(rc.scope.target)
        for e in rc.sitemap.endpoints:
            if e.method not in (None, "GET") or "{" in e.path:
                continue
            words = _words(e.path)
            is_export = bool(words & ACCOUNT_EXPORT_WORDS) or (
                {"account", "profile", "user", "me"} & words and {"export", "download", "data"} & words)
            if is_export and not looks_destructive(base + e.path):
                return base + e.path
        return None

    async def _account_export(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        creds = credentials(rc, role="user") or credentials(rc)
        if not creds:
            raise NotApplicableError("no user test account is configured, so the data export can't be requested")
        url = self._account_export_url(rc)
        if url is None:
            raise NotApplicableError("recon found no account data-export (GDPR / download-my-data) endpoint")
        # The deletion half is destructive and is never run automatically; only the export is checked.
        rc.note(check_id, "account deletion is not exercised automatically (it is destructive); only the data-export "
                          "side is checked")  # fmt: skip
        with isolated_jar(rc):
            session = await login_isolated(rc, creds[0], check_id)
            if not session.authenticated:
                raise NotApplicableError(f"could not log in the user test account ({session.detail or 'no session'})")
            r = await fetch(rc, check_id, url, headers=identity_headers(rc, session))
            email = creds[0].username if "@" in creds[0].username else None
            if r is None or r.status_code >= 400:
                status = r.status_code if r is not None else "no response"
                ev = record(rc, check_id, r, f"export request failed ({status})") if r is not None else ""
                return [self._export_broken_finding(url, f"returned {status}", ev)]
            body = r.content or b""
            has_data = len(body) > 32 and (email is None or email.encode() in body or email in r.text)
            if not has_data:
                ev = record(rc, check_id, r, "export returned no account data")
                return [self._export_broken_finding(url, "returned no recognisable account data", ev)]
            secret_fields, pii_fields = scan_sensitive(_json(r) or {})
            if secret_fields:
                ev = record(rc, check_id, r, f"export includes {sorted(secret_fields)}")
                return [self._export_oversharing_finding(url, sorted(secret_fields), ev)]
            rc.note(check_id, "the account data export returned the logged-in account's data")
            return []

    def _export_broken_finding(self, url: str, detail: str, ev: str) -> FindingDraft:
        return FindingDraft(
            title="Account data export does not return the account's data",
            severity=Severity.LOW, url=url,
            description=f"The data-export feature for the logged-in account {detail}, so a data-subject access "
                        "request isn't fulfilled. Deletion was not tested (it is destructive and never run "
                        "automatically).",
            business_impact="A data-export feature that doesn't deliver the user's data fails GDPR-style data-subject "
                            "rights and erodes trust; regulators can act on unmet access requests.",
            recommendation="Make sure the export endpoint returns the account's own data for an authenticated "
                           "data-subject request, and test deletion and export end to end.",
            reproduction=(f"GET {url}  (as a logged-in user)", f"The export {detail}."),
            evidence_ids=(ev,) if ev else (), tags=("account_export", "data_subject_rights"),
        )  # fmt: skip

    def _export_oversharing_finding(self, url: str, fields: list[str], ev: str) -> FindingDraft:
        return FindingDraft(
            title="Account data export includes secret fields",
            severity=Severity.MEDIUM, url=url,
            description=f"The account data export carries secret field(s) the user should never receive: "
                        f"{', '.join(fields)}. Field names are shown; their values are not stored.",
            business_impact="Putting password hashes, tokens or secrets into a user-downloadable export hands them to "
                            "anyone who gets the file, widening the blast radius of a single leaked download.",
            recommendation="Export only the user's own content and profile data; never include credentials, hashes, "
                           "internal tokens or other secrets in a data-subject export.",
            reproduction=(f"GET {url}  (as a logged-in user)", f"The export includes: {', '.join(fields)}."),
            evidence_ids=(ev,), tags=("account_export", "pii_exposure", "secret_exposure"),
        )  # fmt: skip

    # -- verification -----------------------------------------------------------------------

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if not finding.url:
            return None
        if check_id == "C8.1":
            creds = credentials(rc, role="user") or credentials(rc)
            if not creds:
                return None
            label = finding.title.split(": ", 1)[-1]
            with isolated_jar(rc):
                session = await login_isolated(rc, creds[0], check_id)
                if not session.authenticated:
                    return None
                again = await self._scan_api(rc, check_id, finding.url, label, identity_headers(rc, session))
        elif check_id == "C8.2":
            label = finding.title.split(": ", 1)[-1]
            with isolated_jar(rc):
                again = await self._probe_export(rc, check_id, finding.url, label)
        else:
            return None  # C8.6 is passive; re-probing adds nothing
        same = [d for d in again if d.title == finding.title]
        if same:
            return VerifyResult(True, tuple(e for d in same for e in d.evidence_ids), "probed again: still present")
        return VerifyResult(False, (), "probed again: not seen the second time")


def blocks_everyone(robots: str) -> bool:
    """True if robots.txt tells every crawler to stay out of the whole site, with no exceptions."""
    groups: list[tuple[set[str], list[tuple[str, str]]]] = []
    for line in robots.splitlines():
        key, _, value = line.split("#")[0].partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "user-agent":
            if not groups or groups[-1][1]:  # agents named one after another share the rules below them
                groups.append((set(), []))
            groups[-1][0].add(value.lower())
        elif key in ("allow", "disallow") and groups:
            groups[-1][1].append((key, value))
    closed = [("disallow", "/") in rules and not any(k == "allow" and v for k, v in rules) for _, rules in groups]
    return any("*" in agents for agents, _ in groups) and all(closed)


def _not_public(host: str) -> bool:
    """True if the address only works on this machine or on an internal network."""
    host = host.strip("[]").lower()
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return True
    try:
        return is_internal(host)
    except ValueError:
        return False


def _noindex(r: httpx.Response) -> bool:
    if "noindex" in r.headers.get("x-robots-tag", "").lower():
        return True
    if "html" in r.headers.get("content-type", "").lower():
        return bool(re.search(r"<meta[^>]+name=[\"']robots[\"'][^>]*noindex", r.text, re.I))
    return False


def _merge(drafts: list[FindingDraft]) -> list[FindingDraft]:
    from seccheck.checks._common import merge_same_title

    return merge_same_title(drafts)
