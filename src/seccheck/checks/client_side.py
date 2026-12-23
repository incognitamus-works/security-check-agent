"""C7 client-side and browser security, the passive part (B8): C7.1, C7.3, C7.4, C7.5, C7.6.

Every request is a GET. The CORS and open-redirect probes only *name* an
outside origin (in an ``Origin`` header, or as a redirect parameter on a
``.invalid`` domain that can't resolve); redirects are never followed, and the
scope guard would refuse them anyway. C7.2 (CSRF) and C7.7 (cache poisoning)
need state-changing or cache-affecting requests and come with later modules.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from seccheck.checks._common import ProbeModule, fetch, header, join, no_fragment, origin, record, target
from seccheck.checks.base import FindingDraft, RunContext
from seccheck.models.findings import Severity
from seccheck.recon.parse import REDIRECT_PARAMS, names_redirect

CORS_TEST_ORIGIN = "https://seccheck-cors-test.invalid"
REDIRECT_TEST_URL = "https://seccheck-redirect-test.invalid/landing"
ALLOWED_INSIDE = "seccheck-allowed"  # marks a test value that carries an address the site itself uses
HSTS_MIN_AGE = 15_552_000  # 180 days

_SCRIPT_RE = re.compile(r"<script\b([^>]*)>", re.I)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>"']+)""")
_META_REFRESH_RE = re.compile(r"""<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]*>""", re.I)


def _draft(title: str, sev: Severity, url: str, desc: str, impact: str, fix: str, ev: str, *tags: str,
           repro: tuple[str, ...] = ()) -> FindingDraft:  # fmt: skip
    return FindingDraft(title=title, severity=sev, url=url, description=desc, business_impact=impact,
                        recommendation=fix, evidence_ids=(ev,), tags=tags,
                        reproduction=repro or (f"GET {url}", "Look at the response headers."))  # fmt: skip


def _with_redirect(url: str, value: Callable[[str], str]) -> str:
    """The URL with its redirect parameters set to ``value(old value)``."""
    parts = urlsplit(url)
    q = [(k, value(v) if k.lower() in REDIRECT_PARAMS else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), ""))


def _leads_away(url: str) -> bool:
    """True if a redirect parameter already holds a full address."""
    return any(k.lower() in REDIRECT_PARAMS and v.startswith(("http://", "https://")) for k, v in parse_qsl(urlsplit(url).query))


def _is_html(ct: str | None) -> bool:
    return bool(ct) and "html" in ct.lower()


def _csp_directives(csp: str) -> dict[str, str]:
    out = {}
    for part in csp.split(";"):
        bits = part.strip().split(None, 1)
        if bits:
            out[bits[0].lower()] = bits[1] if len(bits) > 1 else ""
    return out


class ClientSideModule(ProbeModule):
    check_ids = ("C7.1", "C7.3", "C7.4", "C7.5", "C7.6")

    def checks(self):
        return {
            "C7.1": (self._pages, self._headers),
            "C7.3": (self._pages, self._framing),
            "C7.4": (self._cors_targets, self._cors),
            "C7.5": (self._redirect_targets, self._redirect),
            "C7.6": (self._script_pages, self._scripts),
        }

    # -- targets -------------------------------------------------------------------------

    async def _pages(self, check_id: str, rc: RunContext) -> list[str]:
        return [target(rc)]

    async def _cors_targets(self, check_id: str, rc: RunContext) -> list[str]:
        urls = [target(rc)]
        for e in rc.sitemap.api_endpoints():
            if e.method in ("GET", None) and "{" not in e.path and e.examples:
                urls.append(no_fragment(e.examples[0]))
            elif e.method in ("GET", None) and "{" not in e.path and 200 in e.statuses:
                urls.append(join(target(rc), e.path))
            if len(urls) >= 4:
                break
        return urls

    async def _redirect_targets(self, check_id: str, rc: RunContext) -> list[str]:
        own = origin(target(rc)) + "/"
        seen: list[str] = []  # URLs with a redirect parameter, as the site itself uses them where known
        for e in rc.sitemap.endpoints:
            names = [q for q in e.query_params if q.lower() in REDIRECT_PARAMS]
            if names and e.method in ("GET", None) and "{" not in e.path:
                used = next((x for x in e.examples if x.startswith(own) and names_redirect(x)), None)
                seen.append(used or join(target(rc), e.path) + "?" + urlencode({names[0]: ""}))
        seen += [p.url for p in rc.sitemap.pages if names_redirect(p.url)]
        plain = [_with_redirect(u, lambda _: REDIRECT_TEST_URL) for u in seen]
        # An allow-list that only looks for an allowed address *somewhere* in the value lets this one through.
        around = [_with_redirect(u, lambda v: f"{REDIRECT_TEST_URL}?{ALLOWED_INSIDE}={v}") for u in seen if _leads_away(u)]
        return list(dict.fromkeys(plain))[:10] + list(dict.fromkeys(around))[:5]

    async def _script_pages(self, check_id: str, rc: RunContext) -> list[str]:
        urls = [no_fragment(target(rc))]
        for kind in ("checkout", "payment", "login"):
            fl = rc.sitemap.flow(kind)
            for page in (fl.pages if fl else [])[:2]:
                urls.append(no_fragment(page))
        return list(dict.fromkeys(urls))[:6]

    # -- C7.1 security headers ------------------------------------------------------------

    async def _headers(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None:
            return []
        out: list[FindingDraft] = []
        ev: str | None = None

        def evid() -> str:
            nonlocal ev
            ev = ev or record(rc, check_id, r, f"headers of {url}")
            return ev

        html = _is_html(header(r, "content-type"))
        csp = header(r, "content-security-policy")
        if html and not csp:
            ro = header(r, "content-security-policy-report-only")
            out.append(_draft(
                "Missing Content-Security-Policy header", Severity.MEDIUM, url,
                "The page sets no Content-Security-Policy" + (" (only a report-only policy, which blocks nothing)" if ro else "")
                + ", so the browser will run any script that gets injected into it.",
                "Any cross-site scripting bug becomes fully exploitable: an attacker's script can read what customers "
                "type, including card details on payment pages.",
                "Send a Content-Security-Policy that limits script sources (start with default-src 'self' and add "
                "what the site needs), first as report-only to find breakage.", evid(), "missing_csp",
            ))  # fmt: skip
        elif csp:
            d = _csp_directives(csp)
            scripts = d.get("script-src", d.get("default-src", ""))
            if "'unsafe-inline'" in scripts and "'nonce-" not in scripts and "'strict-dynamic'" not in scripts:
                out.append(_draft(
                    "Content-Security-Policy allows inline scripts", Severity.LOW, url,
                    "The policy's script sources include 'unsafe-inline' without a nonce or hash, so injected "
                    "inline scripts still run.",
                    "The policy gives little protection against cross-site scripting.",
                    "Replace 'unsafe-inline' with nonces or hashes for the inline scripts the site needs.", evid(),
                ))  # fmt: skip

        if urlsplit(str(r.url)).scheme == "https":
            hsts = header(r, "strict-transport-security")
            if not hsts:
                out.append(_draft(
                    "Missing Strict-Transport-Security header", Severity.MEDIUM, url,
                    "The HTTPS site doesn't tell browsers to always use HTTPS.",
                    "A visitor on a hostile network (public Wi-Fi) can be downgraded to plain HTTP and have their "
                    "session or login intercepted.",
                    f"Send Strict-Transport-Security: max-age={HSTS_MIN_AGE * 2}; includeSubDomains.", evid(),
                ))  # fmt: skip
            else:
                m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
                if not m or int(m.group(1)) < HSTS_MIN_AGE:
                    out.append(_draft(
                        "Strict-Transport-Security max-age is short", Severity.LOW, url,
                        f"HSTS is set ({hsts}) but for less than 180 days.",
                        "The protection lapses for visitors who haven't been back recently.",
                        f"Use max-age of at least {HSTS_MIN_AGE}.", evid(),
                    ))  # fmt: skip

        if (header(r, "x-content-type-options") or "").lower() != "nosniff":
            out.append(_draft(
                "Missing X-Content-Type-Options: nosniff", Severity.LOW, url,
                "Browsers may guess ('sniff') the type of responses instead of trusting Content-Type.",
                "Uploaded or user-supplied files can be run as script or HTML by the browser.",
                "Send X-Content-Type-Options: nosniff on every response.", evid(),
            ))  # fmt: skip
        if html and not header(r, "referrer-policy"):
            out.append(_draft(
                "Missing Referrer-Policy header", Severity.INFO, url,
                "No Referrer-Policy is set, so the browser default applies (modern browsers send only the origin "
                "to other sites, older ones send the full URL).",
                "Tokens or ids in URLs can leak to third parties in the Referer header on older browsers.",
                "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).", evid(),
            ))  # fmt: skip
        return out

    # -- C7.3 clickjacking ----------------------------------------------------------------

    async def _framing(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or not _is_html(header(r, "content-type")):
            return []
        xfo = (header(r, "x-frame-options") or "").upper()
        fa = _csp_directives(header(r, "content-security-policy") or "").get("frame-ancestors")
        if xfo in ("DENY", "SAMEORIGIN") or (fa is not None and "*" not in fa):
            return []
        return [_draft(
            "Page can be framed by other sites (clickjacking)", Severity.LOW, url,
            "Neither X-Frame-Options (DENY/SAMEORIGIN) nor a CSP frame-ancestors directive stops other sites from "
            "showing this page in a frame" + (f" (X-Frame-Options is {xfo!r}, which browsers ignore)" if xfo else "") + ".",
            "An attacker's page can overlay this one and trick logged-in customers into clicking buttons "
            "(change settings, confirm orders).",
            "Send Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers).",
            record(rc, check_id, r, f"framing headers of {url}"), "clickjacking",
        )]  # fmt: skip

    # -- C7.4 CORS ------------------------------------------------------------------------

    async def _cors(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        for test_origin in (CORS_TEST_ORIGIN, "null"):
            r = await fetch(rc, check_id, url, headers={"Origin": test_origin})
            if r is None:
                return out
            acao = header(r, "access-control-allow-origin")
            creds = (header(r, "access-control-allow-credentials") or "").lower() == "true"
            repro = (f"GET {url} with header Origin: {test_origin}",
                     "Look at Access-Control-Allow-Origin and Access-Control-Allow-Credentials.")  # fmt: skip
            if acao == test_origin and creds:
                out.append(_draft(
                    f"CORS trusts any origin with credentials (Origin: {test_origin})", Severity.HIGH, url,
                    f"The server echoes the Origin header ({test_origin}) back in Access-Control-Allow-Origin and "
                    "allows credentials, so any website can make logged-in requests and read the answers.",
                    "Any site a customer visits can read their account data (orders, addresses, tokens) through "
                    "their browser.",
                    "Allow only a fixed list of your own origins, and never reflect the Origin header with "
                    "credentials.", record(rc, check_id, r, f"CORS {test_origin} {url}"), "cors_credentials",
                    repro=repro,
                ))  # fmt: skip
                break
            if acao == test_origin and test_origin != "null":
                out.append(_draft(
                    "CORS reflects any origin", Severity.LOW, url,
                    "The server echoes any Origin header in Access-Control-Allow-Origin (without credentials).",
                    "Any website can read these responses from a visitor's browser; harmless for public data, a "
                    "leak for anything that depends on the visitor's network or a token sent another way.",
                    "Allow only your own origins.", record(rc, check_id, r, f"CORS {test_origin} {url}"),
                    repro=repro,
                ))  # fmt: skip
                break
            if acao == "*" and test_origin != "null":
                out.append(_draft(
                    "CORS allows every origin (Access-Control-Allow-Origin: *)", Severity.LOW, url,
                    "Responses carry Access-Control-Allow-Origin: *, so any website can read them from a "
                    "visitor's browser (cookies are not sent with a wildcard).",
                    "Fine for public data. If any of these endpoints return personal data based on something "
                    "other than cookies, other sites can read it.",
                    "Send Access-Control-Allow-Origin only on endpoints meant to be public, or list your own "
                    "origins.", record(rc, check_id, r, f"CORS * {url}"), repro=repro,
                ))  # fmt: skip
                break
        return out

    # -- C7.5 open redirects --------------------------------------------------------------

    async def _redirect(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url, follow=False)
        if r is None:
            return []
        test_host = urlsplit(REDIRECT_TEST_URL).hostname or ""
        loc = header(r, "location") or ""
        redirected = 300 <= r.status_code < 400 and (urlsplit(loc).hostname or "") == test_host
        if not redirected and r.status_code == 200 and test_host in r.text:
            redirected = bool(_META_REFRESH_RE.search(r.text)) and test_host in " ".join(_META_REFRESH_RE.findall(r.text))
        if not redirected:
            return []
        return [_draft(
            "Open redirect", Severity.MEDIUM, url,
            (f"The URL redirects to listed addresses, but accepts any other site ({REDIRECT_TEST_URL}) as long as a listed "
             "address appears somewhere in the value." if f"{ALLOWED_INSIDE}=" in unquote(url)
             else f"The URL sends visitors to any site named in its parameter (here {REDIRECT_TEST_URL})."),
            "Phishing links that start with your domain look trustworthy; open redirects also help steal OAuth "
            "tokens.",
            "Redirect only to relative paths or to an allow-list of your own hosts, matched exactly.",
            record(rc, check_id, r, f"redirect {url}"), "open_redirect",
            repro=(f"GET {url} without following redirects", "The Location header points at the test host."),
        )]  # fmt: skip

    # -- C7.6 third-party scripts and SRI --------------------------------------------------

    async def _scripts(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or not _is_html(header(r, "content-type")):
            return []
        own = {h.lower() for h in rc.scope.allowed_hosts}
        external, no_sri = [], []
        for m in _SCRIPT_RE.finditer(r.text):
            attrs = {k.lower(): v.strip("'\"") for k, v in _ATTR_RE.findall(m.group(1))}
            src = attrs.get("src")
            if not src:
                continue
            full = src if "://" in src else ("https:" + src if src.startswith("//") else None)
            host = (urlsplit(full).hostname or "").lower() if full else ""
            if not host or host in own:
                continue
            external.append(full)
            if not attrs.get("integrity"):
                no_sri.append(full)
        if not no_sri:
            return []
        pay_pages = set()
        for kind in ("checkout", "payment"):
            fl = rc.sitemap.flow(kind)
            pay_pages |= {no_fragment(p) for p in (fl.pages if fl else [])}
        payment = url in pay_pages
        listing = ", ".join(sorted(set(no_sri)))
        return [_draft(
            "Third-party scripts on a payment page without Subresource Integrity" if payment
            else "Third-party scripts loaded without Subresource Integrity",
            Severity.HIGH if payment else Severity.MEDIUM, url,
            f"{len(no_sri)} of {len(external)} scripts from other hosts load without an integrity hash: {listing}.",
            "If one of those hosts is compromised, its script runs with full access to your pages, including what "
            "customers type (card skimming, as in the Magecart attacks).",
            "Add integrity and crossorigin attributes to third-party scripts, or host them yourself; keep the list "
            "of third parties short, especially on checkout pages.",
            record(rc, check_id, r, f"scripts on {url}"), "third_party_script",
            repro=(f"GET {url}", "Find <script src> tags pointing at other hosts without an integrity attribute."),
        )]  # fmt: skip
