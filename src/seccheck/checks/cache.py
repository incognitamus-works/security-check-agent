"""C7.7 web cache checks (B17c part 3): can a shared cache store a private page, or a page someone altered?

* **Headers** (read-only): does a page with the test account's own data allow shared caches to store it?
* **Deception**: opens the test account's own private page under a random made-up address ending in ``.css``,
  then the same address logged out. Only the test account's page can end up in the cache.
* **Poisoning** (staging only): sends one odd ``X-Forwarded-Host`` with a random query value and looks if a
  plain request for that same address gets the altered page. It first proves, from the cache's own HIT/MISS
  headers, that the cache keeps addresses with different query values apart. If it can't, it sends nothing,
  because real visitors could then get the altered page.

Every address tested is random, so no real visitor asks for it, and cached copies expire by themselves. The
last two need approval, because the agent can't remove what a cache stored.
"""

from __future__ import annotations

import re
import secrets
from urllib.parse import urlsplit, urlunsplit

import httpx

from seccheck.checks._common import fetch, no_fragment, origin
from seccheck.checks.access import _mentions, path_words, safe_to_get
from seccheck.checks.auth_session import Session, credentials, identity_headers, isolated_jar, login_isolated
from seccheck.checks.base import CheckModule, FindingDraft, RunContext, VerifyResult
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.safety import ActionIntent, Effect

PRIVATE_WORDS = frozenset({"account", "profile", "me", "whoami", "settings", "dashboard", "user", "orders", "addresses"})
MAX_CANDIDATES = 12
MAX_PRIVATE_PAGES = 3
_STATE_HEADERS = ("cf-cache-status", "x-cache-status", "x-cache", "x-proxy-cache", "x-drupal-cache")


def cache_state(r: httpx.Response | None) -> str | None:
    """What the cache says about this answer: "hit", "miss" or None (it doesn't say)."""
    if r is None:
        return None
    for name in _STATE_HEADERS:
        value = r.headers.get(name, "").lower()
        if "hit" in value:
            return "hit"
        if "miss" in value:
            return "miss"
    return "hit" if re.fullmatch(r"0*[1-9]\d*", r.headers.get("age", "").strip()) else None


def shared_cacheable(r: httpx.Response) -> bool:
    cc = {p.strip().lower() for p in r.headers.get("cache-control", "").split(",")}
    if any(p.split("=")[0] in ("private", "no-store", "no-cache") for p in cc):
        return False
    vary = {v.strip().lower() for v in r.headers.get("vary", "").split(",")}
    return bool("public" in cc or any(re.fullmatch(r"s-maxage=0*[1-9]\d*", p) for p in cc)) \
        and not vary & {"*", "cookie", "authorization"}


class CacheModule(CheckModule):
    check_ids = ("C7.7",)

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        with isolated_jar(rc):
            out = await self._private_pages(rc)
            rc.http.cookies.clear()
            return out + await self._poisoning(rc)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if "cache_headers" not in finding.tags:
            return None  # already shown by two requests; repeating it would store another copy
        with isolated_jar(rc):
            again = await self._private_pages(rc, headers_only=True)
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    async def _approved(self, rc: RunContext, url: str, what: str, risk: str) -> bool:
        return bool(await rc.gate.authorize(ActionIntent(
            check_id="C7.7", method="GET", url=url, what=what, risk=risk,
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=False,
        )))  # fmt: skip

    async def _get(self, rc: RunContext, url: str, s: Session | None) -> httpx.Response | None:
        return await fetch(rc, "C7.7", url, headers=identity_headers(rc, s), follow=False)

    # -- private pages: headers and deception --------------------------------------------------

    def _candidates(self, rc: RunContext) -> list[str]:
        base = origin(rc.scope.target)
        urls = [p.url for p in rc.sitemap.login_only_pages()]
        urls += [p.url for p in rc.sitemap.pages if path_words(urlsplit(p.url).path) & PRIVATE_WORDS]
        urls += [base + e.path for e in rc.sitemap.api_endpoints() if e.method in (None, "GET") and "{" not in e.path
                 and base.endswith(e.host or "") and path_words(e.path) & PRIVATE_WORDS]  # fmt: skip
        return [u for u in dict.fromkeys(map(no_fragment, urls)) if safe_to_get(urlsplit(u).path)][:MAX_CANDIDATES]

    async def _private_pages(self, rc: RunContext, *, headers_only: bool = False) -> list[FindingDraft]:
        users = credentials(rc, "user")
        email = users[0].username if users and "@" in users[0].username else None
        if email is None:
            rc.partial("C7.7", "private pages were not checked: this needs a user test account whose username is an email")
            return []
        s = await login_isolated(rc, users[0], "C7.7")
        if not s.authenticated:
            rc.partial("C7.7", f"could not log in the test account ({s.detail or 'no session'}); private pages not checked")
            return []
        out: list[FindingDraft] = []
        found = 0
        for url in self._candidates(rc):
            page = await self._get(rc, url, s)
            if not _mentions(page, email) or _mentions(await self._get(rc, url, None), email):
                continue  # not a page with the account's data, or one that is open to everyone anyway (C3.4)
            found += 1
            if shared_cacheable(page):
                ev = rc.evidence.record_http(page, check_id="C7.7", label="private page with shared caching allowed")
                out.append(FindingDraft(
                    title=f"Private page may be stored by shared caches: {urlsplit(url).path}",
                    severity=Severity.MEDIUM, url=url,
                    description="This page shows the test account's own data, and its headers (Cache-Control: "
                                f"{page.headers.get('cache-control')}) let a CDN or proxy keep it and give it to others.",
                    business_impact="One customer's page can be shown to the next visitor.",
                    recommendation="Send Cache-Control: private, no-store on every page and API answer that depends on "
                                   "who is logged in.",
                    reproduction=("Log in as the test account", f"GET {url} and read its Cache-Control header"),
                    evidence_ids=(ev,), tags=("cache_headers",),
                ))  # fmt: skip
            if not headers_only and (draft := await self._deception(rc, url, s, email)):
                out.append(draft)
            if found == MAX_PRIVATE_PAGES:
                break
        if not found:
            rc.partial("C7.7", "no page showing the test account's email address was found; private pages were not judged")
        return out

    async def _deception(self, rc: RunContext, url: str, s: Session, email: str) -> FindingDraft | None:
        p = urlsplit(url)
        odd = urlunsplit((p.scheme, p.netloc, f"{p.path.rstrip('/')}/seccheck-{secrets.token_hex(6)}.css", "", ""))
        if not await self._approved(
            rc, odd, "Open the test account's own private page under a random address ending in .css, then again logged out",
            "If a cache stores it, the test account's page stays readable at that random address until it expires.",
        ):  # fmt: skip
            return None
        if not _mentions(await self._get(rc, odd, s), email):
            return None
        after = await self._get(rc, odd, None)
        if not _mentions(after, email):
            rc.note("C7.7", f"{p.path} also answers under made-up addresses, but no cache kept the private page")
            return None
        ev = rc.evidence.record_http(after, check_id="C7.7", label="private page served logged out from the cache")
        return FindingDraft(
            title=f"A cache gives a private page to visitors who are not logged in: {p.path}",
            severity=Severity.HIGH, url=url,
            description=f"{p.path} also answers when a made-up file name ending in .css is added. After the test account "
                        "opened such an address, the same address showed its private page without any login, although "
                        f"{p.path} itself needs one.",
            business_impact="Someone who gets a customer to open a prepared link can then read that customer's page.",
            recommendation="Answer 404 for unknown paths below a page, send Cache-Control: private, no-store on private "
                           "pages, and let the CDN cache by content type instead of by file ending.",
            reproduction=("Log in as the test account", f"GET {odd}", "GET the same address logged out: the page is shown"),
            evidence_ids=(ev,), tags=("cache_deception",),
        )  # fmt: skip

    # -- poisoning -----------------------------------------------------------------------------

    async def _poisoning(self, rc: RunContext) -> list[FindingDraft]:
        if rc.scope.environment is Environment.PRODUCTION:
            rc.note("C7.7", "altered requests to the cache are only tested on staging")
            return []
        base = no_fragment(rc.scope.target).split("?", 1)[0]

        def fresh() -> str:
            return f"{base}?seccheck={secrets.token_hex(8)}"

        one, two = fresh(), fresh()
        states = [cache_state(await self._get(rc, u, None)) for u in (one, one, two)]
        if states[1] != "hit":
            rc.note("C7.7", "the start page doesn't show that a shared cache keeps it; altered requests were not sent")
            return []
        if states != ["miss", "hit", "miss"]:
            rc.partial("C7.7", "the cache seems to ignore the query, so an altered page could reach real visitors; altered "
                               "requests were not sent and poisoning was not assessed")  # fmt: skip
            return []
        url, marker = fresh(), f"seccheck-{secrets.token_hex(6)}.invalid"
        if not await self._approved(
            rc, url, "Send one request with a made-up X-Forwarded-Host for the start page, under a random query value",
            "If the cache stores it, the altered page stays at that random address until it expires.",
        ):  # fmt: skip
            return []
        sent = await fetch(rc, "C7.7", url, headers={"X-Forwarded-Host": marker}, follow=False)
        plain = await self._get(rc, url, None)

        def shows(r: httpx.Response | None) -> bool:
            return r is not None and (marker in r.text or marker in r.headers.get("location", ""))

        if not shows(plain):
            rc.note("C7.7", "X-Forwarded-Host " + ("changes the page, but the cache did not keep the change" if shows(sent)
                                                   else "does not change the page") + "; other headers were not tried")  # fmt: skip
            return []
        ev = rc.evidence.record_http(plain, check_id="C7.7", label="altered page served to a plain request")
        return [FindingDraft(
            title="A cache keeps pages that a visitor's header altered", severity=Severity.HIGH, url=base,
            description="A request with a made-up X-Forwarded-Host changed the start page, and a plain request for the "
                        "same address then got the changed page from the cache. Tested only under a random query value "
                        "that no visitor uses.",
            business_impact="One request can change what every visitor gets, such as where scripts or links point.",
            recommendation="Ignore X-Forwarded-Host unless your own proxy sets it, build links from a configured host "
                           "name, and add any header that changes a page to the cache key.",
            reproduction=(f"GET {url} with X-Forwarded-Host: {marker}", "GET the same address without the header",
                          "The made-up host is still in the page"),
            evidence_ids=(ev,), tags=("cache_poisoning",),
        )]  # fmt: skip
