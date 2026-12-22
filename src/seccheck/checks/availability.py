"""C6 availability / crash-risk checks, capped and read-only (B14): the AvailabilityModule.

Two high-priority resource-exhaustion checks. Both only ever send **GET**
requests (reads need no gate permit, and nothing is written), and both are
hard-capped so a check can never turn into a flood or pull a huge payload:

* **C6.1 Missing rate limits on expensive endpoints** - picks the few GET
  endpoints that look expensive (search, export, report/PDF generation) and
  sends a small, capped burst of identical reads, spaced by the global rate
  limiter. If the server never answers with a throttling signal (a ``429``, a
  ``Retry-After`` or a ``RateLimit`` header) across the whole capped burst, it
  is not rate-limiting that endpoint. The probe is observational: it sends a
  bounded number of requests, not the thousands a real attacker would, so it is
  reported at medium confidence.
* **C6.2 Unbounded pagination / filters** - for a GET endpoint with a
  page-size parameter (``limit``, ``per_page``, ``page_size`` ...), it asks for
  one item and then for a large page, and compares how many records come back.
  If the large page returns roughly as many records as were asked for, the
  server honours an unbounded page size: one request can be made to return the
  whole table. The large page size is itself capped (``PAGE_BIG``) so the probe
  never asks for a runaway response.

Targets come from recon. Templated paths (``/api/items/{id}``) and
destructive-looking URLs are skipped, each check probes only a handful of
targets, and the site's responses are data, never instructions (R11).
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from seccheck.checks._common import fetch, origin, record
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.models.findings import Finding, Severity
from seccheck.safety.harm import looks_destructive

# -- C6.1 missing rate limits ---------------------------------------------------------------
MAX_EXPENSIVE = 3  # expensive endpoints probed per run
RATE_PROBES = 12  # identical reads sent to one endpoint, looking for a throttling response

# Path or parameter words that mark an endpoint as costly to serve.
EXPENSIVE_WORDS = frozenset({
    "search", "query", "find", "filter", "lookup", "autocomplete", "suggest",
    "export", "download", "report", "reports", "pdf", "csv", "xls", "xlsx", "invoice",
    "generate", "render", "aggregate", "analytics", "stats", "statistics", "bulk",
})  # fmt: skip
# Response header names (lower-cased) that show the server is rate-limiting.
_RATE_HEADERS = ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-rate-limit-limit",
                 "ratelimit-limit", "ratelimit-remaining", "x-ratelimit-reset")  # fmt: skip

# -- C6.2 unbounded pagination --------------------------------------------------------------
MAX_PAGINATED = 10  # paginated endpoints probed per run
PAGE_SMALL = 1  # baseline page size
PAGE_BIG = 1000  # large page size requested; bounded so the probe never asks for a runaway response
UNCAPPED_MIN = 200  # the large page must return at least this many records to count as uncapped
GROWTH = 10  # ... and at least this many times the baseline count

PAGINATION_PARAMS = frozenset({
    "limit", "per_page", "perpage", "page_size", "pagesize", "size", "count",
    "take", "rows", "max", "maxresults", "max_results", "pagelen", "length", "top",
})  # fmt: skip


def _words(text: str) -> set[str]:
    out: set[str] = set()
    for chunk in text.replace("-", "/").replace("_", "/").replace(".", "/").split("/"):
        if chunk:
            out.add(chunk.lower())
    return out


def _endpoint_url(base: str, e) -> str | None:  # noqa: ANN001
    """A concrete URL for a GET endpoint, or None if its path is templated and no example exists."""
    example = next((x for x in e.examples if x.startswith(("http://", "https://")) and "[REDACTED" not in x), None)
    if example:
        return example
    if "{" in e.path:
        return None
    return base + e.path


def _set_query_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


@dataclass(frozen=True)
class RateTarget:
    url: str
    label: str  # "GET /rest/products/search"
    why: str  # the expensive signal that matched


@dataclass(frozen=True)
class PageTarget:
    url: str  # full URL, other parameters at their recon values
    param: str  # the page-size parameter to vary
    label: str


def expensive_targets(rc: RunContext) -> list[RateTarget]:
    """Concrete GET endpoints (and GET search forms) that look costly to serve."""
    base = origin(rc.scope.target)
    out: list[RateTarget] = []
    seen: set[str] = set()

    def add(url: str, label: str, why: str) -> None:
        if looks_destructive(url):
            return
        key = urlsplit(url).path
        if key in seen:
            return
        seen.add(key)
        out.append(RateTarget(url, label, why))

    for e in rc.sitemap.endpoints:
        if e.method not in (None, "GET"):
            continue
        url = _endpoint_url(base, e)
        if url is None:
            continue
        hit = (_words(e.path) | {p.lower() for p in e.query_params}) & EXPENSIVE_WORDS
        if hit:
            add(url, e.label(), f"path/parameter names {sorted(hit)[0]!r}")

    for f in rc.sitemap.forms:
        if f.method.upper() != "GET" or not f.action or not f.action.startswith(("http://", "https://")):
            continue
        if "search" in f.kinds or _words(f.action) & EXPENSIVE_WORDS:
            text = next((fld.name for fld in f.fields if fld.type in ("text", "search")), None)
            url = _set_query_param(f.action, text, "seccheck") if text else f.action
            add(url, f"GET {urlsplit(f.action).path} (form)", "a search form")

    return out


def paginated_targets(rc: RunContext) -> list[PageTarget]:
    """Concrete GET endpoints that carry a page-size parameter."""
    base = origin(rc.scope.target)
    out: list[PageTarget] = []
    seen: set[str] = set()
    for e in rc.sitemap.endpoints:
        if e.method not in (None, "GET"):
            continue
        url = _endpoint_url(base, e)
        if url is None or looks_destructive(url):
            continue
        for param in e.query_params:
            if param.lower() not in PAGINATION_PARAMS:
                continue
            key = urlsplit(url).path + "?" + param
            if key in seen:
                continue
            seen.add(key)
            out.append(PageTarget(url, param, e.label()))
    return out


def _throttled(r: httpx.Response) -> bool:
    if r.status_code == 429:
        return True
    return any(h in r.headers for h in _RATE_HEADERS)


def _record_count(r: httpx.Response) -> int | None:
    """Number of records in a JSON list response, or None if it isn't one."""
    try:
        data = r.json()
    except (ValueError, httpx.HTTPError):
        return None
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        for key in ("data", "items", "results", "rows", "records", "products", "users", "orders", "content"):
            value = data.get(key)
            if isinstance(value, list):
                return len(value)
    return None


class AvailabilityModule(CheckModule):
    check_ids = ("C6.1", "C6.2")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C6.1":
            return await self._rate_limits(rc, check_id)
        return await self._pagination(rc, check_id)

    # -- C6.1 missing rate limits -----------------------------------------------------------

    async def _rate_limits(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        targets = expensive_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no expensive GET endpoint (search, export or report) to probe")
        targets = targets[:MAX_EXPENSIVE]
        rc.note(check_id, f"sent up to {RATE_PROBES} capped reads to {len(targets)} expensive endpoint(s)")
        out: list[FindingDraft] = []
        for t in targets:
            out += await self._probe_rate(rc, check_id, t)
        return out

    async def _probe_rate(self, rc: RunContext, check_id: str, t: RateTarget) -> list[FindingDraft]:
        last: httpx.Response | None = None
        sent = 0
        for _ in range(RATE_PROBES):
            r = await fetch(rc, check_id, t.url)
            if r is None:
                break
            sent += 1
            last = r
            if _throttled(r):
                return []  # the server throttled within the cap: it is rate-limiting this endpoint
        if last is None or sent < RATE_PROBES or last.status_code >= 500:
            return []  # couldn't complete the capped burst, or the endpoint was erroring: no claim
        ev = record(rc, check_id, last, f"no throttling after {sent} reads")
        return [self._rate_finding(t, sent, ev)]

    def _rate_finding(self, t: RateTarget, sent: int, ev: str) -> FindingDraft:
        return FindingDraft(
            title=f"No rate limiting on an expensive endpoint: {t.label}",
            severity=Severity.MEDIUM, url=t.url,
            description=f"{sent} identical requests to this endpoint (expensive because its {t.why}) were all answered "
                        "without any throttling: no 429, no Retry-After and no RateLimit header appeared. A bounded, "
                        "capped burst was sent, not a flood; a real attacker would send far more.",
            business_impact="An endpoint that does real work per request and has no rate limit can be hammered to "
                            "exhaust CPU, database or third-party-API quota, slowing or taking the site down, and "
                            "running up its bills.",
            recommendation="Rate-limit expensive endpoints per client (IP, account or API key), return 429 with "
                           "Retry-After past the limit, and cache or queue heavy work such as report and PDF "
                           "generation.",
            reproduction=(f"GET {t.url}  (repeated {sent} times)",
                          "Every response is served normally; none carries a 429 or a RateLimit header."),
            evidence_ids=(ev,), tags=("rate_limit", "availability", "dos"),
        )  # fmt: skip

    # -- C6.2 unbounded pagination ----------------------------------------------------------

    async def _pagination(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        targets = paginated_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no GET endpoint with a page-size parameter (limit, per_page ...)")
        targets = targets[:MAX_PAGINATED]
        rc.note(check_id, f"compared a small and a large page on {len(targets)} paginated endpoint(s)")
        out: list[FindingDraft] = []
        for t in targets:
            out += await self._probe_pagination(rc, check_id, t)
        return _merge(out)

    async def _probe_pagination(self, rc: RunContext, check_id: str, t: PageTarget) -> list[FindingDraft]:
        small = await fetch(rc, check_id, _set_query_param(t.url, t.param, str(PAGE_SMALL)))
        big = await fetch(rc, check_id, _set_query_param(t.url, t.param, str(PAGE_BIG)))
        if small is None or big is None or small.status_code >= 400 or big.status_code >= 400:
            return []
        n_small, n_big = _record_count(small), _record_count(big)
        if n_small is None or n_big is None:
            rc.note(check_id, f"{t.label}: response was not a JSON list, so page size couldn't be measured")
            return []
        if n_big >= UNCAPPED_MIN and n_big >= max(n_small, 1) * GROWTH:
            ev = record(rc, check_id, big, f"page size {t.param} honoured ({n_big} records)")
            return [self._pagination_finding(t, n_small, n_big, ev)]
        return []

    def _pagination_finding(self, t: PageTarget, n_small: int, n_big: int, ev: str) -> FindingDraft:
        label = f"{urlsplit(t.url).path} ({t.param})"
        return FindingDraft(
            title=f"Unbounded page size honoured by an endpoint: {label}",
            severity=Severity.MEDIUM, url=t.url,
            description=f"Asking for '{t.param}={PAGE_SMALL}' returned {n_small} record(s); asking for "
                        f"'{t.param}={PAGE_BIG}' returned {n_big}. The server applies no upper bound to the page "
                        "size, so a single request can be made to return the whole collection.",
            business_impact="One request that returns the entire table costs the server a lot of memory and database "
                            "work and makes the site easy to slow down or scrape in bulk.",
            recommendation=f"Cap the page size server-side (clamp '{t.param}' to a sensible maximum such as 100), and "
                           "paginate with a cursor rather than trusting a client-supplied size.",
            reproduction=(f"GET {_set_query_param(t.url, t.param, str(PAGE_BIG))}",
                          f"The response carries {n_big} records, close to the requested {PAGE_BIG}."),
            evidence_ids=(ev,), tags=("pagination", "availability", f"param:{t.param}"),
        )  # fmt: skip

    # -- verification -----------------------------------------------------------------------

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if not finding.url:
            return None
        if check_id == "C6.1":
            label = finding.title.split(": ", 1)[-1]  # reproduce the same title as the original probe
            again = await self._probe_rate(rc, check_id, RateTarget(finding.url, label, "the same reason"))
        else:
            param = next((t.removeprefix("param:") for t in finding.tags if t.startswith("param:")), None)
            if not param:
                return None
            again = await self._probe_pagination(rc, check_id, PageTarget(finding.url, param, finding.title))
        same = [d for d in again if d.title == finding.title]
        if same:
            return VerifyResult(True, tuple(e for d in same for e in d.evidence_ids), "probed again: still present")
        return VerifyResult(False, (), "probed again: not seen the second time")


def _merge(drafts: list[FindingDraft]) -> list[FindingDraft]:
    from seccheck.checks._common import merge_same_title

    return merge_same_title(drafts)
