"""C6 availability / crash-risk checks, capped and read-only (B14): the AvailabilityModule.

Every check here only ever sends **GET** requests (reads need no gate permit,
and nothing is written), and each is hard-capped so a check can never turn into
a flood or pull a huge payload.

Two high-priority resource-exhaustion checks:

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

Three medium/low read-only checks:

* **C6.6 Slow-endpoint baseline** - times one GET to each of a sample of pages
  and endpoints, records the timing map in the run notes, and raises a low
  finding for any endpoint that is both far slower than the site's own median
  (``SLOW_FACTOR``) and over an absolute floor (``SLOW_FLOOR_S``), so a fast
  site is never flagged.
* **C6.7 Cache bypass / origin exposed** - when the homepage is served through a
  CDN/cache, it checks whether a throwaway query-string parameter turns a cache
  hit into an origin miss (the cache is trivially bypassed, so every unique URL
  reaches the origin), and scans response headers for a leaked origin/backend
  **public** IP that would let an attacker reach the origin directly, around the
  CDN/WAF.
* **C6.9 Scraping resistance** - for a GET endpoint whose path names a bulk
  dataset (products, users, reviews ...), checks whether one request returns a
  large array of records, i.e. the catalog, price list or user directory can be
  harvested in bulk with no friction.

Targets come from recon. Templated paths (``/api/items/{id}``) and
destructive-looking URLs are skipped, each check probes only a handful of
targets, and the site's responses are data, never instructions (R11).
"""

from __future__ import annotations

import ipaddress
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from statistics import median
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from seccheck.checks._common import fetch, may_probe, origin, record
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import english_words, plain_name, translate
from seccheck.models.findings import Finding, Severity
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.harm import looks_destructive, names_an_action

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

# -- C6.6 slow-endpoint baseline ------------------------------------------------------------
TIMING_SAMPLE = 15  # pages/endpoints timed to build the map
SLOW_FACTOR = 4.0  # an endpoint this many times the median counts as an outlier ...
SLOW_FLOOR_S = 1.0  # ... but only if it is also at least this many seconds (a fast site is never flagged)

# -- C6.7 cache bypass / origin exposure ----------------------------------------------------
CACHE_SAMPLE = 8  # responses scanned for a leaked origin address
# Headers (lower-cased) that show the response went through a CDN or cache.
CACHE_HEADERS = ("cf-cache-status", "x-cache", "age", "x-served-by", "x-varnish", "x-cache-hits",
                 "x-vercel-cache", "cdn-cache-control", "x-amz-cf-id")  # fmt: skip
# Headers whose value may be a backend/origin address behind the CDN.
ORIGIN_IP_HEADERS = ("x-served-by", "x-backend-server", "x-backend", "x-real-ip", "x-origin-ip",
                     "x-origin-server", "x-upstream-addr", "x-host", "via")  # fmt: skip
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# -- C6.3 large payloads (JSON nesting depth) -----------------------------------------------
MAX_PAYLOAD_TARGETS = 3  # POST JSON endpoints probed
SHALLOW_DEPTH = 2  # a tiny nested object, the baseline
NEST_DEPTH = 600  # deep enough to exceed a typical safe parser limit, small enough in bytes to be harmless

# -- C6.9 scraping resistance ---------------------------------------------------------------
MAX_BULK = 5  # bulk-dataset endpoints probed
SCRAPE_MIN = 20  # records in one response that count as "bulk retrievable"
BULK_DATASET_WORDS = frozenset({
    "products", "product", "items", "item", "catalog", "catalogue", "inventory",
    "users", "user", "members", "member", "customers", "customer", "accounts", "people", "directory",
    "reviews", "comments", "listings", "posts", "articles", "feedbacks",
})  # fmt: skip


def _words(text: str) -> set[str]:
    out: set[str] = set()
    for chunk in text.replace("-", "/").replace("_", "/").replace(".", "/").split("/"):
        if chunk:
            out.add(chunk.lower())
    return out | english_words(text)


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
        if names_an_action(url):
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
        hit = (_words(e.path) | {w for p in e.query_params for w in (p.lower(), *english_words(p))}) & EXPENSIVE_WORDS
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
        if url is None or names_an_action(url):
            continue
        for param in e.query_params:
            if param.lower() not in PAGINATION_PARAMS and plain_name(translate(param)) not in PAGINATION_PARAMS:
                continue
            key = urlsplit(url).path + "?" + param
            if key in seen:
                continue
            seen.add(key)
            out.append(PageTarget(url, param, e.label()))
    return out


def _nested(depth: int) -> dict:
    """A JSON object nested ``depth`` levels deep. Tiny in bytes; it only exercises parser recursion."""
    obj: dict = {}
    for _ in range(depth):
        obj = {"a": obj}
    return obj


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


@dataclass(frozen=True)
class UrlSample:
    url: str
    label: str


def sample_urls(rc: RunContext, limit: int) -> list[UrlSample]:
    """A deduplicated sample of concrete GET URLs to read: the homepage, pages, then GET endpoints."""
    base = origin(rc.scope.target)
    out: list[UrlSample] = []
    seen: set[str] = set()

    def add(url: str, label: str) -> None:
        path = urlsplit(url).path or "/"
        if path in seen or names_an_action(url):
            return
        seen.add(path)
        out.append(UrlSample(url, label))

    add(base + "/", "GET /")
    for pg in rc.sitemap.pages:
        if pg.url.startswith(("http://", "https://")) and (pg.status or 200) < 400 and "[REDACTED" not in pg.url:
            add(pg.url, "GET " + (urlsplit(pg.url).path or "/"))
    for e in rc.sitemap.endpoints:
        if e.method in (None, "GET"):
            url = _endpoint_url(base, e)
            if url:
                add(url, e.label())
    return out[:limit]


def _behind_cache(r: httpx.Response) -> bool:
    return any(h in r.headers for h in CACHE_HEADERS) or "cloudflare" in r.headers.get("server", "").lower()


def _cache_state(r: httpx.Response) -> str | None:
    """'hit', 'miss', or None if the response says nothing about caching."""
    cf = r.headers.get("cf-cache-status", "").strip().upper()
    if cf:
        return "hit" if cf == "HIT" else "miss"
    xc = r.headers.get("x-cache", "").lower()
    if "hit" in xc:
        return "hit"
    if "miss" in xc:
        return "miss"
    age = r.headers.get("age")
    if age is not None and age.strip().isdigit():
        return "hit" if int(age) > 0 else "miss"
    return None


def _leaked_origin_ip(r: httpx.Response) -> tuple[str, str] | None:
    """A (header, public IP) a response exposes, or None. Private/loopback addresses don't count."""
    for name in ORIGIN_IP_HEADERS:
        value = r.headers.get(name)
        if not value:
            continue
        for m in _IP_RE.findall(value):
            try:
                ip = ipaddress.ip_address(m)
            except ValueError:
                continue
            if ip.is_global:
                return name, m
    return None


class AvailabilityModule(CheckModule):
    check_ids = ("C6.1", "C6.2", "C6.3", "C6.6", "C6.7", "C6.9")

    def __init__(self, timer: Callable[[], float] = time.perf_counter):
        self._timer = timer  # injectable so the timing map (C6.6) is testable

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C6.1":
            return await self._rate_limits(rc, check_id)
        if check_id == "C6.2":
            return await self._pagination(rc, check_id)
        if check_id == "C6.3":
            return await self._large_payloads(rc, check_id)
        if check_id == "C6.6":
            return await self._timing(rc, check_id)
        if check_id == "C6.7":
            return await self._cache_origin(rc, check_id)
        return await self._scraping(rc, check_id)

    # -- C6.1 missing rate limits -----------------------------------------------------------

    async def _rate_limits(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        targets = expensive_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no expensive GET endpoint (search, export or report) to probe")
        targets = targets[:MAX_EXPENSIVE]
        if not await may_probe(
            rc, check_id, targets[0].url,
            f"Send {RATE_PROBES} identical reads to each of {len(targets)} costly address(es), starting with this one",
            f"Up to {RATE_PROBES * len(targets)} requests that are expensive for the server, within the run's rate limit.",
        ):  # fmt: skip
            return []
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
        if not await may_probe(
            rc, check_id, targets[0].url,
            f"Ask {len(targets)} list(s) for {PAGE_BIG} records in one page, starting with this one",
            "A page that large can be slow for the server and may hold real customers' records.",
        ):  # fmt: skip
            return []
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
            rc.partial(check_id, f"{t.label}: response was not a JSON list, so page size couldn't be measured")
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

    # -- C6.3 large payloads (JSON nesting depth) -------------------------------------------

    def _payload_targets(self, rc: RunContext) -> list[tuple[str, str]]:
        """Concrete POST endpoints that accept JSON."""
        base = origin(rc.scope.target)
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for e in rc.sitemap.endpoints:
            if e.method != "POST" or "{" in e.path:
                continue
            if not (e.api or any("json" in c.lower() for c in e.content_types)):
                continue
            url = base + e.path
            if looks_destructive(url) or e.path in seen:
                continue
            seen.add(e.path)
            out.append((url, e.label()))
        return out[:MAX_PAYLOAD_TARGETS]

    async def _large_payloads(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        targets = self._payload_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no POST JSON endpoint to test for a payload-size limit")
        out: list[FindingDraft] = []
        for url, label in targets:
            out += await self._probe_payload(rc, check_id, url, label)
        return _merge(out)

    async def _probe_payload(self, rc: RunContext, check_id: str, url: str, label: str) -> list[FindingDraft]:
        intent = ActionIntent(
            check_id=check_id, method="POST", url=url,
            what="Send a shallow and a deeply-nested JSON body to see whether the server bounds nesting depth",
            risk="Posts two small JSON bodies to one endpoint; the deep one may make the parser error on that one "
                 "request. Nothing is read, and the body is schema-invalid so it is not expected to create data.",
            effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=False, repeat=2,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        shallow = await self._post_json(rc, check_id, url, _nested(SHALLOW_DEPTH))
        deep = await self._post_json(rc, check_id, url, _nested(NEST_DEPTH))
        if shallow is None or deep is None:
            return []
        # The parser choked on depth alone: a server error for the deep body but not for the shallow one.
        if deep.status_code >= 500 and shallow.status_code < 500:
            ev = record(rc, check_id, deep, f"deep JSON ({NEST_DEPTH} levels) errored {deep.status_code}")
            return [self._payload_finding(url, label, deep.status_code, ev)]
        return []

    async def _post_json(self, rc: RunContext, check_id: str, url: str, body: object) -> httpx.Response | None:
        try:
            return await rc.http.request("POST", url, json=body, follow_redirects=False, extensions=tag(check_id))
        except (OutOfScopeError, httpx.HTTPError):
            return None

    def _payload_finding(self, url: str, label: str, status: int, ev: str) -> FindingDraft:
        return FindingDraft(
            title=f"No limit on JSON nesting depth (resource exhaustion): {label}",
            severity=Severity.MEDIUM, url=url,
            description=f"A JSON body nested {NEST_DEPTH} levels deep made the endpoint return {status}, while a "
                        "shallow body of the same shape was handled normally. The parser recurses into attacker-"
                        "controlled nesting with no depth guard, so a small crafted body can exhaust the stack or CPU.",
            business_impact="A tiny, cheap-to-send request can crash a worker or spike CPU, so an attacker can take "
                            "the endpoint (or the whole service) down with very little traffic.",
            recommendation="Cap JSON nesting depth and overall body size before parsing (at the framework or a "
                           "gateway), and reject over-deep or over-large bodies with 400/413.",
            reproduction=(f"POST a {NEST_DEPTH}-level nested JSON object to {url}", f"The server returns {status}; a "
                          "shallow body does not."),
            evidence_ids=(ev,), tags=("large_payload", "availability", "dos"),
        )  # fmt: skip

    # -- C6.6 slow-endpoint baseline --------------------------------------------------------

    async def _timing(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        urls = sample_urls(rc, TIMING_SAMPLE)
        if not urls:
            raise NotApplicableError("recon found no page or GET endpoint to time")
        timed: list[tuple[UrlSample, float]] = []
        for s in urls:
            start = self._timer()
            r = await fetch(rc, check_id, s.url)
            elapsed = self._timer() - start
            if r is not None:
                timed.append((s, elapsed))
        if not timed:
            raise NotApplicableError("no page or endpoint responded, so no timing map could be built")
        ordered = sorted(timed, key=lambda t: t[1], reverse=True)
        rc.note(check_id, "response timing map (slowest first): "
                + ", ".join(f"{s.label} {sec * 1000:.0f}ms" for s, sec in ordered[:TIMING_SAMPLE]))
        med = median([sec for _, sec in timed])
        out: list[FindingDraft] = []
        for s, sec in ordered:
            if sec >= SLOW_FLOOR_S and sec >= SLOW_FACTOR * max(med, 1e-6):
                out.append(self._slow_finding(s, sec, med))
        return out

    def _slow_finding(self, s: UrlSample, sec: float, med: float) -> FindingDraft:
        return FindingDraft(
            title=f"Unusually slow endpoint: {s.label}",
            severity=Severity.LOW, url=s.url,
            description=f"This endpoint took {sec * 1000:.0f}ms to respond, against a site median of {med * 1000:.0f}ms "
                        f"across the sampled pages (more than {SLOW_FACTOR:g}x). A single slow endpoint is the cheapest "
                        "one for an attacker to overload, and a baseline worth watching for regressions.",
            business_impact="Slow endpoints are the first to fall over under load or a targeted flood, and they drag "
                            "down the experience for every user.",
            recommendation="Profile the endpoint: add indexes or caching, paginate or defer heavy work, and set a "
                           "timeout so one slow request can't tie up a worker.",
            reproduction=(f"GET {s.url}", f"Responds in about {sec * 1000:.0f}ms."),
            tags=("timing", "availability", "performance"),
        )  # fmt: skip

    # -- C6.7 cache bypass / origin exposure ------------------------------------------------

    async def _cache_origin(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        home = origin(rc.scope.target) + "/"
        await fetch(rc, check_id, home)  # prime the cache
        clean = await fetch(rc, check_id, home)
        busted = await fetch(rc, check_id, _set_query_param(home, "_cb", secrets.token_hex(4)))
        if clean is not None and busted is not None and _behind_cache(clean):
            if _cache_state(clean) == "hit" and _cache_state(busted) == "miss":
                ev = record(rc, check_id, busted, "cache bypassed by query string")
                out.append(self._cache_bypass_finding(home, ev))
        # Scan a sample of responses for a leaked origin/backend address.
        seen_ip: set[str] = set()
        responses = [r for r in (clean, busted) if r is not None]
        for s in sample_urls(rc, CACHE_SAMPLE):
            r = await fetch(rc, check_id, s.url)
            if r is not None:
                responses.append(r)
        for r in responses:
            leak = _leaked_origin_ip(r)
            if leak and leak[1] not in seen_ip:
                seen_ip.add(leak[1])
                ev = record(rc, check_id, r, f"origin address in {leak[0]}")
                out.append(self._origin_ip_finding(str(r.url), leak[0], leak[1], ev))
        if clean is None or not _behind_cache(clean):
            rc.note(check_id, "no CDN/cache headers seen; the cache-bypass part doesn't apply to this origin")
        return out

    def _cache_bypass_finding(self, url: str, ev: str) -> FindingDraft:
        return FindingDraft(
            title="CDN cache bypassed by a query-string parameter",
            severity=Severity.MEDIUM, url=url,
            description="The homepage is served from a cache when requested normally, but adding a throwaway "
                        "query-string parameter turns the cache hit into an origin miss. Because any unique query "
                        "string skips the cache, an attacker can make every request reach the origin.",
            business_impact="A cache that is trivial to bypass lets an attacker send unlimited cache-busting requests "
                            "straight to the origin, defeating the CDN's protection and overloading the backend.",
            recommendation="Normalise or ignore unknown query-string parameters in the cache key, or strip them at the "
                           "edge, so irrelevant parameters don't force an origin fetch.",
            reproduction=(f"GET {url} then GET {url}?_cb=<random>",
                          "The first is a cache HIT; the second is an origin MISS."),
            evidence_ids=(ev,), tags=("cache", "availability", "dos"),
        )  # fmt: skip

    def _origin_ip_finding(self, url: str, header: str, ip: str, ev: str) -> FindingDraft:
        return FindingDraft(
            title="Origin/backend address exposed in a response header",
            severity=Severity.MEDIUM, url=url,
            description=f"The '{header}' response header exposes a public IP address ({ip}). If that is the origin "
                        "behind the CDN/WAF, an attacker can connect to it directly and bypass the edge protection "
                        "entirely.",
            business_impact="Reaching the origin directly defeats the CDN's rate limiting and WAF, so the backend can "
                            "be attacked or overloaded with no protection in front of it.",
            recommendation="Strip backend/debug headers (Via, X-Served-By, X-Backend ...) at the edge, and firewall "
                           "the origin so it only accepts traffic from the CDN.",
            reproduction=(f"GET {url}", f"The response carries '{header}: ...{ip}...'."),
            evidence_ids=(ev,), tags=("origin_exposure", "availability", f"header:{header}"),
        )  # fmt: skip

    # -- C6.9 scraping resistance -----------------------------------------------------------

    async def _scraping(self, rc: RunContext, check_id: str) -> list[FindingDraft]:
        targets = self._bulk_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no bulk-dataset GET endpoint (products, users, reviews ...) to check")
        rc.note(check_id, f"checked {len(targets)} bulk-dataset endpoint(s) for open bulk retrieval")
        out: list[FindingDraft] = []
        for t in targets:
            out += await self._probe_scraping(rc, check_id, t)
        return _merge(out)

    def _bulk_targets(self, rc: RunContext) -> list[RateTarget]:
        base = origin(rc.scope.target)
        out: list[RateTarget] = []
        seen: set[str] = set()
        for e in rc.sitemap.endpoints:
            if e.method not in (None, "GET"):
                continue
            url = _endpoint_url(base, e)
            if url is None or names_an_action(url):
                continue
            hit = _words(e.path) & BULK_DATASET_WORDS
            key = urlsplit(url).path
            if hit and key not in seen:
                seen.add(key)
                out.append(RateTarget(url, e.label(), f"names the dataset {sorted(hit)[0]!r}"))
            if len(out) >= MAX_BULK:
                break
        return out

    async def _probe_scraping(self, rc: RunContext, check_id: str, t: RateTarget) -> list[FindingDraft]:
        r = await fetch(rc, check_id, t.url)
        if r is None or r.status_code >= 400:
            return []
        count = _record_count(r)
        if count is None or count < SCRAPE_MIN:
            return []
        throttled = _throttled(r)
        ev = record(rc, check_id, r, f"bulk dataset: {count} records in one response")
        return [self._scraping_finding(t, count, throttled, ev)]

    def _scraping_finding(self, t: RateTarget, count: int, throttled: bool, ev: str) -> FindingDraft:
        caveat = (" The endpoint does send rate-limit headers, so there is some friction."
                  if throttled else " No rate-limit headers were seen on the response.")
        return FindingDraft(
            title=f"Bulk dataset retrievable with no friction: {t.label}",
            severity=Severity.MEDIUM, url=t.url,
            description=f"A single request to this endpoint (it {t.why}) returned {count} records as a structured list, "
                        "so the dataset can be downloaded in bulk by walking the endpoint." + caveat,
            business_impact="A catalog, price list or user directory that can be scraped wholesale lets competitors "
                            "copy pricing, or lets attackers harvest a user/customer list for phishing and poaching.",
            recommendation="Decide whether this data should be bulk-readable. If not, require authentication, rate-limit "
                           "and cap page size, and consider per-account quotas or bot detection on list endpoints.",
            reproduction=(f"GET {t.url}", f"The response is a list of {count} records."),
            evidence_ids=(ev,), tags=("scraping", "availability", "data_exposure"),
        )  # fmt: skip

    # -- verification -----------------------------------------------------------------------

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if not finding.url:
            return None
        if check_id == "C6.1":
            label = finding.title.split(": ", 1)[-1]  # reproduce the same title as the original probe
            again = await self._probe_rate(rc, check_id, RateTarget(finding.url, label, "the same reason"))
        elif check_id == "C6.2":
            param = next((t.removeprefix("param:") for t in finding.tags if t.startswith("param:")), None)
            if not param:
                return None
            again = await self._probe_pagination(rc, check_id, PageTarget(finding.url, param, finding.title))
        elif check_id == "C6.7":
            again = await self._cache_origin(rc, check_id)
        elif check_id == "C6.9":
            label = finding.title.split(": ", 1)[-1]
            again = await self._probe_scraping(rc, check_id, RateTarget(finding.url, label, "the same reason"))
        else:
            return None  # C6.6 timing is observational and not reproduced by a second probe
        same = [d for d in again if d.title == finding.title]
        if same:
            return VerifyResult(True, tuple(e for d in same for e in d.evidence_ids), "probed again: still present")
        return VerifyResult(False, (), "probed again: not seen the second time")


def _merge(drafts: list[FindingDraft]) -> list[FindingDraft]:
    from seccheck.checks._common import merge_same_title

    return merge_same_title(drafts)
