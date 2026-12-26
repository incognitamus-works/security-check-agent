"""C5 blind injection confirmed through our own callback server (B14): SSRF and XXE.

Two checks that prove a weakness only when the *target* reaches out to a server
we control (an out-of-band signal), never by pulling data off the target:

* **C5.4 SSRF** - a URL-fetch feature (webhook, image-from-URL, avatar URL ...)
  is given a URL pointing at our callback server. If the server fetches it, the
  callback records a hit and SSRF is confirmed. The URL points only at our own
  callback (R8/P2): we never aim the server at an internal or third-party
  address, so the probe cannot reach anything but us.
* **C5.7 XXE** - an XML input is posted with an external entity whose ``SYSTEM``
  URL is our callback. If the parser resolves it, the callback is hit. The
  entity points only at our callback; no local file is read and nothing is
  written on the target.

Both need a ``callback`` configured in scope.yaml (the URL the *target* reaches,
plus the ``api_url`` we read hits from). Without one they are not applicable. A
URL-fetch POST or an XML POST is a state-changing request, so it goes through
the do-no-harm gate like any write; a GET URL-fetch sink is a read. Confirmation
reads hits from ``callback.api_url``, which must be in scope (``allowed_hosts``).

These checks are **not** run against the live lab: its containers are not
egress-blocked (see PLAN.md, B4), so a real fetch could leave the lab. The
mock-site tests, which model the callback in-process, are the authoritative
coverage, as in B13a.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from dataclasses import dataclass
from typing import Any

import httpx

from seccheck.checks._common import may_probe, origin
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import with_english
from seccheck.models.findings import Finding, Severity
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.harm import names_an_action

MAX_SINKS = 15  # URL-fetch / XML locations probed per check

# Field / parameter names that usually carry a URL the server will fetch.
URL_NAME = re.compile(r"url|uri|webhook|callback|fetch|image|img|avatar|photo|icon|logo|link|website|homepage|feed|rss|proxy|load|src", re.I)  # noqa: E501


def _new_token() -> str:
    return secrets.token_urlsafe(18)  # matches the callback server's TOKEN_RE (16-64 url-safe chars)


class CallbackProbe:
    """Builds a callback URL for the target and reads back any hits through the scoped client."""

    def __init__(self, rc: RunContext, check_id: str):
        self.rc = rc
        self.cid = check_id
        self.cfg = getattr(rc.scope, "callback", None)

    @property
    def configured(self) -> bool:
        return self.cfg is not None

    def url_for(self, token: str) -> str:
        return f"{self.cfg.url}/cb/{token}"

    async def hits(self, token: str) -> list[dict] | None:
        """The hits recorded for ``token``. ``None`` if the callback API could not be read."""
        url = f"{self.cfg.api_url}/api/hits/{token}"
        try:
            r = await self.rc.http.request("GET", url, extensions=tag(self.cid))
        except (OutOfScopeError, httpx.HTTPError):
            return None
        if r.status_code != 200:
            return None
        try:
            return list(r.json().get("hits") or [])
        except ValueError:
            return []

    async def wait(self, token: str, *, tries: int = 6, delay: float = 0.5) -> list[dict] | None:
        for i in range(tries):
            got = await self.hits(token)
            if got is None:
                return None  # cannot read the callback API; give up rather than loop
            if got:
                return got
            if i < tries - 1:
                await asyncio.sleep(delay)
        return []


@dataclass(frozen=True)
class Sink:
    method: str
    url: str
    field: str  # the parameter/field to carry the payload; "" for an XML body
    where: str  # "query", "body" or "xml"


def url_fetch_sinks(rc: RunContext) -> list[Sink]:
    base = origin(rc.scope.target)
    out: list[Sink] = []
    seen: set[tuple[str, str, str]] = set()

    def add(method: str, url: str, field: str, where: str) -> None:
        key = (method, url, field)
        if method == "GET" and names_an_action(url):
            return
        if field and key not in seen:
            seen.add(key)
            out.append(Sink(method, url, field, where))

    for e in rc.sitemap.endpoints:
        if "{" in e.path:
            continue
        for p in e.query_params:
            if URL_NAME.search(with_english(p)):
                add("GET", base + e.path, p, "query")
        for p in e.body_params:
            if URL_NAME.search(with_english(p)):
                add(e.method or "POST", base + e.path, p, "body")
    for f in rc.sitemap.forms:
        if not f.action or not f.action.startswith(("http://", "https://")):
            continue
        method = f.method.upper()
        for fld in f.fields:
            if fld.type == "url" or URL_NAME.search(with_english(fld.name)):
                add(method, f.action, fld.name, "query" if method == "GET" else "body")
    return out


def xml_sinks(rc: RunContext) -> list[Sink]:
    base = origin(rc.scope.target)
    out: list[Sink] = []
    seen: set[str] = set()

    def add(method: str, url: str) -> None:
        if url not in seen:
            seen.add(url)
            out.append(Sink(method, url, "", "xml"))

    for e in rc.sitemap.endpoints:
        if "{" in e.path:
            continue
        if any("xml" in (ct or "").lower() for ct in e.content_types) or e.path.lower().endswith((".xml", "/soap")):
            add(e.method or "POST", base + e.path)
    for f in rc.sitemap.forms:
        if f.action and f.action.startswith(("http://", "https://")) and "xml" in (f.enctype or "").lower():
            add(f.method.upper(), f.action)
    return out


class BlindCallbackModule(CheckModule):
    check_ids = ("C5.4", "C5.7")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        cb = CallbackProbe(rc, check_id)
        if not cb.configured:
            raise NotApplicableError("no callback server is configured in scope.yaml, so an out-of-band hit "
                                     "can't be observed")  # fmt: skip
        if check_id == "C5.4":
            return await self._ssrf(rc, cb)
        return await self._xxe(rc, cb)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        # Re-running sends a fresh token and waits for a new hit; a flukey network hit won't repeat.
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="probed again with a fresh token: the callback was hit again")
        return VerifyResult(False, note="probed again with a fresh token: no callback hit the second time")

    # -- C5.4 SSRF --------------------------------------------------------------------------

    async def _ssrf(self, rc: RunContext, cb: CallbackProbe) -> list[FindingDraft]:
        sinks = url_fetch_sinks(rc)
        if not sinks:
            raise NotApplicableError("recon found no URL-fetch feature (a field or parameter that takes a URL) "
                                     "to point at the callback")  # fmt: skip
        rc.note("C5.4", f"probed {min(len(sinks), MAX_SINKS)} URL-fetch location(s), each pointing only at our "
                        "own callback server")  # fmt: skip
        for sink in sinks[:MAX_SINKS]:
            draft = await self._ssrf_one(rc, cb, sink)
            if draft is not None:
                return [draft]
        return []

    async def _ssrf_one(self, rc: RunContext, cb: CallbackProbe, sink: Sink) -> FindingDraft | None:
        token = _new_token()
        payload = cb.url_for(token)
        intent = ActionIntent(
            check_id="C5.4", method=sink.method, url=sink.url,
            what=f"Give the '{sink.field}' input a URL pointing at our own callback server, to see if the server "
                 "fetches it (SSRF)",
            risk="Asks the server to fetch a URL. The URL points only at our own callback server, never at an "
                 "internal or third-party address, so the request itself reaches nothing but us.",
            effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=True,
        )  # fmt: skip
        if sink.method == "GET":
            allowed = await may_probe(rc, "C5.4", sink.url, intent.what, intent.risk)
        else:
            allowed = bool(await rc.gate.authorize(intent))
        if not allowed:
            return None  # doubtful and not approved; the orchestrator records the skip
        resp = await self._send(rc, "C5.4", sink, {sink.field: payload})
        if resp is None:
            return None
        ev_req = rc.evidence.record_http(resp, check_id="C5.4", label=f"ssrf probe {sink.field}")
        hits = await cb.wait(token)
        if hits is None:
            rc.partial("C5.4", "the callback API could not be read (scope or network), so SSRF was not confirmed")
            return None
        if not hits:
            return None
        ev = rc.evidence.record_note(f"callback hit for SSRF token via {sink.field}", check_id="C5.4",
                                     label="ssrf callback hit", result={"hits": hits[:3]})  # fmt: skip
        return FindingDraft(
            title=f"Server fetches a URL supplied by the client (SSRF): {sink.method} {_path(sink.url)} ({sink.field})",
            severity=Severity.HIGH, url=sink.url,
            description=f"A URL put in the '{sink.field}' input was fetched by the server: our callback server "
                        "received the request. The server will fetch URLs chosen by the client, which can be aimed "
                        "at internal services or cloud metadata. The probe pointed only at our own callback.",
            business_impact="SSRF lets an attacker reach internal systems and cloud metadata from the server, often "
                            "leading to credential theft and a deeper breach.",
            recommendation="Don't fetch arbitrary client URLs. Allow-list the hosts and schemes you must fetch, "
                           "resolve and pin the address, and block private and link-local ranges.",
            reproduction=(f"{sink.method} {sink.url} with '{sink.field}' set to a URL you control",
                          "That URL receives a request from the server."),
            evidence_ids=(ev_req, ev), tags=("ssrf", f"param:{sink.field}"),
        )  # fmt: skip

    # -- C5.7 XXE ---------------------------------------------------------------------------

    async def _xxe(self, rc: RunContext, cb: CallbackProbe) -> list[FindingDraft]:
        sinks = xml_sinks(rc)
        if not sinks:
            raise NotApplicableError("recon found no XML input to post an external-entity probe to")
        rc.note("C5.7", f"probed {min(len(sinks), MAX_SINKS)} XML input(s) with an external entity pointing at our "
                        "own callback server")  # fmt: skip
        for sink in sinks[:MAX_SINKS]:
            draft = await self._xxe_one(rc, cb, sink)
            if draft is not None:
                return [draft]
        return []

    async def _xxe_one(self, rc: RunContext, cb: CallbackProbe, sink: Sink) -> FindingDraft | None:
        token = _new_token()
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<!DOCTYPE seccheck [<!ENTITY sc SYSTEM "{cb.url_for(token)}">]>'
            "<seccheck>&sc;</seccheck>"
        )
        intent = ActionIntent(
            check_id="C5.7", method=sink.method, url=sink.url,
            what="Post an XML document with an external entity pointing at our own callback server (XXE)",
            risk="Posts XML that, if the parser resolves external entities, makes the server fetch our callback. "
                 "The entity points only at our own callback; no local file is requested.",
            effects=frozenset({Effect.WRITE}), own_test_data=False, reversible=True,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        resp = await self._send(rc, "C5.7", sink, None, content=body.encode(),
                                content_type="application/xml")  # fmt: skip
        if resp is None:
            return None
        ev_req = rc.evidence.record_http(resp, check_id="C5.7", label="xxe probe")
        hits = await cb.wait(token)
        if hits is None:
            rc.partial("C5.7", "the callback API could not be read (scope or network), so XXE was not confirmed")
            return None
        if not hits:
            return None
        ev = rc.evidence.record_note("callback hit for XXE external entity", check_id="C5.7",
                                     label="xxe callback hit", result={"hits": hits[:3]})  # fmt: skip
        return FindingDraft(
            title=f"XML parser resolves external entities (XXE): {sink.method} {_path(sink.url)}",
            severity=Severity.HIGH, url=sink.url,
            description="An XML document with an external entity was posted, and the server's parser fetched the "
                        "entity's URL from our callback server. A parser that resolves external entities can be made "
                        "to read local files or reach internal services. The entity pointed only at our callback.",
            business_impact="XXE can read files off the server (configuration, secrets) and reach internal systems, "
                            "and can be used to exfiltrate that data.",
            recommendation="Disable external entities and DTD processing in the XML parser (e.g. set features to "
                           "forbid DOCTYPE), and prefer a format like JSON where XML isn't needed.",
            reproduction=(f"{sink.method} {sink.url} with an XML body declaring an external entity you control",
                          "That URL receives a request from the server."),
            evidence_ids=(ev_req, ev), tags=("xxe", "ssrf"),
        )  # fmt: skip

    # -- sending ----------------------------------------------------------------------------

    async def _send(
        self, rc: RunContext, check_id: str, sink: Sink, field_value: dict[str, str] | None, *,
        content: bytes | None = None, content_type: str | None = None,
    ) -> httpx.Response | None:  # fmt: skip
        headers: dict[str, str] = {"Accept": "*/*"}
        kw: dict[str, Any] = {}
        if sink.where == "query":
            kw["params"] = field_value
        elif content is not None:
            headers["Content-Type"] = content_type or "application/octet-stream"
            kw["content"] = content
        else:
            headers["Content-Type"] = "application/json"
            kw["json"] = field_value
        try:
            return await rc.http.request(sink.method, sink.url, headers=headers, follow_redirects=False,
                                         extensions=tag(check_id), **kw)  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None


def _path(url: str) -> str:
    from urllib.parse import urlsplit

    return urlsplit(url).path or "/"
