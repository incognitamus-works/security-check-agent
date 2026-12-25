"""C9.2 GraphQL checks (C9, B18): introspection and batching/alias amplification.

The precondition is a GraphQL endpoint (recon's ``GRAPHQL`` feature). The endpoint
URL is taken from the site map; if the feature was seen only as a keyword, a few
well-known paths are tried.

Two things are tested, both without reading any application data:

* **Introspection enabled.** A GraphQL server with introspection on hands its
  whole schema to anyone, which maps out every type, field and mutation. The
  probe asks only for the schema's query-type name. It is tried first as a plain
  ``GET`` (a read, so no approval and safe on production); if the server only
  takes ``POST`` it is retried as a gated request.
* **No batching / alias limit.** GraphQL lets one request carry many aliased
  copies of a field. Without a complexity or alias cap, an attacker can run one
  operation hundreds of times per request and slip past per-request rate limits
  (credential stuffing, code guessing) or exhaust the server. The probe sends one
  request with many aliases of ``__typename`` - which returns only the literal
  type name, never data - and reports if they all run. It is a ``POST``, so it is
  gated and never runs un-approved on production.

Per-field authorization (reading a field one account shouldn't see) needs the
schema and a sensitive query to aim at, so it is left to a future, scope-provided
query rather than guessed at here (it would mean reading real data); see PLAN.md.

GraphQL answers are site content (R11): matched by shape, never followed.
"""

from __future__ import annotations

import json
from urllib.parse import quote, urlsplit

import httpx

from seccheck.checks._common import fetch, origin, record, target
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.models.findings import Finding, Severity
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag

# Minimal introspection: just the query-type name. If this comes back, introspection is on.
INTROSPECT = "query{__schema{queryType{name}}}"
ALIASES = 50  # __typename copies in the batching probe
COMMON_PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/query", "/gql", "/api/gql")


def _endpoint(rc: RunContext) -> str | None:
    """The GraphQL URL from the site map (a path with graphql/gql), else None."""
    host = urlsplit(rc.scope.target).netloc
    best = None
    for e in rc.sitemap.endpoints:
        if e.host and e.host not in (host, host.split(":")[0]):
            continue
        p = e.path.lower()
        if ("graphql" in p or p.rstrip("/").endswith("/gql")) and "{" not in e.path:
            # Prefer one recon saw taking POST.
            if e.method == "POST":
                return origin(rc.scope.target) + e.path
            best = best or origin(rc.scope.target) + e.path
    return best


def _schema_present(body: object) -> bool:
    return (isinstance(body, dict) and isinstance(body.get("data"), dict)
            and isinstance(body["data"].get("__schema"), dict))  # fmt: skip


class GraphQLModule(CheckModule):
    check_ids = ("C9.2",)

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        url = _endpoint(rc)
        candidates = [url] if url else [origin(rc.scope.target) + p for p in COMMON_PATHS]
        out: list[FindingDraft] = []
        endpoint = None
        for cand in candidates:
            intro = await self._introspection(rc, cand)
            if intro is not None:  # the endpoint answered (with or without a schema)
                endpoint = cand
                out += intro
                break
        if endpoint is None:
            raise NotApplicableError("no GraphQL endpoint answered an introspection query "
                                     f"(tried {', '.join(urlsplit(c).path for c in candidates)})")  # fmt: skip
        out += await self._batching(rc, endpoint)
        return out

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if "no_batching_limit" in finding.tags:
            return None  # re-running would fire another large request; left unverified on purpose
        url = finding.url or _endpoint(rc)
        if not url:
            return None
        again = await self._introspection(rc, url)
        if again and any(d.title == finding.title for d in again):
            return VerifyResult(True, note="probed again: introspection still enabled")
        return VerifyResult(False, note="probed again: not seen the second time")

    # -- sending -------------------------------------------------------------------------------

    async def _get(self, rc: RunContext, url: str, query: str) -> httpx.Response | None:
        full = url + ("&" if "?" in url else "?") + "query=" + quote(query, safe="")
        return await fetch(rc, "C9.2", full, headers={"Accept": "application/json"})

    async def _post(self, rc: RunContext, url: str, payload: object, *, what: str, risk: str) -> httpx.Response | None:
        intent = ActionIntent(
            check_id="C9.2", method="POST", url=url, what=what, risk=risk,
            effects=frozenset({Effect.READ}), own_test_data=False, reversible=True,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        try:
            return await rc.http.request("POST", url, json=payload, follow_redirects=False,
                                         headers={"Accept": "application/json", "Content-Type": "application/json"},
                                         extensions=tag("C9.2"))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None

    @staticmethod
    def _json(resp: httpx.Response | None) -> object | None:
        if resp is None or "json" not in resp.headers.get("content-type", "").lower():
            return None
        try:
            return resp.json()
        except ValueError:
            return None

    # -- introspection -------------------------------------------------------------------------

    @staticmethod
    def _graphql_answer(r: httpx.Response | None, body: object) -> bool:
        """A usable GraphQL answer: a 2xx/3xx JSON body with a ``data`` or ``errors`` key.
        A 4xx (e.g. 'GET queries not allowed') is not one, so the caller falls back to POST."""
        return r is not None and r.status_code < 400 and isinstance(body, dict) and ("data" in body or "errors" in body)

    async def _introspection(self, rc: RunContext, url: str) -> list[FindingDraft] | None:
        """[] or a finding if the endpoint answers; None if it isn't a GraphQL endpoint here."""
        r = await self._get(rc, url, INTROSPECT)
        body = self._json(r)
        if not self._graphql_answer(r, body):  # GET may be disabled; try a gated POST
            r = await self._post(rc, url, {"query": INTROSPECT},
                                 what="Send one GraphQL introspection query (asks only for the schema's query-type name)",
                                 risk="A read-only query; it returns schema metadata, never application data.")  # fmt: skip
            body = self._json(r)
        if not self._graphql_answer(r, body):
            return None
        if not _schema_present(body):
            rc.note("C9.2", "the GraphQL endpoint answered but introspection is disabled (good)")
            return []
        ev = record(rc, "C9.2", r, "GraphQL introspection returned the schema")
        return [FindingDraft(
            title="GraphQL introspection is enabled", severity=Severity.MEDIUM, url=url,
            description="The GraphQL endpoint answers introspection queries, so anyone can download the full schema: "
                        "every type, field, argument and mutation, including ones the UI never shows. Only the schema's "
                        "query-type name was read here.",
            business_impact="It hands an attacker a complete map of the API - hidden mutations, admin fields and all - "
                            "which makes every other attack on it easier to find and aim.",
            recommendation="Turn introspection off in production (most GraphQL servers have a flag), and don't rely on a "
                           "hidden schema for security: still authorize every field.",
            reproduction=(f"POST {url} with query {{__schema{{queryType{{name}}}}}}",
                          "The schema comes back instead of being refused."),
            evidence_ids=(ev,) if ev else (), tags=("graphql_introspection", "information_disclosure"),
        )]

    # -- batching / alias amplification --------------------------------------------------------

    async def _batching(self, rc: RunContext, url: str) -> list[FindingDraft]:
        aliases = " ".join(f"a{i}:__typename" for i in range(ALIASES))
        query = "query{" + aliases + "}"
        r = await self._post(rc, url, {"query": query},
                            what=f"Send one GraphQL request with {ALIASES} aliases of __typename to test for a batching/alias limit",
                            risk="__typename returns only the literal type name, never data; it tests whether one request "
                                 "can run an operation many times over.")  # fmt: skip
        body = self._json(r)
        if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
            if r is not None and r.status_code < 400 and body is None:
                rc.partial("C9.2", "the batching probe got no JSON answer; alias limits were not assessed")
            elif r is None:
                rc.partial("C9.2", "the batching probe was declined or could not be sent; alias limits were not assessed")
            else:
                rc.note("C9.2", f"the endpoint refused the {ALIASES}-alias request (HTTP {r.status_code}); it may cap "
                                "query complexity (good)")  # fmt: skip
            return []
        resolved = sum(1 for k, v in body["data"].items() if k.startswith("a") and v)
        if resolved < ALIASES:
            rc.note("C9.2", f"{resolved} of {ALIASES} aliases ran, so the server limits aliasing/complexity (good)")
            return []
        ev = record(rc, "C9.2", r, f"all {ALIASES} aliases ran in one request")
        return [FindingDraft(
            title="GraphQL runs unlimited aliases in one request (no batching limit)", severity=Severity.MEDIUM, url=url,
            description=f"One request with {ALIASES} aliases of the same field was executed in full. A server with no "
                        "alias or query-complexity limit lets an attacker run an operation hundreds of times per "
                        "request - the probe used __typename, which returns no data.",
            business_impact="Per-request rate limits can be bypassed by packing many operations into one request: "
                            "password or voucher-code guessing at scale, and a cheap way to overload the server.",
            recommendation="Cap query depth, complexity and the number of aliases/operations per request, and count "
                           "operations (not requests) against rate limits; disable array batching if unused.",
            reproduction=(f"POST {url} with a query aliasing one field {ALIASES} times",
                          "Every alias is resolved instead of the request being rejected."),
            evidence_ids=(ev,) if ev else (), tags=("graphql_batching", "no_batching_limit"),
        )]
