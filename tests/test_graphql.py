"""C9.2 GraphQL checks (C9, B18): introspection and alias/batching limits.

A configurable fake GraphQL server is mounted with ``httpx.MockTransport`` and the
module is run through the orchestrator. POST probes are gated, so an approver is
passed; the GET introspection path needs none.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import httpx

from seccheck.checks.base import ModuleRegistry
from seccheck.checks.graphql import ALIASES, GraphQLModule
from seccheck.models.findings import OutcomeStatus, Severity
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, NoApprover
from tests.conftest import make_scope
from tests.test_orchestrator import run

APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
SCHEMA = {"data": {"__schema": {"queryType": {"name": "Query"}}}}
NO_INTROSPECT = {"errors": [{"message": "GraphQL introspection is not allowed"}]}


def _query_of(request: httpx.Request) -> str:
    if request.method == "GET":
        qs = parse_qs(urlsplit(str(request.url)).query)
        return qs.get("query", [""])[0]
    try:
        return json.loads(request.content.decode() or "{}").get("query", "")
    except ValueError:
        return ""


class FakeGraphQL:
    """A GraphQL server. ``introspection``: schema on/off. ``get``: whether GET queries work.
    ``alias_cap``: largest batch that runs (None = unlimited)."""

    def __init__(self, *, introspection=True, get=True, alias_cap=None, path="/graphql"):
        self.introspection, self.get, self.alias_cap, self.path = introspection, get, alias_cap, path
        self.seen: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = urlsplit(str(request.url)).path
        self.seen.append((request.method, path))
        if path != self.path:
            return httpx.Response(404, text="not found")
        if request.method == "GET" and not self.get:
            return httpx.Response(400, json={"errors": [{"message": "GET queries are not allowed"}]})
        q = _query_of(request)
        if "__schema" in q:
            return httpx.Response(200, json=SCHEMA if self.introspection else NO_INTROSPECT)
        if "__typename" in q:
            n = q.count(":__typename")
            run_n = n if self.alias_cap is None else min(n, self.alias_cap)
            if self.alias_cap is not None and n > self.alias_cap:
                return httpx.Response(400, json={"errors": [{"message": "query is too complex"}]})
            return httpx.Response(200, json={"data": {f"a{i}": "Query" for i in range(run_n)}})
        return httpx.Response(200, json={"data": {}})


def go(ctx_factory, server: FakeGraphQL, *, approver=APPROVE, env="staging", with_endpoint=True,
       target="https://shop.test"):  # fmt: skip
    scope = make_scope(target, environment=env, checks={"enable": ["C9.2"]})
    ctx = ctx_factory(scope)
    endpoints = [Endpoint(method="POST", path=server.path, host="shop.test", api=True)] if with_endpoint else []
    sm = SiteMap(target=target, run_id="r", started_at=datetime.now(UTC),
                 pages=[Page(url=target + "/", status=200, title="Shop")],
                 endpoints=endpoints, features={"GRAPHQL": ["endpoint /graphql"]})  # fmt: skip
    orch = Orchestrator(ctx, registry=ModuleRegistry([GraphQLModule()]), env={},
                        transport=httpx.MockTransport(server), approver=approver)  # fmt: skip
    return run(orch.run(sm)), server


def _tags(res):
    return {t for f in res.findings for t in f.tags}


# -- introspection -----------------------------------------------------------------------------


def test_introspection_over_get_is_flagged_without_approval(ctx_factory):
    res, srv = go(ctx_factory, FakeGraphQL(introspection=True, get=True), approver=NoApprover())
    assert res.outcome("C9.2").status is OutcomeStatus.RAN
    assert "graphql_introspection" in _tags(res)
    # A plain GET sufficed: no POST was needed for the introspection finding.
    assert ("GET", "/graphql") in srv.seen


def test_introspection_falls_back_to_a_gated_post(ctx_factory):
    res, srv = go(ctx_factory, FakeGraphQL(introspection=True, get=False), approver=APPROVE)
    assert "graphql_introspection" in _tags(res)
    assert ("POST", "/graphql") in srv.seen


def test_post_only_introspection_is_not_assessed_without_an_approver(ctx_factory):
    res, srv = go(ctx_factory, FakeGraphQL(introspection=True, get=False), approver=NoApprover())
    assert "graphql_introspection" not in _tags(res)


def test_disabled_introspection_is_not_flagged(ctx_factory):
    res, _ = go(ctx_factory, FakeGraphQL(introspection=False, get=True), approver=APPROVE)
    assert "graphql_introspection" not in _tags(res)
    assert "disabled (good)" in (res.outcome("C9.2").reason or "")


# -- batching ----------------------------------------------------------------------------------


def test_unlimited_aliases_are_flagged(ctx_factory):
    res, _ = go(ctx_factory, FakeGraphQL(introspection=False, alias_cap=None), approver=APPROVE)
    assert "no_batching_limit" in _tags(res)
    f = next(f for f in res.findings if "no_batching_limit" in f.tags)
    assert f.severity is Severity.MEDIUM and str(ALIASES) in f.description


def test_a_complexity_limit_is_not_flagged(ctx_factory):
    res, _ = go(ctx_factory, FakeGraphQL(introspection=False, alias_cap=10), approver=APPROVE)
    assert "no_batching_limit" not in _tags(res)
    assert "complexity" in (res.outcome("C9.2").reason or "") or "cap" in (res.outcome("C9.2").reason or "")


def test_batching_probe_needs_approval(ctx_factory):
    res, srv = go(ctx_factory, FakeGraphQL(introspection=False, alias_cap=None), approver=NoApprover())
    assert "no_batching_limit" not in _tags(res)
    # The batching POST was never sent without approval.
    assert not any(m == "POST" and ":__typename" for m, _ in srv.seen if m == "POST")


# -- endpoint discovery ------------------------------------------------------------------------


def test_endpoint_found_by_common_path_when_recon_only_saw_a_keyword(ctx_factory):
    res, srv = go(ctx_factory, FakeGraphQL(introspection=True, get=True), with_endpoint=False)
    # No endpoint in the map: the module tries well-known paths and finds /graphql.
    assert res.outcome("C9.2").status is OutcomeStatus.RAN
    assert "graphql_introspection" in _tags(res)


def test_no_graphql_endpoint_is_not_applicable(ctx_factory):
    res, _ = go(ctx_factory, FakeGraphQL(path="/nowhere"), with_endpoint=False)
    assert res.outcome("C9.2").status is OutcomeStatus.NOT_APPLICABLE
