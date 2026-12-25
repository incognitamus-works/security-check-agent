"""C3.5 multi-step flows (B17c part 1): only an accepted last step is a finding."""

from __future__ import annotations

import json

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError, RunContext
from seccheck.checks.flow_steps import FlowStepsModule, find_flows
from seccheck.evidence import EvidenceStore
from seccheck.recon.sitemap import Endpoint, Page
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

BASE = "https://shop.test"
FORM = '<h1>Last step</h1><form method="post" action="/onboarding/step/3"><input name="city"><button>Finish</button></form>'


class Site:
    """Three steps as pages, and a KYC API. ``enforce`` keeps track of progress on the server."""

    def __init__(self, *, enforce="none", login=False, done="Thank you, all done", spa=False, api_done=True):
        self.enforce, self.login, self.done, self.spa, self.api_done = enforce, login, done, spa, api_done
        self.users: dict[str, str] = {}
        self.posts: list[str] = []

    def __call__(self, r: httpx.Request) -> httpx.Response:
        p = r.url.path
        who = r.headers.get("authorization")
        if p == "/api/register":
            body = json.loads(r.content)
            self.users[body["email"]] = body["password"]
            return httpx.Response(201, json={"id": 5})
        if p == "/rest/user/login":
            body = json.loads(r.content)
            ok = body["password"] == self.users.get(body.get("email"))
            return httpx.Response(200, json={"token": "t-1234567"}) if ok else httpx.Response(401, json={"error": "no"})
        if r.method == "POST":
            self.posts.append(p)
        if p == "/api/kyc/complete":
            if self.enforce != "none":
                return httpx.Response(409, json={"error": "documents missing"})
            return httpx.Response(200, json={"status": "verified"} if self.api_done else {"received": 1})
        if self.spa:
            return httpx.Response(200, html="<div id=app></div>")
        if p.startswith("/onboarding/step/"):
            if self.login and not who:
                return httpx.Response(302, headers={"location": "/login"})
            if self.enforce == "open" and r.method == "GET" and p.endswith("/3"):
                return httpx.Response(302, headers={"location": "/onboarding/step/1"})
            if r.method == "POST":
                if self.enforce == "submit":
                    return httpx.Response(200, html="<p>Please finish the previous step first</p>")
                return httpx.Response(200, html=f"<p>{self.done}</p>")
            return httpx.Response(200, html=FORM if p.endswith("/3") else "<p>step</p>")
        return httpx.Response(200, html="log in here") if p == "/login" else httpx.Response(404)


def flow_map(*, pages=True, api=False, signup=True):
    sm = site_map(BASE, Feature.MULTI_STEP_FLOW, Feature.LOGIN)
    if pages:
        sm.pages += [Page(url=f"{BASE}/onboarding/step/{n}", status=200) for n in (1, 2, 3)]
    if api:
        sm.endpoints.append(Endpoint(method="POST", path="/api/kyc/complete", host="shop.test", api=True))
    if signup:
        sm.endpoints.append(Endpoint(method="POST", path="/api/register", host="shop.test", api=True))
    return sm


def drive(ctx_factory, site, sm, approver=None):
    async def go():
        ctx = ctx_factory(make_scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(site)) as client:
            evidence = EvidenceStore.for_run(ctx, {})
            ask = approver or CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
            rc = RunContext(ctx, {}, sm, client, HarmGate(ctx, ask), evidence)
            try:
                return await FlowStepsModule().run("C3.5", rc), rc
            finally:
                evidence.close()

    return run(go())


@pytest.mark.parametrize("login", [False, True])
def test_last_step_accepted(ctx_factory, login):
    out, _ = drive(ctx_factory, site := Site(login=login), flow_map())
    assert [d.title for d in out] == ["The last step of /onboarding/step is accepted without the earlier ones"]
    assert site.posts == ["/onboarding/step/3"] and ("new account" in out[0].description) == login


@pytest.mark.parametrize("enforce", ["open", "submit"])
def test_server_keeps_track(ctx_factory, enforce):
    out, rc = drive(ctx_factory, Site(enforce=enforce), flow_map(signup=False))
    assert out == [] and (enforce == "open" or "not accepted" in " ".join(rc.notes["C3.5"]))


def test_unclear_answers_are_not_findings(ctx_factory):
    for site in (Site(done="Welcome back to the shop"), Site(spa=True)):
        out, rc = drive(ctx_factory, site, flow_map())
        assert out == [] and "C3.5" in rc.unjudged


def test_nothing_is_submitted_without_approval(ctx_factory):
    out, _ = drive(ctx_factory, site := Site(), flow_map(), NoApprover())
    assert out == [] and site.posts == []


def test_kyc_api(ctx_factory):
    out, _ = drive(ctx_factory, Site(), flow_map(pages=False, api=True))
    assert len(out) == 1 and out[0].severity.value == "high"
    out, rc = drive(ctx_factory, Site(enforce="submit"), flow_map(pages=False, api=True))
    assert out == [] and "refused" in rc.notes["C3.5"][0]
    out, rc = drive(ctx_factory, Site(api_done=False), flow_map(pages=False, api=True))
    assert out == [] and "C3.5" in rc.unjudged


def test_which_flows_count(ctx_factory):
    sm = site_map(BASE, Feature.MULTI_STEP_FLOW)
    sm.pages += [Page(url=BASE + u, status=200) for u in ("/checkout/step/1", "/checkout/step/2", "/setup?step=1", "/setup?step=2", "/blog/step/1")]
    sm.endpoints += [Endpoint(method="POST", path=p, host="shop.test", api=True) for p in ("/api/approvals/submit", "/api/orders/complete")]
    names = [f.name for f in find_flows(RunContext(ctx_factory(), {}, sm, None, None, None))]
    assert names == ["/setup"]  # checkouts are C4.5's, approvals are other people's, one step is no flow
    with pytest.raises(NotApplicableError):
        drive(ctx_factory, Site(), flow_map(pages=False))
