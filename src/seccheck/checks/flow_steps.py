"""C3.5 Multi-step flows (B17c part 1): can the last step be done without the earlier ones?

Looks for flows whose steps recon can tell apart: numbered addresses (``/onboarding/step/3``, ``?step=3``) and
closing addresses of an onboarding, KYC or wizard (``/api/kyc/complete``). An account that has done no step, or
a visitor with no cookies where the flow needs no login, goes straight to the last one and submits it.

Only an accepted submission is a finding. A last page that merely opens proves nothing: many sites draw the
steps in the browser and check on the server when the form is sent.

Safety: submitting is a doubtful action, so the expert is asked. It is done as a throwaway account if sign-up
works, else as the test account, with made-up values and nothing uploaded. Checkouts belong to C4.5, and
approvals of other people's requests are never sent; both are left out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import httpx

from seccheck.checks import signup
from seccheck.checks._common import catch_all, fetch, origin
from seccheck.checks.access import path_words
from seccheck.checks.auth_session import Credential, Session, credentials, identity_headers, isolated_jar
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.checks.login_form import _FormReader
from seccheck.language import answer
from seccheck.models.findings import Finding, Severity
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.errors import UngatedActionError
from seccheck.safety.harm import looks_destructive

MAX_FLOWS = 3
_STEP_PATH = re.compile(r"^(?P<base>.*/(?:step|page|stage|korak|stranica|schritt|seite|paso|etapa|pagina)[-_/]?)(?P<n>\d{1,2})(?P<rest>(?:/[a-z-]*)?)$", re.I)
_STEP_NAMES = ("step", "korak", "schritt", "paso", "etapa")
_FLOW_WORDS = {"onboarding", "wizard", "kyc", "verification"}
_LAST_WORDS = {"complete", "completion", "finish", "finalize", "finalise", "submit", "done"}
_NOT_OURS = {"checkout", "order", "orders", "pay", "payment", "payments", "cart", "basket", "approve", "approval", "approvals",
             "reject", "admin", "subscription", "billing"}  # fmt: skip
_DONE_TEXT = re.compile(r"\b(?:completed?|finished|approved|verified|all set|all done|thank you|congratulations|success(?:fully|ful)?)\b", re.I)
_NOT_DONE = re.compile(r"\b(?:not (?:yet )?(?:success\w*(?: \w+)?|complete|finished|verified|approved)\w*|incomplete|missing|required|previous step|first complete|"
                       r"must (?:first )?(?:complete|finish)|invalid|error)\b", re.I)  # fmt: skip
_DONE_JSON = re.compile(r'"(?:status|state|step|result|kyc\w*|onboarding\w*)"\s*:\s*"(?:completed?|finished|done|approved|verified|active)"'
                        r'|"(?:completed?|finished|verified|approved|onboarded)"\s*:\s*true', re.I)  # fmt: skip


@dataclass
class StepFlow:
    name: str
    steps: dict[int, str] = field(default_factory=dict)  # number -> address
    api: str | None = None  # a closing API address, sent as JSON

    @property
    def last(self) -> str:
        return self.api or self.steps[max(self.steps)]


def _candidate(url: str) -> bool:
    return "[REDACTED" not in url and not looks_destructive(url) and not (path_words(urlsplit(url).path) & _NOT_OURS)


def find_flows(rc: RunContext) -> list[StepFlow]:
    base = origin(rc.scope.target)
    host = urlsplit(base).netloc
    urls = [p.url for p in rc.sitemap.pages] + [f.page for f in rc.sitemap.forms] + [f.action for f in rc.sitemap.forms if f.action]
    for e in rc.sitemap.endpoints:
        if e.host == host and e.method in (None, "GET", "POST"):
            urls += e.examples or ([base + e.path] if "{" not in e.path else [])
    flows: dict[str, StepFlow] = {}
    for url in dict.fromkeys(urls):
        p = urlsplit(url)
        if origin(url) != base or p.fragment.startswith("/") or not _candidate(url):
            continue
        step = next((v for k, v in parse_qsl(p.query) if k.lower() in _STEP_NAMES), "")
        if m := _STEP_PATH.match(p.path):
            key, n = m["base"].rstrip("/-_") + m["rest"], int(m["n"])
        elif step.isdigit() and len(step) <= 2:
            key, n = p.path, int(step)
        else:
            continue
        flows.setdefault(key, StepFlow(key)).steps.setdefault(n, url)
    out = [f for f in flows.values() if len(f.steps) >= 2]
    for e in rc.sitemap.endpoints:
        found = path_words(e.path)
        if e.host == host and e.method == "POST" and e.api and "{" not in e.path and found & _FLOW_WORDS and found & _LAST_WORDS:
            if _candidate(base + e.path):
                out.append(StepFlow(e.path, api=base + e.path))
    return out


class FlowStepsModule(CheckModule):
    check_ids = ("C3.5",)

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        flows = find_flows(rc)
        if not flows:
            raise NotApplicableError("recon found no flow with numbered steps or a closing address (checkouts are C4.5)")
        out: list[FindingDraft] = []
        with isolated_jar(rc):
            for flow in flows[:MAX_FLOWS]:
                draft = await (self._api_flow(rc, flow) if flow.api else self._page_flow(rc, flow))
                if draft is not None:
                    out.append(draft)
        if len(flows) > MAX_FLOWS:
            rc.note("C3.5", f"{len(flows) - MAX_FLOWS} more flow(s) found but not tried")
        return out

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        return None  # the account has finished the flow now, so a second try proves nothing

    # -- who tries it --------------------------------------------------------------------------

    async def _account(self, rc: RunContext) -> tuple[Session, bool] | None:
        """A session, and whether its account is new (and so certainly hasn't done any step)."""
        cred: Credential | None = await signup.throwaway(rc, "C3.5")
        new = cred is not None
        if cred is None:
            users = credentials(rc, "user")
            cred = users[0] if users else None
        if cred is None:
            return None
        s = await signup.log_in(rc, "C3.5", cred)
        return (s, new) if s.authenticated else None

    # -- steps as pages ------------------------------------------------------------------------

    async def _page_flow(self, rc: RunContext, flow: StepFlow) -> FindingDraft | None:
        rc.http.cookies.clear()
        headers: dict[str, str] = {}
        who, new = "a visitor who had opened no other step", True
        page = await fetch(rc, "C3.5", flow.last)
        if page is None or page.status_code in (401, 403) or self._left(page, flow.last):
            # Behind a login, or the site sends us back to an earlier step. Only an account can tell which.
            account = await self._account(rc)
            if account is None:
                rc.partial("C3.5", f"{flow.name}: the last step didn't open for a visitor, and no account was available to try it")
                return None
            session, new = account
            headers = identity_headers(rc, session)
            who = "a new account that had done no step" if new else "the test account"
            page = await fetch(rc, "C3.5", flow.last, headers=headers)
        if page is None or page.status_code >= 400 or self._left(page, flow.last):
            rc.note("C3.5", f"{flow.name}: opening the last step directly was refused or led back to another page")
            return None
        if (await catch_all(rc, "C3.5", rc.scope.target)).matches(page):
            rc.partial("C3.5", f"{flow.name}: the steps are drawn in the browser, so the page says nothing; not assessed")
            return None
        form = self._form(page)
        if form is None:
            rc.partial("C3.5", f"{flow.name}: the last step opens directly but has no form to submit, so whether the site "
                               "accepts it without the earlier steps was not assessed")  # fmt: skip
            return None
        action, pairs = form
        headers |= {"Content-Type": "application/x-www-form-urlencoded", "Origin": origin(action), "Referer": str(page.url)}
        resp = await self._submit(rc, flow, action, who, content=urlencode(pairs), headers=headers)
        if resp is None:
            return None
        back = self._form(resp)
        text = re.sub(r"<(script|style)\b.*?</\1>|<[^>]+>", " ", resp.text, flags=re.S | re.I)
        earlier = any(urlsplit(str(resp.url)).path == urlsplit(u).path and _step_query(str(resp.url)) == _step_query(u)
                      for n, u in flow.steps.items() if n < max(flow.steps))  # fmt: skip
        if resp.status_code >= 400 or earlier or back is not None or _NOT_DONE.search(text := answer(text)) or signup.says_failed(resp):
            rc.note("C3.5", f"{flow.name}: the last step was not accepted without the earlier ones")
            return None
        if not _DONE_TEXT.search(text):
            rc.partial("C3.5", f"{flow.name}: the last step was sent, but the answer doesn't say whether the flow is finished")
            return None
        return self._finding(rc, flow, who, new, resp)

    @staticmethod
    def _left(page: httpx.Response, wanted: str) -> bool:
        a, b = urlsplit(str(page.url)), urlsplit(wanted)
        return a.path.rstrip("/") != b.path.rstrip("/") or _step_query(str(page.url)) != _step_query(wanted)

    @staticmethod
    def _form(page: httpx.Response) -> tuple[str, list[tuple[str, str]]] | None:
        """The page's POST form that isn't a login, search or newsletter: (where it goes, what a careless user would send)."""
        if "html" not in page.headers.get("content-type", "").lower():
            return None
        reader = _FormReader()
        reader.feed(page.text)
        reader.close()
        for attrs, fields in reader.forms:
            action = urljoin(str(page.url), attrs.get("action", "").strip() or str(page.url))
            named = [f for f in fields if f.name]
            if attrs.get("method", "").lower() != "post" or any(f.type == "password" for f in fields):
                continue
            if origin(action) != origin(str(page.url)) or not _candidate(action):
                continue
            if path_words(urlsplit(action).path) & {"newsletter", "search", "logout", "login", "subscribe"}:
                continue
            filler = Credential("user", "seccheck@seccheck-test.invalid", "")
            return action, [(f.name, signup._fill(f.name, f.type, f.value, filler)) for f in named]
        return None

    # -- a closing API call -----------------------------------------------------------------------

    async def _api_flow(self, rc: RunContext, flow: StepFlow) -> FindingDraft | None:
        account = await self._account(rc)
        if account is None or not account[1]:
            rc.partial("C3.5", f"{flow.name}: needs a new account that has done no step, and none could be made; not assessed")
            return None
        who = "a new account that had done no step"
        headers = {"Accept": "application/json", "Content-Type": "application/json", **identity_headers(rc, account[0])}
        resp = await self._submit(rc, flow, flow.last, who, content="{}", headers=headers)
        if resp is None:
            return None
        if resp.status_code >= 400 or signup.says_failed(resp):
            rc.note("C3.5", f"{flow.name}: refused for an account that had done no step (HTTP {resp.status_code})")
            return None
        if not _DONE_JSON.search(answer(resp.text[:20_000])):
            rc.partial("C3.5", f"{flow.name}: answered HTTP {resp.status_code} without saying whether the flow is finished")
            return None
        return self._finding(rc, flow, who, True, resp)

    # -- shared -------------------------------------------------------------------------------------

    async def _submit(self, rc: RunContext, flow: StepFlow, url: str, who: str, *, content: str, headers: dict[str, str]) -> httpx.Response | None:
        if not await rc.gate.authorize(ActionIntent(
            check_id="C3.5", method="POST", url=url,
            what=f"Submit the last step of {flow.name} as {who}, with made-up values",
            risk="If the site accepts it, the flow counts as finished for this account, which can't be undone from outside; "
                 "staff may see the made-up entry.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=False,
        )):  # fmt: skip
            return None
        try:
            return await rc.http.request("POST", url, content=content, headers=headers, follow_redirects=True, extensions=tag("C3.5"))
        except (OutOfScopeError, UngatedActionError, httpx.HTTPError) as e:
            rc.partial("C3.5", f"{flow.name}: the last step could not be sent ({type(e).__name__})")
            return None

    def _finding(self, rc: RunContext, flow: StepFlow, who: str, new: bool, resp: httpx.Response) -> FindingDraft:
        ev = rc.evidence.record_http(resp, check_id="C3.5", label="last step accepted without the earlier ones")
        sensitive = bool(path_words(flow.name) & {"kyc", "verification", "identity"})
        return FindingDraft(
            title=f"The last step of {flow.name} is accepted without the earlier ones",
            severity=Severity.HIGH if sensitive else Severity.MEDIUM, url=flow.last,
            description=f"The last step was submitted by {who}, and the site answered that the flow was finished."
                        + ("" if new else " The test account may have done earlier steps before this run; check by hand."),
            business_impact="Customers can skip identity checks, so accounts count as verified without being so."
                            if sensitive else
                            "Customers can skip whatever the earlier steps are there for: consents, required details or checks.",
            recommendation="Keep each account's progress on the server, and accept a step only when all earlier ones are done.",
            reproduction=(f"As {who}, go straight to {flow.last}", "Submit it", "The site says the flow is finished"),
            evidence_ids=(ev,) if ev else (), tags=("flow_bypass",),
        )  # fmt: skip


def _step_query(url: str) -> str:
    return next((v for k, v in parse_qsl(urlsplit(url).query) if k.lower() in _STEP_NAMES), "")
