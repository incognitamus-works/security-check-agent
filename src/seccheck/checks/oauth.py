"""C2.8 OAuth / single sign-on (B17c part 1): "sign in with ..." links, and the site's own authorization server.

* **Our start address** (``/auth/google``) is requested without following it off the site. Where it points tells
  whether the request carries a ``state`` (and a new one each time), asks for a token in the URL (implicit flow),
  or wants the answer sent back over plain HTTP. The sign-in service itself is never contacted.
* **The site's own authorization server**, if it has one: the address a real sign-in uses is requested again with
  a ``redirect_uri`` that isn't the client's. If the server redirects there, codes can be stolen. The
  addresses end in ``.invalid``, so nothing could arrive even if a browser followed them, and we don't.

Everything is a GET. Not covered: the callback, and account linking. Both need an account at the other service.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from seccheck.checks._common import fetch, origin
from seccheck.checks.auth_session import credentials, identity_headers, isolated_jar, login_isolated
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.models.findings import Finding, Severity
from seccheck.recon.features import FEATURE_WORDS, words
from seccheck.recon.parse import is_oauth_start
from seccheck.checks.applicability import Feature
from seccheck.safety.harm import looks_destructive

ATTACKER = "attacker.seccheck-test.invalid"  # .invalid never resolves
MAX_STARTS = 6
MAX_HOPS = 4


@dataclass(frozen=True)
class AuthRequest:
    """One authorization request as the site makes it. ``url`` goes to the sign-in service."""

    start: str  # what the visitor opens (or the link itself)
    url: str
    evidence_id: str | None = None

    @property
    def params(self) -> dict[str, str]:
        return {k.lower(): v for k, v in parse_qsl(urlsplit(self.url).query, keep_blank_values=True)}

    @property
    def server(self) -> str:
        return urlsplit(self.url).netloc


def redirect_variants(redirect_uri: str) -> list[tuple[str, str]]:
    """(address, what a careless comparison gets wrong). Each belongs to somebody else."""
    p = urlsplit(redirect_uri)
    host = p.hostname or "client"
    return [
        (f"https://{ATTACKER}/cb", "a completely different host"),
        (f"https://{host}.{ATTACKER}{p.path}", "a host that only starts with the right name"),
        (f"https://{host}@{ATTACKER}{p.path}", "the right name in front of an @"),
    ]


class OAuthModule(CheckModule):
    check_ids = ("C2.8",)

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        with isolated_jar(rc):  # logged out, like somebody about to sign in
            starts = self._starts(rc)
            requests: list[AuthRequest] = []
            for start in starts[:MAX_STARTS]:
                if (req := await self._follow(rc, start)) is None:
                    continue
                requests.append(req)
                out += self._judge(req, await self._follow(rc, start))
            for link in rc.sitemap.oauth_links:
                if link.source == "link" and not self._ours(rc, link.url):
                    requests.append(req := AuthRequest(link.url, link.url))
                    out += self._judge(req, None)
                elif link.source == "js":
                    requests.append(req := AuthRequest(link.url, link.url))
                    out += self._judge(req, None, complete=False)
            own = await self._own_server(rc, requests, out)
        if not requests and not own:
            if not starts:
                raise NotApplicableError("recon found OAuth words but no address that starts a sign-in")
            rc.partial("C2.8", "none of the sign-in addresses led to an authorization request without a click; not assessed")
            return []
        seen: dict[str, FindingDraft] = {}
        for d in out:
            seen.setdefault(d.title, d)
        rc.note("C2.8", f"looked at {len({r.start for r in requests})} sign-in request(s); the callback and account linking "
                        "need an account at the other service and were not tested")  # fmt: skip
        return list(seen.values())

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        notes, unjudged = rc.notes.get(check_id, []).copy(), check_id in rc.unjudged
        try:
            again = await self.run(check_id, rc)
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        finally:
            rc.notes[check_id] = notes
            if not unjudged:
                rc.unjudged.discard(check_id)
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- where sign-ins start ---------------------------------------------------------------

    def _ours(self, rc: RunContext, url: str) -> bool:
        return bool(rc.safety.guard.check_url(url))

    def _starts(self, rc: RunContext) -> list[str]:
        """Addresses on the site that lead to a sign-in with OAuth."""
        base = origin(rc.scope.target)
        host = urlsplit(base).netloc
        out = [x.url for x in rc.sitemap.oauth_links if x.source != "js" and self._ours(rc, x.url)]
        for e in rc.sitemap.endpoints:
            if e.host == host and e.method in (None, "GET") and "{" not in e.path and FEATURE_WORDS[Feature.OAUTH].search(words(e.path)):
                complete = next((x for x in e.examples if is_oauth_start(x)), None)
                out.append(complete or base + e.path)
        return [u for u in dict.fromkeys(out) if "[REDACTED" not in u and not looks_destructive(u) and " callback " not in words(u)]

    async def _follow(self, rc: RunContext, start: str) -> AuthRequest | None:
        """Open ``start`` as a new visitor, up to the point where it would leave for the sign-in service."""
        rc.http.cookies.clear()
        url = start
        for _ in range(MAX_HOPS):
            if is_oauth_start(url) and url != start:
                return AuthRequest(start, url)
            if not self._ours(rc, url):
                return None
            r = await fetch(rc, "C2.8", url, follow=False)
            if r is None or r.status_code not in (301, 302, 303, 307, 308) or not r.headers.get("location"):
                return AuthRequest(start, url) if is_oauth_start(url) and r is not None and r.status_code < 400 else None
            nxt = urljoin(url, r.headers["location"])
            if is_oauth_start(nxt):
                return AuthRequest(start, nxt, rc.evidence.record_http(r, check_id="C2.8", label="start of a sign-in"))
            if is_oauth_start(url):
                return AuthRequest(start, url)
            url = nxt
        return None

    # -- the request the site makes -----------------------------------------------------------

    def _judge(self, req: AuthRequest, again: AuthRequest | None, *, complete: bool = True) -> list[FindingDraft]:
        p = req.params
        out: list[FindingDraft] = []

        def add(title: str, sev: Severity, desc: str, impact: str, fix: str, *tags: str) -> None:
            out.append(FindingDraft(
                title=title, severity=sev, url=req.start, description=desc, business_impact=impact, recommendation=fix,
                reproduction=(f"Open {req.start.split('?')[0]} and read the address it leads to at {req.server}",),
                evidence_ids=(req.evidence_id,) if req.evidence_id else (), tags=("oauth_misconfig", *tags),
            ))  # fmt: skip

        login_csrf = ("An attacker can make a victim's browser finish the attacker's own sign-in. The victim then uses, or links "
                      "to their account, a login the attacker controls.")  # fmt: skip
        use_state = "Send a random state with every sign-in, keep it in the visitor's session, and refuse answers without it. Add PKCE."
        if complete and not p.get("state") and "code_challenge" not in p:
            add("Sign-in with another service has no state parameter", Severity.MEDIUM,
                f"The request sent to {req.server} has neither a state nor a PKCE code challenge, so the site can't tell "
                "whether the visitor who comes back is the one who started.", login_csrf, use_state, "oauth_no_state")  # fmt: skip
        elif complete and again is not None and p.get("state") and p["state"] == again.params.get("state") and "code_challenge" not in p:
            add("Sign-in with another service always uses the same state", Severity.MEDIUM,
                "Two visitors with no cookies in common got the same state value, so it protects nobody.",
                login_csrf, use_state, "oauth_no_state")  # fmt: skip
        if "token" in p.get("response_type", "").split():
            add("Sign-in uses the implicit flow (the access token is put in the address)", Severity.LOW,
                f"The request sent to {req.server} asks for response_type=token, so the token comes back in the page's address.",
                "The token can leak through browser history, scripts on the page and referrers, and whoever has it can use it.",
                "Use the authorization code flow with PKCE.", "oauth_implicit")  # fmt: skip
        back = urlsplit(p.get("redirect_uri", ""))
        if back.scheme == "http" and back.hostname not in ("localhost", "127.0.0.1", "::1"):
            add("Sign-in codes are sent back over unencrypted HTTP", Severity.MEDIUM,
                f"The redirect_uri in the request to {req.server} starts with http://.",
                "Anyone on the same network can read the code and take over the sign-in.",
                "Register and use only https:// addresses.", "oauth_http_redirect")  # fmt: skip
        return out

    # -- the site's own authorization server ----------------------------------------------------

    async def _own_server(self, rc: RunContext, requests: list[AuthRequest], out: list[FindingDraft]) -> bool:
        """Tries foreign redirect addresses. True if the site has an authorization server that could be judged."""
        judged = False
        done: set[str] = set()
        for req in requests:
            endpoint = req.url.split("?")[0]
            real = req.params.get("redirect_uri", "")
            if not self._ours(rc, req.url) or endpoint in done or not req.params.get("client_id") or looks_destructive(req.url):
                continue
            done.add(endpoint)
            users = credentials(rc, "user")
            session = await login_isolated(rc, users[0], "C2.8") if users else None
            session = session if session is not None and session.authenticated else None
            ordinary = await self._location(rc, req.url, session)
            for foreign, trick in redirect_variants(real):
                r, to = await self._authorize(rc, req.url, foreign, session)
                if r is None:
                    continue
                judged = True
                if to is None or (urlsplit(to).hostname or "") not in (ATTACKER, urlsplit(foreign).hostname):
                    continue
                ev = rc.evidence.record_http(r, check_id="C2.8", label="redirect to an address that isn't the client's")
                with_code = any(k in ("code", "access_token", "id_token")
                                for k, _ in parse_qsl(f"{urlsplit(to).query}&{urlsplit(to).fragment}"))  # fmt: skip
                out.append(FindingDraft(
                    title="The authorization server redirects to addresses the client never registered",
                    severity=Severity.HIGH if with_code else Severity.MEDIUM, url=endpoint,
                    description=f"With redirect_uri set to {trick}, {endpoint} answered with a redirect to it"
                                + (", with a sign-in code or token attached." if with_code else
                                   ". No code was attached in this test, but error answers and the visitor go there."),
                    business_impact="With one click on a prepared link, a customer's sign-in code goes to an attacker, who can "
                                    "use it to get into the account." if with_code else
                                    "The shop's own login address can be used to send customers to a phishing page.",
                    recommendation="Compare redirect_uri with the registered addresses as whole strings, and show an error page "
                                   "instead of redirecting when it doesn't match.",
                    reproduction=(f"Request {endpoint} with the real client_id and redirect_uri={foreign}", "Read the Location header"),
                    evidence_ids=(ev,) if ev else (), tags=("oauth_misconfig", "oauth_open_redirect_uri"),
                ))  # fmt: skip
                break
            else:
                if ordinary is None:
                    rc.partial("C2.8", "the site's own authorization server didn't redirect for its real client either (it may "
                                       "ask for a login or consent first), so its check of redirect_uri was not proven")  # fmt: skip
        return judged

    async def _location(self, rc: RunContext, url: str, session) -> str | None:  # noqa: ANN001
        r = await fetch(rc, "C2.8", url, headers=identity_headers(rc, session), follow=False)
        want = urlsplit(dict(parse_qsl(urlsplit(url).query)).get("redirect_uri", "")).netloc
        to = urljoin(url, r.headers.get("location", "")) if r is not None else ""
        return to if want and urlsplit(to).netloc == want else None

    async def _authorize(self, rc: RunContext, url: str, redirect_uri: str, session) -> tuple[httpx.Response | None, str | None]:  # noqa: ANN001
        p = urlsplit(url)
        query = [(k, redirect_uri if k.lower() == "redirect_uri" else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
        if not any(k.lower() == "redirect_uri" for k, _ in query):
            query.append(("redirect_uri", redirect_uri))
        r = await fetch(rc, "C2.8", urlunsplit((p.scheme, p.netloc, p.path, urlencode(query), "")),
                        headers=identity_headers(rc, session), follow=False)  # fmt: skip
        if r is None or r.status_code not in (301, 302, 303, 307, 308):
            return r, None
        return r, urljoin(url, r.headers.get("location", "")) or None
