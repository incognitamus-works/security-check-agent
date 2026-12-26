"""C9.3 WebSocket checks (C9, B18): Origin on connect, auth on connect, auth per message.

The precondition is the ``WEBSOCKETS`` feature. The endpoint URL comes from the
site map (an endpoint recon saw opened as a WebSocket), or is built from the
target and that endpoint's path.

Three things are tested with the scoped WebSocket client (``safety/websocket.py``),
which opens the connection through the scope guard, DNS pin, budget and audit log:

* **Cross-site hijacking (CSWSH).** Open the socket with a foreign ``Origin``. A
  server that still accepts the upgrade isn't checking where the connection came
  from, so any website a logged-in customer visits could open the same socket in
  their browser (their cookies ride along). Opening changes nothing, so no
  approval is needed.
* **Auth on connect.** Open with no ``Origin`` and no credentials. If the server
  then pushes application data on its own, it is serving unauthenticated clients.
* **Auth per message.** The one probe that *sends*: on an unauthenticated
  connection it sends a single harmless message and sees whether the server acts
  on it instead of refusing. Sending is a gated, budgeted action (R8), so it is
  approved like any write and never runs un-approved on production.

What the peer sends back is site content (R11): matched by shape, never acted on.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import answer
from seccheck.models.findings import Finding, Severity
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, ScopedWebSocket, WebSocketError

FOREIGN_ORIGIN = "https://seccheck-cross-site.invalid"
PROBE_MESSAGE = '{"seccheck":"probe"}'  # a harmless, app-neutral message for the per-message probe
RECEIVE_S = 4.0
# A reply that looks like a refusal, not the server acting on the message.
_REFUSAL = re.compile(r"(?:unauthor|unauthent|forbidden|denied|not allowed|(?:please|must) (?:log|sign) ?in|"
                      r"log ?in required|login required|authentic|invalid token|no token|missing token|"
                      r"\b40[13]\b)", re.I)  # fmt: skip


def _ws_url(rc: RunContext) -> str | None:
    host = urlsplit(rc.scope.target).netloc
    scheme = "wss" if rc.scope.target.lower().startswith("https") else "ws"
    for e in rc.sitemap.endpoints:
        if "websocket" not in e.sources:
            continue
        for ex in e.examples:
            if ex.lower().startswith(("ws://", "wss://")):
                return ex
        if "{" not in e.path:
            return f"{scheme}://{host}{e.path}"
    return None


class WebSocketModule(CheckModule):
    check_ids = ("C9.3",)

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        url = _ws_url(rc)
        if url is None:
            raise NotApplicableError("recon found no WebSocket endpoint to test")
        if urlsplit(url).hostname not in rc.scope.allowed_hosts and (urlsplit(url).hostname or "") not in (
                urlsplit(rc.scope.target).hostname or ""):  # fmt: skip
            raise NotApplicableError(f"the WebSocket endpoint {urlsplit(url).hostname} is outside the allowed hosts")
        out: list[FindingDraft] = []
        out += await self._cross_site(rc, url)
        out += await self._on_connect(rc, url)
        out += await self._per_message(rc, url)
        return out

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        url = finding.url or _ws_url(rc)
        if not url:
            return None
        if "cross_site_websocket" in finding.tags:
            again = await self._cross_site(rc, url)
        elif "websocket_no_auth" in finding.tags:
            again = await self._on_connect(rc, url)
        else:  # the per-message probe sends; don't send again on verify
            return None
        if any(d.title == finding.title for d in again):
            return VerifyResult(True, note="opened again: still present")
        return VerifyResult(False, note="opened again: not seen the second time")

    # -- CSWSH ---------------------------------------------------------------------------------

    async def _cross_site(self, rc: RunContext, url: str) -> list[FindingDraft]:
        try:
            async with ScopedWebSocket(rc.safety, url, check_id="C9.3") as ws:
                up = await ws.open(origin=FOREIGN_ORIGIN)
        except OutOfScopeError:
            return []
        except WebSocketError as e:
            rc.partial("C9.3", f"the WebSocket could not be opened to test Origin checking ({e}); not assessed")
            return []
        if not up.accepted:
            rc.note("C9.3", f"the server refused a WebSocket from a foreign Origin (HTTP {up.status}); it checks Origin (good)")
            return []
        return [FindingDraft(
            title="WebSocket accepts connections from any origin (cross-site hijacking)",
            severity=Severity.HIGH, url=url,
            description=f"The server accepted a WebSocket upgrade carrying Origin {FOREIGN_ORIGIN}, so it does not check "
                        "where the connection comes from. If the socket is authenticated by a cookie, any website a "
                        "logged-in customer visits can open this socket in their browser - their cookie is sent "
                        "automatically - and read or drive it as them.",
            business_impact="A malicious page can hijack a logged-in customer's real-time session: read the messages "
                            "meant for them and send messages as them, without ever stealing a password.",
            recommendation="Check the Origin header on the WebSocket upgrade against an allow-list of your own origins "
                           "and refuse the rest, and use a per-connection token (not only the session cookie) to "
                           "authenticate the socket.",
            reproduction=(f"Open a WebSocket to {url} with header Origin: {FOREIGN_ORIGIN}",
                          "The upgrade is accepted (HTTP 101) instead of being refused."),
            tags=("cross_site_websocket", "missing_origin_check"),
        )]

    # -- auth on connect -----------------------------------------------------------------------

    async def _on_connect(self, rc: RunContext, url: str) -> list[FindingDraft]:
        try:
            async with ScopedWebSocket(rc.safety, url, check_id="C9.3") as ws:
                up = await ws.open()  # no Origin, no credentials
                if not up.accepted:
                    rc.note("C9.3", f"the server refused an unauthenticated WebSocket (HTTP {up.status})")
                    return []
                pushed = await ws.receive(timeout=RECEIVE_S)
        except OutOfScopeError:
            return []
        except WebSocketError as e:
            rc.partial("C9.3", f"the unauthenticated WebSocket could not be read ({e}); auth on connect not assessed")
            return []
        if not pushed:
            rc.note("C9.3", "an unauthenticated WebSocket was accepted but pushed no data on its own; whether messages "
                            "need authentication is tested separately (per-message probe)")  # fmt: skip
            return []
        ev = rc.evidence.record_note(f"unsolicited WebSocket data to an unauthenticated client ({len(pushed)} chars)",
                                     check_id="C9.3", label="unauthenticated WebSocket push")  # fmt: skip
        return [FindingDraft(
            title="WebSocket pushes data to unauthenticated clients", severity=Severity.MEDIUM, url=url,
            description="With no cookie or token, the server accepted the connection and sent application data on its "
                        "own. The data is in the redacted evidence, not here.",
            business_impact="Real-time data meant for customers (or staff) is sent to anyone who opens the socket.",
            recommendation="Require authentication before the socket is established, or before any data is sent on it, "
                           "and send each client only what it is entitled to.",
            reproduction=(f"Open a WebSocket to {url} with no cookie or token", "The server sends data without a login."),
            evidence_ids=(ev,) if ev else (), tags=("websocket_no_auth", "information_disclosure"),
        )]

    # -- auth per message (gated, sends one message) -------------------------------------------

    async def _per_message(self, rc: RunContext, url: str) -> list[FindingDraft]:
        intent = ActionIntent(
            check_id="C9.3", method="WS", url=url,
            what="Send one harmless message on an unauthenticated WebSocket to see if the server acts on it",
            risk="The message is app-neutral and changes nothing; it tests whether messages are honoured without a login.",
            effects=frozenset({Effect.READ}), own_test_data=False, reversible=True, repeat=1,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return []
        try:
            async with ScopedWebSocket(rc.safety, url, check_id="C9.3") as ws:
                up = await ws.open()
                if not up.accepted:
                    rc.note("C9.3", f"the unauthenticated WebSocket was refused (HTTP {up.status}); message auth not tested")
                    return []
                await ws.receive(timeout=1.0)  # drain any greeting/open packet
                await ws.send_text(PROBE_MESSAGE)
                reply = await ws.receive(timeout=RECEIVE_S)
        except OutOfScopeError:
            return []
        except WebSocketError as e:
            rc.partial("C9.3", f"the per-message probe could not complete ({e}); message auth not assessed")
            return []
        if reply is None:
            rc.note("C9.3", "the server did not answer a message from an unauthenticated client (it may drop or ignore it)")
            return []
        if _REFUSAL.search(answer(reply[:2000])):
            rc.note("C9.3", "the server answered a message from an unauthenticated client with what looks like a refusal (good)")
            return []
        ev = rc.evidence.record_note(f"reply to an unauthenticated WebSocket message ({len(reply)} chars)",
                                     check_id="C9.3", label="unauthenticated WebSocket reply")  # fmt: skip
        return [FindingDraft(
            title="WebSocket processes messages from unauthenticated clients", severity=Severity.MEDIUM, url=url,
            description="On a connection with no cookie or token, the server answered a message instead of refusing it, "
                        "so at least some actions over the socket don't check who is asking. One harmless message was "
                        "sent; the reply is in the redacted evidence.",
            business_impact="Actions or data meant for logged-in customers may be reachable over the socket by anyone, "
                            "with no password needed.",
            recommendation="Authenticate the connection and check authorization on every message, not only at connect "
                           "time; treat each message as untrusted.",
            reproduction=(f"Open a WebSocket to {url} with no credentials and send a message",
                          "The server acts on it instead of refusing."),
            evidence_ids=(ev,) if ev else (), tags=("websocket_message_no_auth", "missing_auth"),
        )]
