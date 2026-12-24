"""The one way to contact a host outside ``allowed_hosts``: fixed, read-only lookups the owner opted into.

The scope guard (R1) stays exactly as strict for everything else. This client has its own guard, which
allows only the complete URLs built from ``outside_lookups`` in scope.yaml: one certificate-log search per
listed domain, and one listing request per listed bucket. Any other host, path or query is refused, so
nothing a page says can add an address. Requests share the run's kill switch, DNS pinning, budget, rate
limit and audit log. No redirects are followed, no cookies or credentials are sent, and answers are cut off
at a size limit.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

import httpx

from seccheck.models.outside import ct_log_url, parse_bucket
from seccheck.models.scope import Scope
from seccheck.safety.context import SafetyContext
from seccheck.safety.errors import OutOfScopeError, UngatedActionError
from seccheck.safety.guard import ALLOW, Decision, ScopeGuard
from seccheck.safety.net import GuardedTransport, tag


def allowed_lookups(scope: Scope) -> frozenset[str]:
    o = scope.outside_lookups
    urls = [ct_log_url(d) for d in o.domains] if o.certificate_logs else []
    urls += [b.list_url for u in o.buckets if (b := parse_bucket(u))]
    return frozenset(str(httpx.URL(u)) for u in urls)


class OutsideGuard(ScopeGuard):
    def __init__(self, scope: Scope):
        super().__init__(scope)
        urls = [httpx.URL(u) for u in allowed_lookups(scope)]
        self._exact = frozenset((u.host, u.raw_path.decode("ascii")) for u in urls)
        self._hosts = frozenset(u.host for u in urls)

    def check_parts(
        self, scheme: str, host: str | None, port: int | None, path: str, *, has_userinfo: bool = False
    ) -> Decision:
        if scheme == "https" and port in (None, 443) and not has_userinfo and (host, path) in self._exact:
            return ALLOW
        return Decision(False, "not one of the lookups listed under outside_lookups")

    def check_tcp(self, host: str, port: int) -> Decision:
        return Decision(False, "outside lookups are HTTPS GETs only")


@dataclass(frozen=True)
class OutsideAnswer:
    status: int
    text: str
    truncated: bool


class OutsideClient:
    def __init__(self, ctx: SafetyContext, inner: httpx.AsyncBaseTransport | None = None):
        self._client = httpx.AsyncClient(
            transport=GuardedTransport(replace(ctx, guard=OutsideGuard(ctx.scope)), inner, "outside"),
            trust_env=False, follow_redirects=False, timeout=30.0, headers={"User-Agent": ctx.user_agent},
        )  # fmt: skip

    async def get(self, url: str, check_id: str, *, max_bytes: int = 65_536) -> OutsideAnswer | None:
        """None if the lookup isn't allowed or got no answer. The kill switch and the budget still raise."""
        self._client.cookies.clear()
        data = b""
        try:
            async with self._client.stream("GET", url, extensions=tag(check_id)) as r:
                async for chunk in r.aiter_bytes():
                    data += chunk
                    if len(data) > max_bytes:
                        break
                return OutsideAnswer(r.status_code, data[:max_bytes].decode("utf-8", "replace"), len(data) > max_bytes)
        except (OutOfScopeError, UngatedActionError, httpx.HTTPError):
            return None

    async def aclose(self) -> None:
        await self._client.aclose()
