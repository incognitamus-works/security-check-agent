"""Shared helpers for check modules: scoped fetches, catch-all detection, probe-and-verify."""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from seccheck.checks.base import CheckModule, FindingDraft, RunContext, VerifyResult
from seccheck.models.findings import Finding, Severity
from seccheck.models.scope import Environment
from seccheck.safety import ActionIntent, OutOfScopeError, UngatedActionError, tag
from seccheck.safety.audit import redact_url
from seccheck.safety.harm import SAFE_METHODS

Targets = Callable[[str, RunContext], Awaitable[list[str]]]
Probe = Callable[[str, str, RunContext], Awaitable[list[FindingDraft]]]


async def fetch(
    rc: RunContext,
    check_id: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    follow: bool = True,
    method: str = "GET",
) -> httpx.Response | None:
    """A scoped request for this check. None if it's out of scope or the connection failed.

    A GET whose address (or a redirect's) reads like a destructive action is not sent, and the check is marked as
    not fully judged. The kill switch and the budget still raise, so the orchestrator can stop the run.
    """
    try:
        return await rc.http.request(
            method, url, headers=dict(headers or {}), follow_redirects=follow, extensions=tag(check_id)
        )
    except OutOfScopeError:
        return None
    except UngatedActionError:
        if method.upper() not in SAFE_METHODS:
            raise  # the check forgot to ask the gate: a bug, not something about the site
        rc.partial(check_id, f"{redact_url(url)} was not requested: it, or where it redirects, looks state-changing")
        return None
    except httpx.HTTPError:
        return None


async def may_probe(rc: RunContext, check_id: str, url: str, what: str, risk: str) -> bool:
    """Ask before a check's read-only but attack-like requests go to a production site. Once per check and run.

    On staging the scope file is permission enough. The gate records the skip if the answer is no.
    """
    if rc.scope.environment is not Environment.PRODUCTION:
        return True
    key = f"may_probe:{check_id}"
    if key not in rc.scratch:
        intent = ActionIntent(check_id=check_id, method="GET", url=url, what=what, risk=risk, intrusive=True)
        rc.scratch[key] = bool(await rc.gate.authorize(intent))
    return bool(rc.scratch[key])


def record(rc: RunContext, check_id: str, response: httpx.Response, label: str) -> str:
    return rc.evidence.record_http(response, check_id=check_id, label=label)


def target(rc: RunContext) -> str:
    return rc.scope.target


def origin(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", ""))


def join(base: str, path: str) -> str:
    return urljoin(origin(base) + "/", path.lstrip("/"))


def no_fragment(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def header(response: httpx.Response, name: str) -> str | None:
    v = response.headers.get(name)
    return v.strip() if v is not None else None


_LIMIT_HEADERS = ("x-ratelimit-limit", "x-rate-limit-limit", "ratelimit-limit", "ratelimit-policy", "ratelimit")


def announced_limit(response: httpx.Response) -> int | None:
    """How many requests per window the server says it allows (``X-RateLimit-Limit`` and its variants), if it does."""
    for name in _LIMIT_HEADERS:
        value = response.headers.get(name, "")
        if m := re.search(r"\b(?:limit|q)=(\d+)", value) or re.match(r"\s*(\d+)", value):
            return int(m.group(1))
    return None


@dataclass(frozen=True)
class CatchAll:
    """What the site answers for a path that can't exist. Many apps (single-page apps,
    soft-404 pages) answer 200 with the same page for everything; a "found" file that
    looks like this is not found."""

    status: int | None
    content_type: str
    length: int
    sha256: str

    def matches(self, r: httpx.Response) -> bool:
        if self.status is None or r.status_code != self.status:
            return False
        if hashlib.sha256(r.content).hexdigest() == self.sha256:
            return True
        ct = r.headers.get("content-type", "").split(";")[0].strip().lower()
        same_type = ct == self.content_type
        close = self.length and abs(len(r.content) - self.length) <= max(64, self.length * 0.02)
        return bool(same_type and close)


async def catch_all(rc: RunContext, check_id: str, base: str, *, suffix: str = "") -> CatchAll:
    key = f"catch_all:{origin(base)}:{suffix}"
    if isinstance(cached := rc.scratch.get(key), CatchAll):
        return cached
    url = join(base, f"seccheck-{secrets.token_hex(6)}{suffix}")
    r = await fetch(rc, check_id, url)
    if r is None:
        ca = CatchAll(None, "", 0, "")
    else:
        ct = r.headers.get("content-type", "").split(";")[0].strip().lower()
        ca = CatchAll(r.status_code, ct, len(r.content), hashlib.sha256(r.content).hexdigest())
    rc.scratch[key] = ca
    return ca


class ProbeModule(CheckModule):
    """Each finding comes from probing one URL; ``verify`` probes that URL again (workflow step 5).

    Subclasses fill ``checks``: check id -> (targets, probe). A finding is
    confirmed if the second probe produces a draft with the same title.
    """

    def checks(self) -> dict[str, tuple[Targets, Probe]]:
        raise NotImplementedError

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        targets, probe = self.checks()[check_id]
        out: list[FindingDraft] = []
        seen: set[str] = set()
        for url in await targets(check_id, rc):
            if url in seen:
                continue
            seen.add(url)
            out += await probe(check_id, url, rc)
        return merge_same_title(out)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if not finding.url:
            return None
        _, probe = self.checks()[check_id]
        again = [d for d in await probe(check_id, finding.url, rc) if d.title == finding.title]
        if again:
            return VerifyResult(True, tuple(e for d in again for e in d.evidence_ids), "probed again: still present")
        return VerifyResult(False, (), "probed again: not seen the second time")


def merge_same_title(drafts: list[FindingDraft]) -> list[FindingDraft]:
    """One finding per issue: drafts with the same title (seen at several URLs) become one,
    keeping the first URL (verification probes it) and listing the others."""
    groups: dict[str, list[FindingDraft]] = {}
    for d in drafts:
        groups.setdefault(d.title, []).append(d)
    out = []
    for title, ds in groups.items():
        first = ds[0]
        others = list(dict.fromkeys(d.url for d in ds[1:] if d.url and d.url != first.url))
        if not others:
            out.append(first)
            continue
        shown = ", ".join(others[:10]) + (f" and {len(others) - 10} more" if len(others) > 10 else "")
        out.append(replace(
            first,
            severity=min((d.severity for d in ds), key=list(Severity).index),
            description=f"{first.description} Also seen at: {shown}.",
            evidence_ids=tuple(dict.fromkeys(e for d in ds for e in d.evidence_ids)),
            tags=tuple(dict.fromkeys(t for d in ds for t in d.tags)),
        ))
    return out
