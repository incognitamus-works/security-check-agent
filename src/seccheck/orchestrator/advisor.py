"""The advisor: where a language model may help the orchestrator, and how little it can do (R11).

The orchestrator's loop is code. An advisor is asked one thing: in which order
to run the checks that the planner already chose. It gets a ``PlanView``, a
frozen summary with the site's own text fenced as untrusted data, and returns a
list of check ids. The orchestrator then:

* drops any id that isn't in the plan (it can't add checks, including ones
  that were disabled, blocked by tier or not applicable),
* drops duplicates,
* appends every planned check the advisor left out, in the default order (it
  can't remove checks, so injected text can't make a check disappear),
* logs everything it dropped.

The advisor gets no scope object, gate, approver, client or evidence store, so
nothing it says can change scope, approve an action or send a request. If it
raises or times out, the default order is used.

``PriorityAdvisor`` (the default) needs no model: high-priority checks first,
then catalog order. A Claude-backed advisor can implement the same protocol
once the orchestrator model is chosen (PLAN.md, open decisions).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from seccheck.models.checks import CATALOG, Priority
from seccheck.orchestrator.untrusted import fence
from seccheck.recon.sitemap import SiteMap

_PRI = {Priority.HIGH: 0, Priority.MEDIUM: 1, Priority.LOW: 2}
_CATALOG_INDEX = {cid: i for i, cid in enumerate(CATALOG)}


def default_order(check_ids: Sequence[str]) -> list[str]:
    return sorted(check_ids, key=lambda c: (_PRI[CATALOG[c].priority], _CATALOG_INDEX[c]))


@dataclass(frozen=True)
class PlanView:
    environment: str
    to_run: tuple[str, ...]  # in default order
    titles: tuple[tuple[str, str], ...]  # (check id, title) from our catalog, trusted
    features: tuple[str, ...]  # feature names recon found, trusted (our own vocabulary)
    flows: tuple[str, ...]  # flow kinds, trusted
    site_summary: str  # page titles, endpoints etc.: fenced, untrusted


def site_summary(sm: SiteMap, max_items: int = 60) -> str:
    lines = [f"page {p.url} title={p.title!r} status={p.status}" for p in sm.pages[:max_items]]
    lines += [f"endpoint {e.label()} on {e.host}" for e in sm.endpoints[:max_items]]
    lines += [f"tech {t.name}" for t in sm.tech]
    return fence("\n".join(lines), "recon site map")


def plan_view(environment: str, to_run: Sequence[str], sm: SiteMap) -> PlanView:
    order = default_order(to_run)
    return PlanView(
        environment=environment,
        to_run=tuple(order),
        titles=tuple((c, CATALOG[c].title) for c in order),
        features=tuple(sorted(sm.features)),
        flows=tuple(f.kind for f in sm.flows),
        site_summary=site_summary(sm),
    )


class Advisor(Protocol):
    async def order(self, view: PlanView) -> Sequence[str]: ...


class PriorityAdvisor:
    async def order(self, view: PlanView) -> Sequence[str]:
        return list(view.to_run)


@dataclass(frozen=True)
class AcceptedOrder:
    order: list[str]
    dropped: list[str]  # ids the advisor gave that weren't planned, or repeated
    appended: list[str]  # planned ids the advisor left out


def accept_order(planned: Sequence[str], proposed: Sequence[object]) -> AcceptedOrder:
    """Turn the advisor's answer into a permutation of exactly the planned checks."""
    allowed = set(planned)
    order: list[str] = []
    dropped: list[str] = []
    for item in proposed:
        cid = item if isinstance(item, str) else repr(item)
        if cid in allowed and cid not in order:
            order.append(cid)
        else:
            dropped.append(cid[:40])
    appended = [c for c in default_order(planned) if c not in order]
    return AcceptedOrder(order + appended, dropped, appended)
