"""Capped parallel burst for race-condition tests (C4.4), the one place that races requests.

The global rate limiter (R5) spaces every request evenly, which is exactly what
a race-condition test must defeat: it needs several identical requests to reach
the server at the same time, so a missing lock shows up as the action happening
more than once. Rather than loosen R5, ``fire_burst`` is a narrow, explicit
allowance:

* the whole burst is **one** action at the do-no-harm gate (R8): a single
  ``ActionIntent`` with ``repeat = n`` is authorized, which grants a permit good
  for ``n`` requests to that exact method + URL. No permit, no burst;
* a hard cap (``BURST_MAX``) limits how many go out at once, whatever the caller
  asks for, so a race test can never turn into a flood;
* each request still passes the scope guard, the DNS pin, the permit, the budget
  and the audit log; only the rate limiter's even spacing is skipped
  (``tag(..., burst=True)``), and only for these requests.

The caller decides what a safe burst is (its own test account's data, a
throwaway or invalid token so nothing real is redeemed) and classifies the
intent accordingly; this helper does not weaken that judgement.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

import httpx

from seccheck.safety.errors import OutOfScopeError, UngatedActionError
from seccheck.safety.harm import ActionIntent, Effect
from seccheck.safety.net import tag

BURST_MAX = 5  # never send more than this many requests at once, whatever the caller asks for


async def fire_burst(
    rc: Any,
    check_id: str,
    method: str,
    url: str,
    *,
    bodies: Sequence[Any],
    what: str,
    risk: str,
    effects: frozenset[Effect] = frozenset({Effect.WRITE}),
    own_test_data: bool = True,
    reversible: bool = True,
    headers: dict[str, str] | None = None,
) -> list[httpx.Response | None] | None:
    """Send up to ``BURST_MAX`` identical-URL requests in parallel, as one gated action.

    Returns one response (or None, for a request that failed) per body actually
    sent, or ``None`` if the gate did not permit the burst.
    """
    sent = list(bodies)[:BURST_MAX]
    if not sent:
        return []
    intent = ActionIntent(
        check_id=check_id, method=method, url=url, what=what, risk=risk,
        effects=effects, own_test_data=own_test_data, reversible=reversible, repeat=len(sent),
    )  # fmt: skip
    if not await rc.gate.authorize(intent):
        return None
    hdrs = {"Accept": "application/json", "Content-Type": "application/json", **(headers or {})}

    async def one(body: Any) -> httpx.Response | None:
        try:
            return await rc.http.request(
                method, url, json=body, headers=hdrs, follow_redirects=False, extensions=tag(check_id, burst=True)
            )
        except (OutOfScopeError, UngatedActionError, httpx.HTTPError):
            return None

    return await asyncio.gather(*(one(b) for b in sent))
