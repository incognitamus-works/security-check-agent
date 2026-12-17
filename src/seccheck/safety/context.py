"""SafetyContext: one per run, shared by every tool that touches the network."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from seccheck.models.scope import Scope
from seccheck.safety.audit import AuditLog
from seccheck.safety.dns import AddressPinner, Resolver
from seccheck.safety.guard import ScopeGuard
from seccheck.safety.limits import Budget, Clock, KillSwitch, RateLimiter, Sleep
from seccheck.safety.permits import PermitBook


def new_run_id() -> str:
    return f"{datetime.now(UTC):%Y%m%d-%H%M%S}-{uuid4().hex[:6]}"


@dataclass
class SafetyContext:
    scope: Scope
    run_id: str
    run_dir: Path
    guard: ScopeGuard
    limiter: RateLimiter
    budget: Budget
    kill: KillSwitch
    audit: AuditLog
    pinner: AddressPinner
    permits: PermitBook

    @classmethod
    def create(
        cls,
        scope: Scope,
        runs_dir: str | Path = "runs",
        *,
        run_id: str | None = None,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
        resolver: Resolver | None = None,
    ) -> SafetyContext:
        run_id = run_id or new_run_id()
        run_dir = Path(runs_dir) / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        audit = AuditLog(run_dir / "audit.sqlite")
        audit.start_run(run_id, scope)
        return cls(
            scope=scope,
            run_id=run_id,
            run_dir=run_dir,
            guard=ScopeGuard(scope),
            limiter=RateLimiter(scope.limits.rps, clock=clock, sleep=sleep),
            budget=Budget(scope.limits, clock=clock),
            kill=KillSwitch(stop_file=run_dir / "STOP"),
            audit=audit,
            pinner=AddressPinner(scope, resolver),
            permits=PermitBook(clock=clock),
        )

    @property
    def user_agent(self) -> str:
        # Lets the owner pick the agent's traffic out of their own logs.
        return f"SecurityCheck-agent (authorized test; run {self.run_id})"

    def close(self) -> None:
        self.audit.event(self.run_id, "run_end", detail={"requests": self.budget.used, "stopped": self.kill.reason})
        self.audit.close()
