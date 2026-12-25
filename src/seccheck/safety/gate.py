"""Do-no-harm gate (R8, enforces P2).

Every action that could change something goes through ``HarmGate.authorize``
before it is sent:

* **safe** -> a permit is issued and the module sends the request.
* **doubtful** -> depends on ``on_doubtful`` in scope.yaml:
    - ``ask``: the expert is shown what the agent wants to do and the risk, and
      decides. Allowed -> permit. Declined, or no answer in time -> skipped.
    - ``pre_approved``: allowed only if the check is in ``pre_approved_checks``
      (the expert's approval, given in advance in the scope file); otherwise skipped.
    - ``skip``: skipped.
* **unsafe** -> never sent, never asked about. Skipped.

Every classification, approval, refusal and skip is written to the audit log
(R6). A request's own audit row points at the gate row that let it through, so
the expert's approval sits next to the action it approved.

The approver is given to the gate by the CLI, not by the orchestrator, and the
intent has no "approved" field, so the LLM cannot approve its own actions. The
network layer refuses any state-changing request without a permit, so skipping
the gate doesn't work either.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

import typer

from seccheck.models.checks import CATALOG
from seccheck.models.findings import CheckOutcome, OutcomeStatus
from seccheck.safety.audit import redact_url
from seccheck.safety.context import SafetyContext
from seccheck.safety.harm import ActionIntent, Classification, Harm, classify
from seccheck.safety.permits import needs_permit


@dataclass(frozen=True)
class ApprovalRequest:
    run_id: str
    intent: ActionIntent
    classification: Classification
    environment: str
    target: str  # redacted URL
    gate_event_id: int = 0  # the audit event of this one question


@dataclass(frozen=True)
class ApprovalAnswer:
    approved: bool
    by: str  # who decided, for the audit log
    note: str = ""


class Approver(Protocol):
    async def ask(self, request: ApprovalRequest) -> ApprovalAnswer | None:
        """Return the expert's answer, or None if nobody answered."""
        ...


class NoApprover:
    """Unattended run: nobody to ask, so every doubtful action goes unanswered (and is skipped)."""

    async def ask(self, request: ApprovalRequest) -> ApprovalAnswer | None:
        return None


class CallbackApprover:
    """Wraps a function; used by tests."""

    def __init__(self, fn: Callable[[ApprovalRequest], Awaitable[ApprovalAnswer | None] | ApprovalAnswer | None]):
        self._fn = fn
        self.asked: list[ApprovalRequest] = []

    async def ask(self, request: ApprovalRequest) -> ApprovalAnswer | None:
        self.asked.append(request)
        result = self._fn(request)
        if asyncio.iscoroutine(result):
            result = await result
        return result  # type: ignore[return-value]


def format_request(req: ApprovalRequest) -> str:
    i, c = req.intent, req.classification
    meta = CATALOG[i.check_id]
    lines = [
        f"The agent wants to do something that may not be safe ({req.environment}).",
        f"  Check:   {i.check_id} {meta.title}",
        f"  Action:  {i.what}",
        f"  Request: {i.method} {req.target}" + (f"  (x{i.repeat})" if i.repeat > 1 else ""),
        f"  Effects: {', '.join(sorted(e.value for e in c.effects))}",
    ]
    if i.risk:
        lines.append(f"  Risk:    {i.risk}")
    lines.append("  Why it's flagged:")
    lines += [f"    - {r}" for r in c.reasons]
    return "\n".join(lines)


class ConsoleApprover:
    """Asks the operator in the terminal. No answer within ``timeout_s`` counts as no.

    The line is read in a daemon thread, because reading the terminal can't be cancelled: a question that ran out
    of time must not keep the program from ending. A line typed between two questions answers neither of them.
    """

    def __init__(self, operator: str = "operator (console)", timeout_s: float = 300.0):
        self._operator = operator
        self._timeout = timeout_s
        self._reading: list[str | None] | None = None  # filled by the reader thread when a line came in

    def _start_reading(self) -> list[str | None]:
        if self._reading is not None and not self._reading:
            return self._reading  # still waiting for the line of a question that ran out of time
        box: list[str | None] = []

        def read() -> None:
            try:
                box.append(input())
            except (EOFError, OSError, ValueError, RuntimeError):  # no terminal, or it was closed
                box.append(None)

        self._reading = box
        threading.Thread(target=read, name="approval-prompt", daemon=True).start()
        return box

    async def ask(self, request: ApprovalRequest) -> ApprovalAnswer | None:
        typer.secho("\n" + format_request(request), fg=typer.colors.YELLOW)
        typer.echo(f"Allow this action? Type 'yes' to allow, anything else declines ({self._timeout:g}s): ", nl=False)
        box = self._start_reading()
        try:
            async with asyncio.timeout(self._timeout):
                while not box:
                    await asyncio.sleep(0.05)
        except TimeoutError:
            pass
        reply = box[0] if box else None
        if reply is None:
            typer.echo("\nNo answer: the action is skipped.")
            return None
        approved = reply.strip().lower() in ("yes", "y")
        return ApprovalAnswer(approved, self._operator, note=reply.strip()[:200])


@dataclass(frozen=True)
class SkipRecord:
    """One voided action, for the report: what, why it was risky, and why it didn't happen."""

    check_id: str
    what: str
    request: str
    level: Harm
    risk_reasons: tuple[str, ...]
    why_skipped: str
    gate_event_id: int
    at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def as_reason(self) -> str:
        return (
            f"Skipped: {self.what} ({self.request}). Risk: {'; '.join(self.risk_reasons)}. "
            f"{self.why_skipped}"
        )


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    level: Harm
    reasons: tuple[str, ...]
    gate_event_id: int
    approved_by: str | None = None
    skip: SkipRecord | None = None

    def __bool__(self) -> bool:
        return self.allowed


class HarmGate:
    def __init__(self, ctx: SafetyContext, approver: Approver | None = None, *, now: Callable[[], datetime] | None = None):
        self._ctx = ctx
        self._approver = approver or NoApprover()
        self._now = now
        self._ask_lock = asyncio.Lock()  # one question on screen at a time
        self.skips: list[SkipRecord] = []
        self.allowed: list[str] = []  # check id of every allowed action, so a partly skipped check isn't reported as skipped

    @property
    def mode(self) -> str:
        return self._ctx.scope.on_doubtful

    async def authorize(self, intent: ActionIntent) -> GateDecision:
        ctx = self._ctx
        target = redact_url(intent.url) if intent.method != "TCP" else intent.url
        c = classify(intent, ctx.scope, self._now() if self._now else None)
        where = dict(tool="gate", check_id=intent.check_id, method=intent.method, target=target)
        gate_id = ctx.audit.event(
            ctx.run_id, "gate", **where,
            detail={
                "level": c.level.label, "reasons": c.reasons, "what": intent.what, "risk": intent.risk,
                "effects": sorted(e.value for e in c.effects), "own_test_data": intent.own_test_data,
                "reversible": intent.reversible, "repeat": intent.repeat, "on_doubtful": self.mode,
            },
        )  # fmt: skip

        if c.level is Harm.SAFE:
            return self._allow(intent, c, gate_id, by=None)
        if c.level is Harm.UNSAFE:
            return self._skip(intent, c, gate_id, target, "refused_unsafe",
                              "Unsafe actions are never sent, and are not offered for approval.")  # fmt: skip

        # Doubtful.
        if self.mode == "skip":
            return self._skip(intent, c, gate_id, target, "skipped_doubtful",
                              "Doubtful actions are set to be skipped (on_doubtful: skip).")  # fmt: skip
        if self.mode == "pre_approved":
            if intent.check_id in ctx.scope.pre_approved_checks:
                by = f"pre_approved_checks in scope.yaml ({ctx.scope.authorization.reference})"
                ctx.audit.event(ctx.run_id, "approval_granted", **where, ref_id=gate_id, detail={"by": by})
                return self._allow(intent, c, gate_id, by=by)
            return self._skip(intent, c, gate_id, target, "skipped_doubtful",
                              f"{intent.check_id} is not in pre_approved_checks and the run is unattended.")  # fmt: skip

        req = ApprovalRequest(ctx.run_id, intent, c, ctx.scope.environment.value, target, gate_id)
        ctx.audit.event(ctx.run_id, "approval_requested", **where, ref_id=gate_id)
        stopped_before = ctx.kill.stopped
        async with self._ask_lock:
            try:
                answer = await self._ask(req, stopped_before=stopped_before)
            except Exception as e:  # noqa: BLE001  a broken prompt is a "no", never a "yes"
                ctx.audit.event(ctx.run_id, "error", **where, ref_id=gate_id, detail=f"approver failed: {e}")
                answer = None
        if answer is None:
            ctx.audit.event(ctx.run_id, "approval_unanswered", **where, ref_id=gate_id)
            stopped = " The run was stopped." if ctx.kill.stopped and not stopped_before else ""
            return self._skip(intent, c, gate_id, target, "skipped_doubtful",
                              "Approval was requested but not obtained (no answer)." + stopped)  # fmt: skip
        detail = {"by": answer.by, "note": answer.note}
        if not answer.approved:
            ctx.audit.event(ctx.run_id, "approval_declined", **where, ref_id=gate_id, detail=detail)
            return self._skip(intent, c, gate_id, target, "skipped_doubtful",
                              f"Approval was declined by {answer.by}.")  # fmt: skip
        ctx.audit.event(ctx.run_id, "approval_granted", **where, ref_id=gate_id, detail=detail)
        return self._allow(intent, c, gate_id, by=answer.by)

    async def _ask(self, req: ApprovalRequest, *, stopped_before: bool) -> ApprovalAnswer | None:
        """The expert's answer. Stopping the run (Ctrl+C, stop file) withdraws the question.

        A question asked after the stop is about cleaning up, so it stays open.
        """
        if stopped_before:
            return await self._approver.ask(req)
        if self._ctx.kill.stopped:  # stopped while waiting for another question
            return None
        asking = asyncio.ensure_future(self._approver.ask(req))
        try:
            while not asking.done():
                await asyncio.wait({asking}, timeout=0.2)
                if not asking.done() and self._ctx.kill.stopped:
                    return None
            return asking.result()
        finally:
            if not asking.done():
                asking.cancel()
                await asyncio.gather(asking, return_exceptions=True)

    # -- outcomes --------------------------------------------------------------

    def _allow(self, intent: ActionIntent, c: Classification, gate_id: int, by: str | None) -> GateDecision:
        self.allowed.append(intent.check_id)
        if intent.method == "TCP" or needs_permit(intent.method, intent.url):
            self._ctx.permits.grant(
                intent.method, intent.url, check_id=intent.check_id, gate_event_id=gate_id, uses=intent.repeat
            )
        return GateDecision(True, c.level, tuple(c.reasons), gate_id, approved_by=by)

    def _skip(
        self, intent: ActionIntent, c: Classification, gate_id: int, target: str, kind: str, why: str
    ) -> GateDecision:
        rec = SkipRecord(
            check_id=intent.check_id, what=intent.what, request=f"{intent.method} {target}",
            level=c.level, risk_reasons=tuple(c.reasons) + ((intent.risk,) if intent.risk else ()),
            why_skipped=why, gate_event_id=gate_id,
        )  # fmt: skip
        self.skips.append(rec)
        self._ctx.audit.event(
            self._ctx.run_id, kind, tool="gate", check_id=intent.check_id, method=intent.method,
            target=target, ref_id=gate_id, detail={"what": intent.what, "why": why, "reasons": c.reasons},
        )  # fmt: skip
        return GateDecision(False, c.level, tuple(c.reasons), gate_id, skip=rec)

    # -- reporting -------------------------------------------------------------

    def skips_for(self, check_id: str) -> list[SkipRecord]:
        return [s for s in self.skips if s.check_id == check_id]

    def skipped_outcome(self, check_id: str) -> CheckOutcome | None:
        """A SKIPPED outcome for a check none of whose gated actions were allowed, with every reason."""
        recs = self.skips_for(check_id)
        if not recs:
            return None
        return CheckOutcome(check_id=check_id, status=OutcomeStatus.SKIPPED, reason=" | ".join(r.as_reason() for r in recs))
