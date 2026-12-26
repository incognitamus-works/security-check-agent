"""The orchestrator loop (A1), build step B7.

    recon (or a saved site map) -> plan (R9) -> order (advisor, R11) -> run each check
    -> verify each finding -> chain findings (C8.3) -> results.json

Every catalog check ends with exactly one outcome, so the report can say for
each one why it did or didn't run (P1):

* the planner's: disabled, blocked by tier, not applicable (with the reason);
* ran: the module finished, with or without findings. If some of its gated
  actions were skipped, the reason lists them;
* skipped: every gated action the check wanted was declined, unanswered or
  unsafe, and it found nothing (P2), with the gate's reasons;
* not applicable: the module found at run time that the check doesn't fit
  (``NotApplicableError``, e.g. no mail domain for C8.4);
* error: the module failed, timed out, broke the module contract, or the run
  was stopped (kill switch, budget) before or while it ran.

A failing module doesn't stop the run. The kill switch and the budget do: the
check that hit them and every later one are marked error ("run stopped"), but
verification and chaining of what was already found still happen, without
network where they need none.

The loop is code, not a model. What it takes from the advisor is only an order
of already-planned checks (``seccheck.orchestrator.advisor``).
"""

from __future__ import annotations

import asyncio
from collections.abc import Collection, Mapping
from datetime import UTC, datetime

import httpx

from seccheck.checks.applicability import NOT_IN_RETEST, CheckPlan, plan_checks
from seccheck.checks.base import (
    ORCHESTRATOR_CHECKS,
    CheckModule,
    FindingDraft,
    ModuleRegistry,
    NotApplicableError,
    RunContext,
)
from seccheck.evidence import EvidenceStore, Redactor
from seccheck.models.checks import CATALOG
from seccheck.models.config_review import ConfigReview, build_review
from seccheck.models.findings import CheckOutcome, Finding, OutcomeStatus, VerificationStatus
from seccheck.language import coverage_note
from seccheck.models.run import AuditHeadRef, PurchaseRow, ReconSummary, RunResult, SkippedAction
from seccheck.orchestrator.advisor import Advisor, PriorityAdvisor, accept_order, default_order, plan_view
from seccheck.orchestrator.chains import RULES, ChainRule, find_chains
from seccheck.recon import run_recon
from seccheck.recon.sitemap import SiteMap
from seccheck.safety import HarmGate, SafetyContext, make_http_client
from seccheck.safety.outside import OutsideClient
from seccheck.safety.errors import BudgetExceededError, RunStoppedError
from seccheck.safety.spend import SpendCapError, SpendLedger
from seccheck.safety.gate import Approver

TOOL = "orchestrator"
_STOP_ERRORS = (RunStoppedError, BudgetExceededError, SpendCapError)


class SiteMapMismatchError(ValueError):
    pass


class Orchestrator:
    def __init__(
        self,
        ctx: SafetyContext,
        *,
        registry: ModuleRegistry | None = None,
        env: Mapping[str, str] | None = None,
        approver: Approver | None = None,
        advisor: Advisor | None = None,
        check_timeout_s: float = 900.0,
        advisor_timeout_s: float = 60.0,
        chain_rules: tuple[ChainRule, ...] = RULES,
        transport: httpx.AsyncBaseTransport | None = None,
        config_review: ConfigReview | None = None,
        only: Collection[str] | None = None,
    ):
        self.ctx = ctx
        self.registry = registry or ModuleRegistry()
        self.env = dict(env or {})
        self.gate = HarmGate(ctx, approver)
        self.advisor = advisor or PriorityAdvisor()
        self.check_timeout_s = check_timeout_s
        self.advisor_timeout_s = advisor_timeout_s
        self.chain_rules = chain_rules
        self._transport = transport  # tests only: a mock behind the guarded transport
        self.config_review = config_review or build_review(ctx.scope.config_review)
        self.only = None if only is None else frozenset(only)  # a retest runs just these checks
        self._findings: list[Finding] = []
        self._outcomes: dict[str, CheckOutcome] = {}
        self._notes: list[str] = []
        self._stopped: str | None = None
        self.ledger: SpendLedger | None = None  # made per run in run()

    # -- public -------------------------------------------------------------------------

    async def run(self, sitemap: SiteMap | None = None, **recon_kw: object) -> RunResult:
        ctx = self.ctx
        started = datetime.now(UTC)
        ctx.audit.event(ctx.run_id, "orchestrator_start", tool=TOOL,
                        detail={"modules": [m.name for m in self.registry.modules()]})  # fmt: skip

        sm = await self._site_map(sitemap, recon_kw)
        plan = self._plan(sm)
        order = await self._order(plan, sm)

        evidence = EvidenceStore.for_run(ctx, self.env)
        self.ledger = SpendLedger(ctx, self.gate)
        outside = OutsideClient(ctx, self._transport)
        try:
            async with make_http_client(ctx, inner=self._transport, tool="checks") as client:
                rc = RunContext(ctx, self.env, sm, client, self.gate, evidence, purchases=self.ledger,
                                outside=outside)  # fmt: skip
                try:
                    for cid in order:
                        await self._run_check(cid, rc)
                    await self._verify_all(rc)
                finally:
                    # R7.5/R7.6: refund every placed order, also after a stop, a cap or an error.
                    await self.ledger.refund_all()
        finally:
            await outside.aclose()
            evidence.close()
        if "C8.3" in plan.to_run:
            self._chain()

        result = self._result(sm, plan, order, started)
        result.save(ctx.run_dir / "results.json")
        ctx.audit.event(ctx.run_id, "orchestrator_end", tool=TOOL, detail={
            "findings": len(result.findings), "stopped": result.stopped,
            "outcomes": {s.value: len(result.by_status(s)) for s in OutcomeStatus},
        })  # fmt: skip
        return result

    # -- steps ----------------------------------------------------------------------------

    async def _site_map(self, sitemap: SiteMap | None, recon_kw: dict[str, object]) -> SiteMap:
        ctx = self.ctx
        if sitemap is None:
            return await run_recon(ctx, env=self.env, gate=self.gate, **recon_kw)
        expected = Redactor().url(ctx.scope.target)
        if sitemap.target.rstrip("/") != expected.rstrip("/"):
            raise SiteMapMismatchError(f"site map is for {sitemap.target}, but the scope's target is {expected}")
        sm = sitemap.model_copy(deep=True)
        sm.notes.append(f"site map reused from recon run {sitemap.run_id}")
        sm.save(ctx.run_dir / "sitemap.json")
        ctx.audit.event(ctx.run_id, "sitemap_reused", tool=TOOL, detail={"from_run": sitemap.run_id})
        return sm

    def _plan(self, sm: SiteMap) -> CheckPlan:
        ctx = self.ctx
        available = self.registry.available() | ORCHESTRATOR_CHECKS
        plan = plan_checks(ctx.scope, sm.facts(), available=available,
                           preconditions=self.registry.preconditions(), env=self.env)  # fmt: skip
        if self.only is not None:
            for cid in [c for c in plan.to_run if c not in self.only]:
                plan.to_run.remove(cid)
                plan.outcomes[cid] = CheckOutcome(check_id=cid, status=OutcomeStatus.DISABLED, reason=NOT_IN_RETEST)
        self._outcomes.update(plan.outcomes)
        ctx.audit.event(ctx.run_id, "plan", tool=TOOL, detail={
            "to_run": plan.to_run, **{s.value: len(plan.by_status(s)) for s in OutcomeStatus if s is not OutcomeStatus.RAN},
            "not_run": {cid: {"status": o.status.value, "reason": o.reason} for cid, o in plan.outcomes.items()},
        })  # fmt: skip
        return plan

    async def _order(self, plan: CheckPlan, sm: SiteMap) -> list[str]:
        ctx = self.ctx
        planned = [c for c in plan.to_run if c not in ORCHESTRATOR_CHECKS]
        if not planned:
            return []
        view = plan_view(ctx.scope.environment.value, planned, sm)
        try:
            proposed = await asyncio.wait_for(self.advisor.order(view), self.advisor_timeout_s)
            if isinstance(proposed, (str, bytes)) or not hasattr(proposed, "__iter__"):
                raise TypeError(f"advisor returned {type(proposed).__name__}, not a list of check ids")
            accepted = accept_order(planned, list(proposed))
        except Exception as e:  # noqa: BLE001  a broken advisor never stops the run
            note = f"advisor failed ({type(e).__name__}); default order used"
            self._notes.append(note)
            ctx.audit.event(ctx.run_id, "advisor_failed", tool=TOOL, detail=note)
            return default_order(planned)
        ctx.audit.event(ctx.run_id, "advisor", tool=TOOL, detail={
            "order": accepted.order, "dropped": accepted.dropped, "appended": accepted.appended,
        })  # fmt: skip
        if accepted.dropped:
            self._notes.append(f"advisor named checks outside the plan, ignored: {', '.join(accepted.dropped)}")
        return accepted.order

    async def _run_check(self, cid: str, rc: RunContext) -> None:
        ctx = self.ctx
        module = self.registry.module_for(cid)
        assert module is not None  # the plan only lists available checks
        if self._stopped is None and ctx.kill.stopped:
            self._stopped = ctx.kill.reason or "run stopped"
        if self._stopped is not None:
            self._outcome(cid, OutcomeStatus.ERROR, f"not run: the run was stopped ({self._stopped})")
            return

        ctx.audit.event(ctx.run_id, "check_start", tool=TOOL, check_id=cid, detail={"module": module.name})
        allowed_before = len(self.gate.allowed)
        skips_before = len(self.gate.skips)
        try:
            drafts = await asyncio.wait_for(module.run(cid, rc), self.check_timeout_s)
            base = len(self._findings)
            findings = [self._finding(cid, d, f"F{base + i}") for i, d in enumerate(self._drafts(module, drafts), 1)]
        except _STOP_ERRORS as e:
            self._stopped = self._redact(str(e))
            self._outcome(cid, OutcomeStatus.ERROR, f"stopped while running: {self._stopped}")
            return
        except NotApplicableError as e:
            self._outcome(cid, OutcomeStatus.NOT_APPLICABLE, self._redact(e.reason) or "not applicable to this site")
            return
        except TimeoutError:
            self._outcome(cid, OutcomeStatus.ERROR, f"{module.name} did not finish within {self.check_timeout_s:g}s")
            return
        except Exception as e:  # noqa: BLE001  one broken module must not end the run
            self._outcome(cid, OutcomeStatus.ERROR, f"{module.name} failed: {type(e).__name__}: {self._redact(str(e))}")
            return

        self._findings += findings
        ids = [f.id for f in findings]
        skips = [s for s in self.gate.skips[skips_before:] if s.check_id == cid]
        allowed = [c for c in self.gate.allowed[allowed_before:] if c == cid]
        notes = "; ".join(self._redact(n) for n in rc.notes.get(cid, []))
        if skips and not allowed and not findings:
            reason = " | ".join(s.as_reason() for s in skips)
            self._outcome(cid, OutcomeStatus.SKIPPED, reason + (f" | {notes}" if notes else ""), None, cid in rc.unjudged)
        elif skips:
            reason = f"ran, but {len(skips)} action(s) were not sent: " + " | ".join(s.as_reason() for s in skips)
            self._outcome(cid, OutcomeStatus.RAN, reason + (f" | {notes}" if notes else ""), ids, cid in rc.unjudged)
        else:
            self._outcome(cid, OutcomeStatus.RAN, notes or None, ids, cid in rc.unjudged)

    def _drafts(self, module: CheckModule, drafts: object) -> list[FindingDraft]:
        if not isinstance(drafts, list) or not all(isinstance(d, FindingDraft) for d in drafts):
            raise TypeError(f"{module.name}.run must return a list of FindingDraft")
        return drafts

    def _finding(self, cid: str, d: FindingDraft, fid: str) -> Finding:
        return Finding(
            id=fid,
            check_id=cid, title=d.title, severity=d.severity, url=d.url, description=d.description,
            business_impact=d.business_impact, reproduction=list(d.reproduction), recommendation=d.recommendation,
            evidence_ids=list(d.evidence_ids), tags=list(d.tags), found_at=datetime.now(UTC),
        )  # fmt: skip

    async def _verify_all(self, rc: RunContext) -> None:
        ctx = self.ctx
        for i, f in enumerate(self._findings):
            module = self.registry.module_for(f.check_id)
            if module is None:
                continue
            if self._stopped is None and ctx.kill.stopped:
                self._stopped = ctx.kill.reason or "run stopped"
            if self._stopped is not None:
                self._findings[i] = f.model_copy(update={"verification_note": "not verified: the run was stopped"})
                continue
            try:
                res = await asyncio.wait_for(module.verify(f.check_id, f, rc), self.check_timeout_s)
            except _STOP_ERRORS as e:
                self._stopped = self._redact(str(e))
                self._findings[i] = f.model_copy(update={"verification_note": "not verified: the run was stopped"})
                continue
            except Exception as e:  # noqa: BLE001
                note = f"verification failed: {type(e).__name__}: {self._redact(str(e))}"
                self._findings[i] = f.model_copy(update={"verification_note": note})
                ctx.audit.event(ctx.run_id, "verify", tool=TOOL, check_id=f.check_id, detail={"finding": f.id, "error": note})
                continue
            if res is None:
                self._findings[i] = f.model_copy(update={"verification_note": f"{module.name} has no verification step"})
                continue
            status = VerificationStatus.CONFIRMED if res.reproduced else VerificationStatus.NOT_REPRODUCED
            self._findings[i] = f.model_copy(update={
                "status": status,
                "evidence_ids": [*f.evidence_ids, *(e for e in res.evidence_ids if e not in f.evidence_ids)],
                "verification_note": self._redact(res.note) if res.note else None,
            })  # fmt: skip
            ctx.audit.event(ctx.run_id, "verify", tool=TOOL, check_id=f.check_id,
                            detail={"finding": f.id, "status": status.value})  # fmt: skip

    def _chain(self) -> None:
        ctx = self.ctx
        ids = []
        for m in find_chains(self._findings, self.chain_rules):
            r = m.rule
            parts = ", ".join(f"{p.id} ({p.check_id} {p.title})" for p in m.parts)
            f = Finding(
                id=f"F{len(self._findings) + 1}", check_id="C8.3", title=r.title, severity=r.severity,
                status=VerificationStatus.CONFIRMED if m.confirmed else VerificationStatus.UNVERIFIED,
                description=f"{r.description} Combines: {parts}.", business_impact=r.business_impact,
                recommendation=r.recommendation, reproduction=[f"Reproduce {p.id}, then use it as the next step." for p in m.parts],
                evidence_ids=list(dict.fromkeys(e for p in m.parts for e in p.evidence_ids)),
                chained_from=[p.id for p in m.parts], tags=[r.id], found_at=datetime.now(UTC),
                verification_note=None if m.confirmed else "chain of findings not all confirmed",
            )  # fmt: skip
            self._findings.append(f)
            ids.append(f.id)
            ctx.audit.event(ctx.run_id, "chain", tool=TOOL, check_id="C8.3",
                            detail={"rule": r.id, "finding": f.id, "from": f.chained_from})  # fmt: skip
        self._outcome("C8.3", OutcomeStatus.RAN, None, ids)

    # -- results --------------------------------------------------------------------------

    def _outcome(self, cid: str, status: OutcomeStatus, reason: str | None, finding_ids: list[str] | None = None,
                 incomplete: bool = False) -> None:  # fmt: skip
        self._outcomes[cid] = CheckOutcome(check_id=cid, status=status, reason=reason, finding_ids=finding_ids or [],
                                           incomplete=incomplete)  # fmt: skip
        self.ctx.audit.event(self.ctx.run_id, "check_end", tool=TOOL, check_id=cid,
                             detail={"status": status.value, "reason": reason, "findings": finding_ids or [],
                                     "incomplete": incomplete})  # fmt: skip

    def _redact(self, text: str) -> str:
        return Redactor.for_scope(self.ctx.scope, self.env).text(text)[:500]

    def _result(self, sm: SiteMap, plan: CheckPlan, order: list[str], started: datetime) -> RunResult:
        ctx = self.ctx
        if self._stopped is None and ctx.kill.stopped:
            self._stopped = ctx.kill.reason
        for cid in CATALOG:  # a planned check that never got an outcome is a bug; say so rather than hide it
            if cid not in self._outcomes:
                self._outcomes[cid] = CheckOutcome(check_id=cid, status=OutcomeStatus.ERROR,
                                                   reason="no outcome recorded (orchestrator bug)")  # fmt: skip
        skips = [
            SkippedAction(check_id=s.check_id, what=s.what, request=s.request, level=s.level.label,
                          risk_reasons=list(s.risk_reasons), why_skipped=s.why_skipped, gate_event_id=s.gate_event_id)
            for s in self.gate.skips
        ]  # fmt: skip
        ran = [c for c in order if self._outcomes[c].status in (OutcomeStatus.RAN, OutcomeStatus.SKIPPED)]
        head = ctx.audit.head(ctx.run_id)
        return RunResult(
            run_id=ctx.run_id, target=sm.target, environment=ctx.scope.environment.value,
            authorization=f"{ctx.scope.authorization.owner}: {ctx.scope.authorization.reference}",
            started_at=started, finished_at=datetime.now(UTC), stopped=self._stopped,
            recon=ReconSummary(
                mode=sm.mode, pages=len(sm.pages), endpoints=len(sm.endpoints), api_endpoints=len(sm.api_endpoints()),
                features=sorted(sm.features), flows=[f.kind for f in sm.flows], tech=[t.name for t in sm.tech],
                notes=list(sm.notes), logged_in=sm.logged_in, login_only_pages=len(sm.login_only_pages()),
                language_note=coverage_note(sm.languages) or "",
            ),
            order=ran + (["C8.3"] if "C8.3" in plan.to_run else []),
            outcomes=[self._outcomes[c] for c in CATALOG],
            findings=self._findings, skipped_actions=skips, notes=self._notes, requests_sent=ctx.budget.used,
            purchases=[PurchaseRow(**r) for r in self.ledger.rows()] if self.ledger else [],
            config_review=self.config_review,
            audit_head=AuditHeadRef(event_id=head.event_id, hash=head.hash) if head else None,
        )  # fmt: skip


async def run_orchestrator(ctx: SafetyContext, sitemap: SiteMap | None = None, **kw: object) -> RunResult:
    """Run the whole loop for this context's run; ``kw`` goes to ``Orchestrator`` or, if unknown there, to recon."""
    own = {"registry", "env", "approver", "advisor", "check_timeout_s", "advisor_timeout_s", "chain_rules", "transport",
           "config_review", "only"}  # fmt: skip
    orch = Orchestrator(ctx, **{k: v for k, v in kw.items() if k in own})  # type: ignore[arg-type]
    recon_kw = {k: v for k, v in kw.items() if k not in own}
    if "transport" in kw and sitemap is None:
        recon_kw["transport"] = kw["transport"]
    return await orch.run(sitemap, **recon_kw)
