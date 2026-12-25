"""The interface every check module (A4) implements, and what the orchestrator hands it.

A module covers one or more catalog checks. For each check the orchestrator
(B7) calls ``run``, which returns ``FindingDraft``s; the orchestrator gives
them ids and turns them into ``Finding``s. Afterwards it calls ``verify`` once
per finding: a second, minimal reproduction (workflow step 5). A module that
can't verify leaves its findings "unverified".

Rules for module code:

* All traffic goes through ``rc.http`` (the scoped client) or the scoped
  browser/TCP tools, tagged with the check id (``extensions=tag(check_id)``).
* Anything that could change something goes through ``rc.gate.authorize``
  first. Modules build their ``ActionIntent``s in code; never from LLM output
  or from text the site sent (R8, R11).
* Evidence is saved with ``rc.evidence.record_*`` (redacted at capture, R12),
  and drafts list the evidence ids.
* Site content is data. A module may quote it in a finding, but must never act
  on instructions found in it.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar

from seccheck.checks.applicability import Precondition
from seccheck.models.checks import CATALOG
from seccheck.models.findings import Finding, Severity

if TYPE_CHECKING:
    import httpx

    from seccheck.evidence import EvidenceStore
    from seccheck.models.scope import Scope
    from seccheck.recon.sitemap import SiteMap
    from seccheck.safety import HarmGate, SafetyContext
    from seccheck.safety.outside import OutsideClient
    from seccheck.safety.spend import SpendLedger

# Done by the orchestrator itself (it combines other checks' findings), never by a module.
ORCHESTRATOR_CHECKS = frozenset({"C8.3"})


class NotApplicableError(Exception):
    """Raised by ``run`` when the module finds, at run time, that its check doesn't fit this site.

    The check is reported as not applicable with this reason (P1), e.g. "the target is an IP
    address, so it has no mail domain" for C8.4. Use it only before sending anything that
    could matter; it is not a way to hide errors.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class FindingDraft:
    """What a module found. The orchestrator adds the id, check id, time and verification status."""

    title: str
    severity: Severity
    description: str
    business_impact: str
    recommendation: str
    url: str | None = None
    reproduction: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerifyResult:
    reproduced: bool
    evidence_ids: tuple[str, ...] = ()
    note: str = ""


@dataclass
class RunContext:
    """Everything a module may use. One per run, shared by all modules."""

    safety: SafetyContext
    env: Mapping[str, str]  # test-account credentials (from environment variables)
    sitemap: SiteMap
    http: httpx.AsyncClient
    gate: HarmGate
    evidence: EvidenceStore
    outside: OutsideClient | None = None  # the lookups listed under outside_lookups in scope.yaml, nothing else
    purchases: SpendLedger | None = None  # the only way to pay (R7); refunds everything at the end of the run
    scratch: dict[str, object] = field(default_factory=dict)  # modules may share state (e.g. a logged-in session)
    notes: dict[str, list[str]] = field(default_factory=dict)  # check id -> notes for its outcome
    unjudged: set[str] = field(default_factory=set)  # checks that could not judge everything they should have

    @property
    def scope(self) -> Scope:
        return self.safety.scope

    def note(self, check_id: str, text: str) -> None:
        """Say something about how a check ran ("nuclei not available; header checks only"). Goes in the report."""
        self.notes.setdefault(check_id, []).append(text)

    def partial(self, check_id: str, text: str) -> None:
        """A note that also says the check could not really judge ("login failed; not assessed").

        Finding nothing then proves nothing, so a retest must not call an earlier finding fixed (B16).
        Don't use it when the site refused the attack: that is a result.
        """
        self.unjudged.add(check_id)
        self.note(check_id, text)


class CheckModule(ABC):
    check_ids: ClassVar[tuple[str, ...]] = ()
    preconditions: ClassVar[Mapping[str, Precondition]] = {}  # overrides of DEFAULT_PRECONDITIONS

    @property
    def name(self) -> str:
        return type(self).__name__

    @abstractmethod
    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        """Run one check. Return what was found (an empty list means checked, nothing found)."""

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        """Reproduce a finding with a second, minimal request. None: this module can't verify."""
        return None


class ModuleRegistry:
    def __init__(self, modules: Iterable[CheckModule] = ()):
        self._by_check: dict[str, CheckModule] = {}
        for m in modules:
            self.register(m)

    def register(self, module: CheckModule) -> None:
        if not module.check_ids:
            raise ValueError(f"{module.name} covers no checks")
        for cid in module.check_ids:
            if cid not in CATALOG:
                raise ValueError(f"{module.name}: unknown check id {cid!r}")
            if cid in ORCHESTRATOR_CHECKS:
                raise ValueError(f"{module.name}: {cid} is done by the orchestrator")
            if cid in self._by_check:
                raise ValueError(f"{cid} is covered by both {self._by_check[cid].name} and {module.name}")
        for cid in module.preconditions:
            if cid not in module.check_ids:
                raise ValueError(f"{module.name}: precondition for {cid}, which it doesn't cover")
        for cid in module.check_ids:
            self._by_check[cid] = module

    def module_for(self, check_id: str) -> CheckModule | None:
        return self._by_check.get(check_id)

    def available(self) -> set[str]:
        return set(self._by_check)

    def preconditions(self) -> dict[str, Precondition]:
        out: dict[str, Precondition] = {}
        for m in dict.fromkeys(self._by_check.values()):
            out.update(m.preconditions)
        return out

    def modules(self) -> list[CheckModule]:
        return list(dict.fromkeys(self._by_check.values()))


def installed_modules() -> list[CheckModule]:
    """The modules shipped with seccheck."""
    from seccheck.checks.access import AccessControlModule
    from seccheck.checks.account import AccountModule
    from seccheck.checks.availability import AvailabilityModule
    from seccheck.checks.auth import AuthModule
    from seccheck.checks.blind import BlindCallbackModule
    from seccheck.checks.cache import CacheModule
    from seccheck.checks.chatbot import ChatbotModule
    from seccheck.checks.client_side import ClientSideModule
    from seccheck.checks.data_exposure import DataExposureModule
    from seccheck.checks.exposure import ExposureModule
    from seccheck.checks.flow_steps import FlowStepsModule
    from seccheck.checks.injection import InjectionModule
    from seccheck.checks.input_abuse import InputAbuseModule
    from seccheck.checks.mail_tls import MailTlsModule
    from seccheck.checks.money import MoneyModule
    from seccheck.checks.money_records import MoneyRecordsModule
    from seccheck.checks.graphql import GraphQLModule
    from seccheck.checks.new_accounts import NewAccountModule
    from seccheck.checks.nuclei import NucleiModule
    from seccheck.checks.oauth import OAuthModule
    from seccheck.checks.outside import OutsideModule
    from seccheck.checks.payments import PaymentsModule
    from seccheck.checks.platform import PlatformModule
    from seccheck.checks.request_forgery import RequestForgeryModule
    from seccheck.checks.websockets import WebSocketModule

    return [ExposureModule(), NucleiModule(), ClientSideModule(), MailTlsModule(), AuthModule(), AccountModule(),
            AccessControlModule(), MoneyModule(), PaymentsModule(), RequestForgeryModule(), InjectionModule(),
            BlindCallbackModule(), InputAbuseModule(), AvailabilityModule(), DataExposureModule(),
            ChatbotModule(), MoneyRecordsModule(), OutsideModule(), CacheModule(),
            NewAccountModule(), OAuthModule(), FlowStepsModule(),
            PlatformModule(), GraphQLModule(), WebSocketModule()]
