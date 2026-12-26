"""What one run produces (``runs/<id>/results.json``): the input of the reporter (A6, B9)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from seccheck.models.checks import CATALOG
from seccheck.models.config_review import ConfigReview
from seccheck.models.findings import CheckOutcome, Finding, OutcomeStatus
from seccheck.models.retest import Retest


class SkippedAction(BaseModel):
    """A doubtful or unsafe action that was not sent (P2), with why."""

    model_config = ConfigDict(extra="forbid")

    check_id: str
    what: str
    request: str
    level: str
    risk_reasons: list[str]
    why_skipped: str
    gate_event_id: int


class ReconSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str
    pages: int
    endpoints: int
    api_endpoints: int
    features: list[str]
    flows: list[str]
    tech: list[str]
    notes: list[str] = Field(default_factory=list)
    logged_in: bool = False  # recon also crawled signed in as a user test account
    login_only_pages: int = 0
    language_note: str = ""  # part of the site is in a language the word lists don't cover


class AuditHeadRef(BaseModel):
    """The audit log's newest event when results.json was written: a copy outside the log, to catch truncation."""

    model_config = ConfigDict(extra="forbid")

    event_id: int
    hash: str


class PurchaseRow(BaseModel):
    """One order the run tried to place (R7.5 reconciliation). Amounts are decimal strings."""

    id: str
    check_id: str
    what: str
    site_ref: str | None = None
    currency: str
    reserved: str
    charged: str | None = None
    refunded: str = "0"
    status: str
    needs_owner: bool = False
    problems: list[str] = Field(default_factory=list)
    note: str = ""


class RunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    target: str
    environment: str
    authorization: str
    started_at: datetime
    finished_at: datetime
    stopped: str | None = None  # kill switch or budget reason, if the run ended early
    recon: ReconSummary
    order: list[str]  # checks in the order they ran
    outcomes: list[CheckOutcome]  # exactly one per catalog check, in catalog order
    findings: list[Finding] = Field(default_factory=list)
    skipped_actions: list[SkippedAction] = Field(default_factory=list)
    purchases: list[PurchaseRow] = Field(default_factory=list)  # every order placed or tried (R7.5)
    config_review: ConfigReview | None = None  # section 7, owner-reported; never mixed with findings
    retest: Retest | None = None  # set by `seccheck retest`: what became of an earlier run's findings
    notes: list[str] = Field(default_factory=list)
    requests_sent: int = 0
    audit_head: AuditHeadRef | None = None

    @model_validator(mode="after")
    def _one_outcome_per_check(self) -> RunResult:
        ids = [o.check_id for o in self.outcomes]
        if ids != list(CATALOG):
            missing = set(CATALOG) - set(ids)
            raise ValueError(f"outcomes must list every catalog check once, in order (missing: {sorted(missing)})")
        known = {f.id for f in self.findings}
        for o in self.outcomes:
            if unknown := set(o.finding_ids) - known:
                raise ValueError(f"{o.check_id} refers to unknown findings {sorted(unknown)}")
        return self

    def by_status(self, status: OutcomeStatus) -> list[CheckOutcome]:
        return [o for o in self.outcomes if o.status is status]

    def outcome(self, check_id: str) -> CheckOutcome:
        return next(o for o in self.outcomes if o.check_id == check_id)

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: str | Path) -> RunResult:
        return cls.model_validate_json(Path(path).read_text(encoding="utf-8"))
