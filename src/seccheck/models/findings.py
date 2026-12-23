"""Findings and per-check outcomes: what a run produces and the reporter consumes."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from seccheck.models.checks import CATALOG


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingSource(StrEnum):
    """Keeps probed results apart from what the owner told us (PLAN.md section 7)."""

    PROBED = "probed"
    OWNER_REPORTED = "owner_reported"
    VERIFIED_VIA_ACCESS = "verified_via_access"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"  # seen once, not yet reproduced
    CONFIRMED = "confirmed"  # reproduced by a second minimal request (workflow step 5)
    NOT_REPRODUCED = "not_reproduced"  # likely false positive


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    check_id: str
    title: str
    severity: Severity
    source: FindingSource = FindingSource.PROBED
    status: VerificationStatus = VerificationStatus.UNVERIFIED
    url: str | None = None
    description: str
    business_impact: str
    reproduction: list[str] = Field(default_factory=list)
    recommendation: str
    evidence_ids: list[str] = Field(default_factory=list)
    chained_from: list[str] = Field(default_factory=list, description="Finding IDs combined into this one (C8.3).")
    tags: list[str] = Field(
        default_factory=list, description="Short signals for chaining, e.g. 'user_enumeration' (C8.3 rules match these and check ids)."
    )
    verification_note: str | None = None
    found_at: datetime

    @field_validator("check_id")
    @classmethod
    def _known_check(cls, v: str) -> str:
        if v not in CATALOG:
            raise ValueError(f"unknown check id {v!r}")
        return v


class OutcomeStatus(StrEnum):
    RAN = "ran"
    NOT_APPLICABLE = "not_applicable"  # R9: preconditions not met
    DISABLED = "disabled"  # turned off in scope.yaml
    BLOCKED_BY_TIER = "blocked_by_tier"  # R2: not allowed in this environment
    SKIPPED = "skipped"  # P2/R8: doubtful action declined or unanswered
    ERROR = "error"


class CheckOutcome(BaseModel):
    """One row per catalog check, so a short report says *why* something didn't run (P1)."""

    model_config = ConfigDict(extra="forbid")

    check_id: str
    status: OutcomeStatus
    reason: str | None = None
    finding_ids: list[str] = Field(default_factory=list)
    incomplete: bool = False  # it ran but could not judge everything (the reason says what), so no finding proves little

    @field_validator("check_id")
    @classmethod
    def _known_check(cls, v: str) -> str:
        if v not in CATALOG:
            raise ValueError(f"unknown check id {v!r}")
        return v

    @model_validator(mode="after")
    def _reason_required(self) -> CheckOutcome:
        if self.status != OutcomeStatus.RAN and not (self.reason and self.reason.strip()):
            raise ValueError(f"a reason is required when status is {self.status.value}")
        return self
