"""What a retest found out about each earlier finding (B16)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from seccheck.models.findings import Finding


class RetestStatus(StrEnum):
    FIXED = "fixed"  # the same test ran again, reached the same place and no longer finds it
    STILL_PRESENT = "still_present"
    NOT_RETESTED = "not_retested"  # the test could not give an answer; never to be read as fixed


class RetestItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_run: str  # the run that found it
    finding: Finding  # as it was then
    status: RetestStatus
    reason: str
    now_id: str | None = None  # the same finding in this run


class Retest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    of_run: str
    of_finished_at: datetime
    items: list[RetestItem]
    new_ids: list[str] = Field(default_factory=list)  # findings of this run that the earlier run did not have

    def by_status(self, status: RetestStatus) -> list[RetestItem]:
        return [i for i in self.items if i.status is status]
