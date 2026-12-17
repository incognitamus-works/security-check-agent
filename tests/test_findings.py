from datetime import datetime

import pytest
from pydantic import ValidationError

from seccheck.models import CheckOutcome, Finding, OutcomeStatus, Severity


def test_finding_requires_known_check():
    base = dict(
        id="F1", title="t", severity=Severity.HIGH, description="d", business_impact="b",
        recommendation="r", found_at=datetime(2026, 12, 17),
    )  # fmt: skip
    Finding(check_id="C1.1", **base)
    with pytest.raises(ValidationError):
        Finding(check_id="C2.2", **base)


def test_non_run_outcome_needs_reason():
    CheckOutcome(check_id="C4.1", status=OutcomeStatus.RAN)
    with pytest.raises(ValidationError, match="reason is required"):
        CheckOutcome(check_id="C4.1", status=OutcomeStatus.NOT_APPLICABLE)
    CheckOutcome(check_id="C4.1", status=OutcomeStatus.NOT_APPLICABLE, reason="no checkout flow found")
