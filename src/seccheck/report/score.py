"""Severity scoring (B16): a 0-10 number that says what to fix first among findings of the same severity.

This is **not** a CVSS score. The check module sets the severity; the score never
changes it, and always stays inside that severity's band (the bands are the ones
CVSS uses). Where in the band depends on four yes/no questions, and the report
shows the answers, so anybody can follow or dispute the number:

* does it hit money, customer data or control of the site directly? (+0.4 of the band)
* can it be used without a customer or staff account? (+0.2)
* was it confirmed by a second request? (+0.2)
* is it part of an attack chain (C8.3)? (+0.2)
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from seccheck.models.findings import Finding, Severity, VerificationStatus

BANDS: dict[Severity, tuple[float, float]] = {
    Severity.CRITICAL: (9.0, 10.0),
    Severity.HIGH: (7.0, 8.9),
    Severity.MEDIUM: (4.0, 6.9),
    Severity.LOW: (0.1, 3.9),
    Severity.INFO: (0.0, 0.0),
}

# What a finding hits, by tag first and by check id otherwise. First match wins.
_IMPACT: tuple[tuple[str, frozenset[str]], ...] = (
    ("control of the site", frozenset({
        "sqli", "default_credentials", "privilege_escalation", "mass_assignment", "admin_takeover",
        "C5.1", "C5.3", "C5.7", "C2.13", "C3.2", "C3.3"})),
    ("money", frozenset({
        "chatbot_money", "client_money_values", "checkout_skip", "refund_abuse", "race_condition", "forged_webhook",
        "C4.0", "C4.1", "C4.2", "C4.3", "C4.4", "C4.5", "C4.6", "C4.7", "C4.11"})),
    ("customer data or accounts", frozenset({
        "idor", "pii_exposure", "chatbot_data_leak", "chatbot_idor", "missing_auth", "account_takeover",
        "credential_stuffing", "bulk_data_theft", "session_theft",
        "C2.1", "C2.4", "C2.5", "C2.11", "C3.1", "C3.4", "C3.6", "C5.5", "C8.1", "C8.2"})),
)  # fmt: skip

# These only work for somebody who is logged in.
_NEEDS_ACCOUNT = frozenset({"C2.11", "C3.1", "C3.2", "C4.2", "C4.3", "C8.1", "C10.5"})


class Score(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: float
    reasons: list[str]  # what moved it up inside the band; empty: the bottom of the band


def score(f: Finding, chained_ids: frozenset[str] | set[str] = frozenset()) -> Score:
    """``chained_ids``: findings that are part of an attack chain."""
    low, high = BANDS[f.severity]
    if low == high:
        return Score(value=low, reasons=[])
    signals = {f.check_id, *f.tags}
    points, reasons = 0.0, []
    if hits := next((name for name, group in _IMPACT if signals & group), None):
        points += 0.4
        reasons.append(f"hits {hits}")
    if f.check_id not in _NEEDS_ACCOUNT and "chatbot_idor" not in f.tags:
        points += 0.2
        reasons.append("needs no account")
    if f.status is VerificationStatus.CONFIRMED:
        points += 0.2
        reasons.append("confirmed")
    if f.id in chained_ids or f.chained_from:
        points += 0.2
        reasons.append("part of an attack chain")
    return Score(value=round(low + (high - low) * points, 1), reasons=reasons)
