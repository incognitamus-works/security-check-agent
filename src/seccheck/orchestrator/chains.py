"""Chained findings (C8.3): weaknesses that are worse together than apart.

A ``ChainRule`` lists groups of signals; it fires when every group is matched
by a different finding. A finding's signals are its check id plus its tags
(``Finding.tags``, e.g. ``user_enumeration``), so a rule can name either.
Findings that didn't reproduce are never chained. A chain counts as confirmed
only if every finding in it was confirmed.

Rules are tried in order. A rule whose findings are all already part of an
earlier chain is not reported again, so list the bigger chain first.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from itertools import product

from seccheck.models.findings import Finding, Severity, VerificationStatus


@dataclass(frozen=True)
class ChainRule:
    id: str
    title: str
    severity: Severity
    requires: tuple[frozenset[str], ...]  # each group: any one of these signals
    description: str
    business_impact: str
    recommendation: str


def _g(*signals: str) -> frozenset[str]:
    return frozenset(signals)


RULES: tuple[ChainRule, ...] = (
    ChainRule(
        "account_takeover",
        "Account takeover: known usernames, unlimited guessing and a weak recovery step",
        Severity.CRITICAL,
        (_g("C2.3", "user_enumeration"), _g("C2.1", "no_login_rate_limit"),
         _g("C2.4", "C2.5", "weak_password_reset", "otp_bypass")),
        "An attacker can learn which accounts exist, try passwords or codes without being slowed down, "
        "and get past the reset or second-factor step.",
        "Customer accounts can be taken over at scale: stored cards, addresses, order history and loyalty "
        "balances are exposed, and support costs and churn follow.",
        "Fix each part: identical responses for known and unknown users, rate limits and lockout per account "
        "and per IP, and single-use, short-lived reset and OTP tokens.",
    ),  # fmt: skip
    ChainRule(
        "credential_stuffing",
        "Credential stuffing: known usernames and no limit on login attempts",
        Severity.HIGH,
        (_g("C2.3", "user_enumeration"), _g("C2.1", "no_login_rate_limit")),
        "An attacker can confirm which emails have accounts and then try leaked passwords against them "
        "without being slowed down.",
        "Customers who reuse passwords from other breaches lose their accounts.",
        "Rate-limit and monitor login per account and per IP, and make login and sign-up responses the same "
        "for known and unknown users.",
    ),  # fmt: skip
    ChainRule(
        "bulk_data_theft",
        "Bulk customer data theft: data reachable across accounts and easy to collect",
        Severity.CRITICAL,
        (_g("C3.1", "C3.4", "C3.6", "idor", "missing_auth"), _g("C8.1", "C6.9", "pii_exposure", "no_scrape_limit")),
        "Other customers' records can be read and the responses carry personal data, so the whole customer "
        "base can be downloaded.",
        "A reportable personal-data breach: regulator fines, notification costs and lost customer trust.",
        "Check ownership on every object on the server, return only the fields the UI needs, and rate-limit "
        "listing endpoints.",
    ),  # fmt: skip
    ChainRule(
        "session_theft",
        "Session theft: script injection and session cookies readable by scripts",
        Severity.HIGH,
        (_g("C5.2", "xss"), _g("C2.6", "session_cookie_readable")),
        "Injected script can read the session cookie and send it to the attacker.",
        "Logged-in customers, or staff, can have their sessions hijacked from a single link.",
        "Encode output to fix the injection, and mark session cookies HttpOnly, Secure and SameSite.",
    ),  # fmt: skip
    ChainRule(
        "admin_takeover",
        "Admin takeover: default credentials and a reachable admin area",
        Severity.CRITICAL,
        (_g("C2.13", "default_credentials"), _g("C3.2", "C1.1", "admin_panel_exposed")),
        "A default or demo login still works and the admin area it opens is reachable from the internet.",
        "Full control of the shop: prices, orders, customer data and refunds.",
        "Remove or change default accounts, and restrict the admin area by network and with strong "
        "authentication.",
    ),  # fmt: skip
)


def _signals(f: Finding) -> set[str]:
    return {f.check_id, *f.tags}


@dataclass(frozen=True)
class ChainMatch:
    rule: ChainRule
    parts: tuple[Finding, ...]

    @property
    def confirmed(self) -> bool:
        return all(p.status is VerificationStatus.CONFIRMED for p in self.parts)


def find_chains(findings: Sequence[Finding], rules: Sequence[ChainRule] = RULES) -> list[ChainMatch]:
    usable = [f for f in findings if f.status is not VerificationStatus.NOT_REPRODUCED and not f.chained_from]
    matches: list[ChainMatch] = []
    covered: list[set[str]] = []
    for rule in rules:
        candidates = [[f for f in usable if _signals(f) & group][:10] for group in rule.requires]
        if not all(candidates):
            continue
        # One finding per group, all different; prefer confirmed ones, then the earliest.
        best: tuple[Finding, ...] | None = None
        for combo in product(*candidates):
            if len({f.id for f in combo}) != len(combo):
                continue
            key = (sum(f.status is not VerificationStatus.CONFIRMED for f in combo), [f.id for f in combo])
            if best is None or key < (
                sum(f.status is not VerificationStatus.CONFIRMED for f in best), [f.id for f in best]
            ):
                best = combo
        if best is None:
            continue
        ids = {f.id for f in best}
        if any(ids <= c for c in covered):
            continue
        covered.append(ids)
        matches.append(ChainMatch(rule, best))
    return matches
