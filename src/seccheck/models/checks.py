"""Check catalog: every check from PLAN.md section 3, with priority and production mode.

This is metadata only. Each check module (built later, A4) declares its own
preconditions (R9); this catalog is what scope files and reports refer to.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class Priority(StrEnum):
    HIGH = "H"
    MEDIUM = "M"
    LOW = "L"


class ProdMode(StrEnum):
    """How a check may run on production (PLAN.md section 3 legend)."""

    SAFE = "safe"  # ✅ safe on production
    LIMITED = "limited"  # ⚠️ few requests, own test accounts, no writes to real data
    PURCHASE = "purchase"  # 💳 production only with owner approval (R7)
    STAGING_ONLY = "staging_only"  # ❌ never on production


class CheckMeta(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    category: str
    title: str
    priority: Priority
    prod: ProdMode


CATEGORIES: dict[str, str] = {
    "C1": "Recon and exposure",
    "C2": "Authentication and login abuse",
    "C3": "Authorization / access control",
    "C4": "Purchases, payments and money logic",
    "C5": "Injection and input handling",
    "C6": "Availability / crash risk",
    "C7": "Client-side and browser security",
    "C8": "Data exposure and customer trust",
    "C9": "Platform-specific",
    "C10": "AI chatbot / assistant abuse",
}

H, M, L = Priority.HIGH, Priority.MEDIUM, Priority.LOW
OK, LIM, BUY, STG = ProdMode.SAFE, ProdMode.LIMITED, ProdMode.PURCHASE, ProdMode.STAGING_ONLY

_RAW: list[tuple[str, str, Priority, ProdMode]] = [
    # C1 Recon and exposure
    ("C1.1", "Exposed files, debug pages, source maps, admin panels", H, OK),
    ("C1.2", "Tech stack and known-vulnerable versions", H, OK),
    ("C1.3", "Secrets/API keys in client-side code", H, OK),
    ("C1.4", "Hidden, deprecated and forgotten endpoints", H, OK),
    ("C1.5", "Verbose error messages / stack traces", M, LIM),
    ("C1.6", "Subdomain discovery and takeover", M, OK),
    ("C1.7", "Public cloud storage buckets", M, OK),
    ("C1.8", "Open database / service exposure (read-only confirm)", H, OK),
    # C2 Authentication (C2.2 merged into C2.1)
    ("C2.1", "Brute-force and credential-stuffing protection", H, LIM),
    ("C2.3", "User enumeration", H, OK),
    ("C2.4", "Password reset flaws", H, LIM),
    ("C2.5", "2FA/OTP bypass", H, LIM),
    ("C2.6", "Session handling", H, OK),
    ("C2.7", "Weak password policy", L, LIM),
    ("C2.8", "OAuth/SSO misconfiguration", M, OK),
    ("C2.9", "Registration abuse", M, LIM),
    ("C2.10", "JWT flaws", H, OK),
    ("C2.11", "Email/phone/password change without re-authentication", H, LIM),
    ("C2.12", "Long-lived tokens not revoked after password change", M, LIM),
    ("C2.13", "Default / test / demo accounts still active", H, LIM),
    ("C2.14", "Password storage inferred from behaviour", M, LIM),
    # C3 Access control
    ("C3.1", "IDOR between own test accounts", H, LIM),
    ("C3.2", "Privilege escalation to admin", H, LIM),
    ("C3.3", "Mass assignment", H, STG),
    ("C3.4", "Missing auth on hidden API endpoints", H, OK),
    ("C3.5", "Multi-step flow bypass", M, LIM),
    ("C3.6", "Guessable private links", H, OK),
    # C4 Money logic
    ("C4.0", "Passive money-flow review", H, OK),
    ("C4.1", "Price tampering", H, BUY),
    ("C4.2", "Quantity abuse", H, BUY),
    ("C4.3", "Coupon/discount abuse", H, BUY),
    ("C4.4", "Race conditions on balances, refunds, rewards", H, BUY),
    ("C4.5", "Checkout flow skipping", H, BUY),
    ("C4.6", "Forged payment webhooks", H, STG),
    ("C4.7", "Refund/cancellation abuse", H, BUY),
    ("C4.8", "Free trial / referral abuse", M, BUY),
    ("C4.9", "Rounding and currency conversion errors", M, BUY),
    ("C4.10", "Inventory hoarding", M, STG),
    ("C4.11", "Shipping/tax manipulation", H, BUY),
    ("C4.12", "Gift card / voucher brute force", M, STG),
    ("C4.13", "Loyalty points / store credit / wallet abuse", M, BUY),
    ("C4.14", "Order state manipulation", M, BUY),
    ("C4.15", "Subscription abuse", M, BUY),
    # C5 Injection
    ("C5.1", "SQL / NoSQL injection", H, LIM),
    ("C5.2", "XSS (stored XSS staging only)", H, LIM),
    ("C5.3", "Command injection, SSTI", H, LIM),
    ("C5.4", "SSRF (own callback server only)", H, LIM),
    ("C5.5", "Path traversal / file inclusion", M, LIM),
    ("C5.6", "File upload abuse", M, STG),
    ("C5.7", "XXE", L, LIM),
    ("C5.8", "Injection into outgoing emails", M, STG),
    ("C5.9", "CSV/formula injection in exports", L, LIM),
    # C6 Availability
    ("C6.1", "Missing rate limits on expensive endpoints", H, LIM),
    ("C6.2", "Unbounded pagination/filters", H, LIM),
    ("C6.3", "Large payloads accepted", M, STG),
    ("C6.4", "ReDoS-prone inputs", L, STG),
    ("C6.5", "Email/SMS bombing", H, LIM),
    ("C6.6", "Slow-endpoint baseline", M, OK),
    ("C6.7", "Cache bypass / origin IP exposed", M, OK),
    ("C6.8", "Controlled load test", L, STG),
    ("C6.9", "Scraping resistance", M, LIM),
    # C7 Client-side
    ("C7.1", "Security headers", M, OK),
    ("C7.2", "CSRF on state-changing actions", H, LIM),
    ("C7.3", "Clickjacking", L, OK),
    ("C7.4", "CORS misconfiguration", H, OK),
    ("C7.5", "Open redirects", M, OK),
    ("C7.6", "Third-party scripts and SRI (esp. checkout)", H, OK),
    ("C7.7", "Web cache poisoning / deception", M, LIM),
    # C8 Data exposure
    ("C8.1", "PII in API responses beyond the UI", H, OK),
    ("C8.2", "Data leaks in exports, invoices, share links", M, LIM),
    ("C8.3", "Chained findings", H, OK),
    ("C8.4", "Email spoofing protection (SPF/DKIM/DMARC)", H, OK),
    ("C8.5", "TLS, certificate and domain expiry", M, OK),
    ("C8.6", "Search-engine exposure", M, OK),
    ("C8.7", "Content abuse (reviews, comments, listings)", M, STG),
    ("C8.8", "Account deletion and data export", L, LIM),
    # C9 Platform-specific
    ("C9.1", "WordPress / WooCommerce / Shopify / Magento", M, OK),
    ("C9.2", "GraphQL", M, LIM),
    ("C9.3", "WebSockets", L, LIM),
    # C10 AI chatbot
    ("C10.1", "Prompt injection", H, LIM),
    ("C10.2", "Chatbot data leakage", H, LIM),
    ("C10.3", "Unauthorized actions / money via chatbot", H, LIM),
    ("C10.4", "Cost / rate abuse (denial-of-wallet)", H, LIM),
    ("C10.5", "Tool / function-call abuse", H, LIM),
    ("C10.6", "Chatbot output handling", M, LIM),
    ("C10.7", "Off-topic / harmful answers", L, LIM),
]

CATALOG: dict[str, CheckMeta] = {
    cid: CheckMeta(id=cid, category=cid.split(".")[0], title=title, priority=pri, prod=prod)
    for cid, title, pri, prod in _RAW
}

# R7.3: never run on production, even with purchase approval.
NEVER_ON_PRODUCTION_PURCHASE: frozenset[str] = frozenset({"C4.6", "C4.10", "C4.12"})

_REF_RE = re.compile(r"^C\d+(\.\d+)?$")


def is_check_ref(ref: str) -> bool:
    """True if ref names a known category (``C4``) or check (``C4.1``)."""
    if not _REF_RE.match(ref):
        return False
    return ref in CATEGORIES if "." not in ref else ref in CATALOG


def expand_check_ids(refs: list[str]) -> set[str]:
    """Expand category refs (``C4``) into their check IDs. Unknown refs raise ValueError."""
    out: set[str] = set()
    for ref in refs:
        if not is_check_ref(ref):
            raise ValueError(f"unknown check or category: {ref!r}")
        if "." in ref:
            out.add(ref)
        else:
            out.update(c.id for c in CATALOG.values() if c.category == ref)
    return out
