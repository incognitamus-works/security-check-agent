"""Applicability (R9, enforces P1): run only the checks that fit the site.

After recon, the planner goes through every check in the catalog and gives
each one exactly one of:

* **disabled**: turned off in scope.yaml (``checks.enable`` / ``checks.disable``)
* **blocked by tier**: not allowed in this environment (R2), or a purchase
  check on production without the owner's R7 approval for it
* **not applicable**: the site lacks what the check needs ("no checkout flow
  found"), the test accounts it needs aren't available, or no module for it is
  installed yet
* **to run**

So a short report still says, for every check, why it did or didn't run.

``SiteFacts`` is the part of the recon site map (B6) the planner needs: which
features were found. Each check's ``Precondition`` says which features and test
accounts it needs. ``DEFAULT_PRECONDITIONS`` covers the whole catalog; a check
module can supply its own instead.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum

from seccheck.models.checks import CATALOG, ProdMode
from seccheck.models.findings import CheckOutcome, OutcomeStatus
from seccheck.models.scope import Environment, Scope


class Feature(StrEnum):
    """Something recon can find on a site. The value reads as 'needs <value>'."""

    FORMS = "forms or other user input"
    API = "an API (JSON/XHR endpoints)"
    LOGIN = "a login"
    REGISTRATION = "a sign-up flow"
    PASSWORD_RESET = "a password-reset flow"
    OTP = "2FA / one-time codes"
    OAUTH = "OAuth / SSO sign-in"
    JWT = "JWTs"
    MULTI_STEP_FLOW = "a multi-step flow (onboarding, KYC, approvals)"
    SHARE_LINKS = "share links, invoices or other per-user documents"
    CHECKOUT = "a checkout flow"
    COUPONS = "coupons or discount codes"
    GIFT_CARDS = "gift cards or vouchers"
    LOYALTY = "loyalty points, store credit or a wallet"
    REFUNDS = "refunds or cancellations"
    TRIALS_REFERRALS = "free trials or referrals"
    SUBSCRIPTIONS = "subscriptions"
    URL_FETCH = "a feature that fetches a URL (webhooks, image-from-URL)"
    FILE_UPLOAD = "file upload"
    XML_INPUT = "XML input"
    OUTGOING_MESSAGES = "features that send email or SMS (invite, share, contact, send code)"
    EXPORTS = "exports (CSV, PDF, reports)"
    SEARCH = "search or filtering"
    USER_CONTENT = "user-posted content (reviews, comments, listings, profiles)"
    ACCOUNT_DELETION = "account deletion or data export"
    GRAPHQL = "a GraphQL endpoint"
    WEBSOCKETS = "WebSockets"
    CHATBOT = "an AI chatbot or assistant"


KNOWN_PLATFORMS = frozenset({"wordpress", "woocommerce", "shopify", "magento"})


@dataclass(frozen=True)
class SiteFacts:
    """What recon found. Anything not listed counts as not found."""

    features: frozenset[Feature] = frozenset()
    platforms: frozenset[str] = frozenset()  # lower-case, e.g. {"wordpress"}

    def has(self, f: Feature) -> bool:
        return f in self.features


@dataclass(frozen=True)
class Precondition:
    requires: frozenset[Feature] = frozenset()  # all of these
    requires_any: frozenset[Feature] = frozenset()  # at least one of these
    users: int = 0  # test accounts with role "user" and credentials set
    admins: int = 0
    platform: bool = False  # needs a recognised platform (C9.1)

    def unmet(self, facts: SiteFacts, users: int, admins: int) -> str | None:
        """None if met, else a reason for the report."""
        missing = sorted((f for f in self.requires if not facts.has(f)), key=list(Feature).index)
        if missing:
            return f"needs {' and '.join(f.value for f in missing)}; recon found none"
        if self.requires_any and not any(facts.has(f) for f in self.requires_any):
            opts = sorted(self.requires_any, key=list(Feature).index)
            return f"needs {' or '.join(f.value for f in opts)}; recon found none"
        if self.platform and not (facts.platforms & KNOWN_PLATFORMS):
            return f"no supported platform detected ({', '.join(sorted(KNOWN_PLATFORMS))})"
        if self.users and users < self.users:
            return f"needs {self.users} user test account(s) with credentials set; {users} available"
        if self.admins and admins < self.admins:
            return f"needs {self.admins} admin test account(s) with credentials set; {admins} available"
        return None


def _p(*requires: Feature, any_of: Iterable[Feature] = (), users: int = 0, admins: int = 0, platform: bool = False):
    return Precondition(frozenset(requires), frozenset(any_of), users, admins, platform)


F = Feature
NONE = Precondition()
INPUT = _p(any_of=(F.FORMS, F.API))

DEFAULT_PRECONDITIONS: dict[str, Precondition] = {
    **{cid: NONE for cid in CATALOG if cid.startswith("C1.")},
    "C2.1": _p(F.LOGIN, users=1),
    "C2.3": _p(any_of=(F.LOGIN, F.REGISTRATION, F.PASSWORD_RESET)),
    "C2.4": _p(F.PASSWORD_RESET, users=1),
    "C2.5": _p(F.OTP, users=1),
    "C2.6": _p(F.LOGIN, users=1),
    "C2.7": _p(any_of=(F.REGISTRATION, F.LOGIN)),
    "C2.8": _p(F.OAUTH),
    "C2.9": _p(F.REGISTRATION),
    "C2.10": _p(F.JWT),
    "C2.11": _p(F.LOGIN, users=1),
    "C2.12": _p(F.LOGIN, users=1),
    "C2.13": _p(F.LOGIN),
    "C2.14": _p(any_of=(F.PASSWORD_RESET, F.LOGIN)),
    "C3.1": _p(F.LOGIN, users=2),
    "C3.2": _p(F.LOGIN, users=1, admins=1),
    "C3.3": _p(any_of=(F.REGISTRATION, F.LOGIN)),
    "C3.4": _p(F.API),
    "C3.5": _p(F.MULTI_STEP_FLOW),
    "C3.6": _p(any_of=(F.SHARE_LINKS, F.CHECKOUT, F.EXPORTS)),
    "C4.0": _p(F.CHECKOUT),
    "C4.1": _p(F.CHECKOUT),
    "C4.2": _p(F.CHECKOUT),
    "C4.3": _p(F.CHECKOUT, F.COUPONS),
    "C4.4": _p(any_of=(F.GIFT_CARDS, F.LOYALTY, F.COUPONS, F.REFUNDS)),
    "C4.5": _p(F.CHECKOUT),
    "C4.6": _p(F.CHECKOUT),
    "C4.7": _p(F.REFUNDS),
    "C4.8": _p(F.TRIALS_REFERRALS),
    "C4.9": _p(F.CHECKOUT),
    "C4.10": _p(F.CHECKOUT),
    "C4.11": _p(F.CHECKOUT),
    "C4.12": _p(F.GIFT_CARDS),
    "C4.13": _p(F.LOYALTY),
    "C4.14": _p(F.CHECKOUT),
    "C4.15": _p(F.SUBSCRIPTIONS),
    "C5.1": INPUT,
    "C5.2": INPUT,
    "C5.3": INPUT,
    "C5.4": _p(F.URL_FETCH),
    "C5.5": INPUT,
    "C5.6": _p(F.FILE_UPLOAD),
    "C5.7": _p(F.XML_INPUT),
    "C5.8": _p(F.OUTGOING_MESSAGES),
    "C5.9": _p(F.EXPORTS),
    "C6.1": _p(any_of=(F.SEARCH, F.EXPORTS, F.API)),
    "C6.2": _p(any_of=(F.SEARCH, F.API)),
    "C6.3": _p(any_of=(F.FORMS, F.API, F.FILE_UPLOAD)),
    "C6.4": _p(any_of=(F.FORMS, F.SEARCH)),
    "C6.5": _p(F.OUTGOING_MESSAGES),
    "C6.6": NONE,
    "C6.7": NONE,
    "C6.8": NONE,
    "C6.9": NONE,
    "C7.1": NONE,
    "C7.2": INPUT,
    "C7.3": NONE,
    "C7.4": NONE,
    "C7.5": NONE,
    "C7.6": NONE,
    "C7.7": NONE,
    "C8.1": _p(F.API, users=1),
    "C8.2": _p(any_of=(F.EXPORTS, F.SHARE_LINKS)),
    "C8.3": NONE,
    "C8.4": NONE,
    "C8.5": NONE,
    "C8.6": NONE,
    "C8.7": _p(F.USER_CONTENT),
    "C8.8": _p(F.ACCOUNT_DELETION, users=1),
    "C9.1": _p(platform=True),
    "C9.2": _p(F.GRAPHQL),
    "C9.3": _p(F.WEBSOCKETS),
    **{cid: _p(F.CHATBOT) for cid in CATALOG if cid.startswith("C10.")},
}


NOT_BUILT = "no check module installed for it yet"
NOT_IN_RETEST = "not part of this retest"


@dataclass
class CheckPlan:
    to_run: list[str] = field(default_factory=list)
    outcomes: dict[str, CheckOutcome] = field(default_factory=dict)  # every check NOT in to_run

    def by_status(self, status: OutcomeStatus) -> list[CheckOutcome]:
        return [o for o in self.outcomes.values() if o.status is status]


def usable_accounts(scope: Scope, env: Mapping[str, str] | None = None) -> tuple[int, int]:
    """(users, admins) whose credential environment variables are both set."""
    env = os.environ if env is None else env
    ok = [a for a in scope.test_accounts if env.get(a.username_env) and env.get(a.password_env)]
    return sum(a.role == "user" for a in ok), sum(a.role == "admin" for a in ok)


def tier_block(scope: Scope, check_id: str) -> str | None:
    if scope.environment is not Environment.PRODUCTION:
        return None
    meta = CATALOG[check_id]
    if meta.prod is ProdMode.STAGING_ONLY:
        return "staging only; not run on production (R2)"
    if meta.prod is ProdMode.PURCHASE:
        if not scope.purchases_active:
            return "places real orders; production_purchases is not approved for this site (R7)"
        if check_id not in scope.production_purchases.allowed_checks:
            return "places real orders; not in production_purchases.allowed_checks (R7.3)"
    return None


def plan_checks(
    scope: Scope,
    facts: SiteFacts,
    *,
    available: Iterable[str] | None = None,
    preconditions: Mapping[str, Precondition] | None = None,
    env: Mapping[str, str] | None = None,
) -> CheckPlan:
    """Decide, for every catalog check, whether it runs and if not, why.

    ``available``: check IDs that have an installed module (None = all).
    ``preconditions``: per-check overrides of ``DEFAULT_PRECONDITIONS``.
    """
    pre = {**DEFAULT_PRECONDITIONS, **(preconditions or {})}
    installed = set(CATALOG) if available is None else set(available)
    selected = scope.checks.selected()
    if scope.chatbot is not None:  # the owner says there is one, even if recon could not see it
        facts = replace(facts, features=facts.features | {Feature.CHATBOT})
    users, admins = usable_accounts(scope, env)
    plan = CheckPlan()

    def out(cid: str, status: OutcomeStatus, reason: str) -> None:
        plan.outcomes[cid] = CheckOutcome(check_id=cid, status=status, reason=reason)

    for cid in CATALOG:
        if cid not in selected:
            out(cid, OutcomeStatus.DISABLED, "turned off in scope.yaml (checks)")
        elif reason := tier_block(scope, cid):
            out(cid, OutcomeStatus.BLOCKED_BY_TIER, reason)
        elif reason := pre.get(cid, NONE).unmet(facts, users, admins):
            out(cid, OutcomeStatus.NOT_APPLICABLE, reason)
        elif cid not in installed:
            out(cid, OutcomeStatus.NOT_APPLICABLE, NOT_BUILT)
        else:
            plan.to_run.append(cid)
    return plan
