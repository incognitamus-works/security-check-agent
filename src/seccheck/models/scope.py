"""scope.yaml schema (R1, R2, R5, R7, R8; PLAN.md section 6).

Two layers of validation:

* The Pydantic model rejects anything structurally wrong or against the
  ground rules (unknown fields, inline credentials, purchase checks that R7.3
  forbids, a target outside allowed_hosts, ...). These never depend on the date
  or the machine.
* ``scope_problems(scope, today, env)`` adds the checks that do: expired
  authorization, a purchase window already over, credential env vars missing.
  It returns errors (refuse to run) and warnings (run, but tell the operator).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from seccheck.models.checks import (
    CATALOG,
    CATEGORIES,
    NEVER_ON_PRODUCTION_PURCHASE,
    ProdMode,
    expand_check_ids,
    is_check_ref,
)
from seccheck.models.outside import parse_bucket, shared_domain, under

_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

NonEmptyStr = Annotated[str, Field(min_length=1)]


class _Strict(BaseModel):
    # extra="forbid" is also what stops a `password:` key from being accepted anywhere.
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Environment(StrEnum):
    STAGING = "staging"
    PRODUCTION = "production"


class Authorization(_Strict):
    owner: NonEmptyStr
    reference: NonEmptyStr = Field(description="The owner's written permission, e.g. a signed PDF's file name.")
    valid_until: date


class TestAccount(_Strict):
    role: Literal["user", "admin"]
    username_env: str
    password_env: str

    @field_validator("username_env", "password_env")
    @classmethod
    def _env_name(cls, v: str) -> str:
        if not _ENV_NAME_RE.match(v):
            raise ValueError(
                f"{v!r} must be an environment variable name (A-Z, 0-9, _). "
                "Credentials are read from the environment, never written in scope.yaml."
            )
        return v


class Payments(_Strict):
    provider: NonEmptyStr
    mode: Literal["test", "live"] = "test"


class PurchaseWindow(_Strict):
    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _ordered(self) -> PurchaseWindow:
        if self.end <= self.start:
            raise ValueError("window.end must be after window.start")
        return self


class ProductionPurchases(_Strict):
    """R7. Everything except `enabled` is required once enabled is true."""

    enabled: bool = False
    approved_by: str | None = None
    approval_reference: str | None = None
    window: PurchaseWindow | None = None
    payment_source: Literal["store_credit", "gift_card", "saved_method"] | None = None
    max_per_order: Decimal | None = Field(default=None, gt=0)
    max_total_spend: Decimal | None = Field(default=None, gt=0)
    max_orders: int | None = Field(default=None, ge=1)
    currency: str | None = None
    order_note: str | None = None
    allowed_checks: list[str] = Field(default_factory=list)

    @field_validator("currency")
    @classmethod
    def _currency(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"[A-Z]{3}", v):
            raise ValueError("currency must be a 3-letter ISO code, e.g. EUR")
        return v

    @field_validator("allowed_checks")
    @classmethod
    def _purchase_checks_only(cls, v: list[str]) -> list[str]:
        for cid in v:
            if cid in NEVER_ON_PRODUCTION_PURCHASE:
                raise ValueError(f"{cid} never runs on production (R7.3)")
            meta = CATALOG.get(cid)
            if meta is None:
                raise ValueError(f"unknown check id {cid!r}")
            if meta.prod is not ProdMode.PURCHASE:
                raise ValueError(f"{cid} is not a purchase check (only checks marked 💳 may place orders)")
        return v

    @model_validator(mode="after")
    def _complete_when_enabled(self) -> ProductionPurchases:
        if not self.enabled:
            return self
        required = [
            "approved_by", "approval_reference", "window", "payment_source",
            "max_per_order", "max_total_spend", "max_orders", "currency", "order_note",
        ]  # fmt: skip
        missing = [name for name in required if getattr(self, name) in (None, "")]
        if missing:
            raise ValueError(f"enabled purchases need: {', '.join(missing)}")
        if not self.allowed_checks:
            raise ValueError("enabled purchases need at least one entry in allowed_checks")
        assert self.max_per_order is not None and self.max_total_spend is not None
        if self.max_per_order > self.max_total_spend:
            raise ValueError("max_per_order cannot exceed max_total_spend")
        return self


def _http_url(v: str) -> str:
    parts = urlsplit(v)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{v!r} must be an http(s) URL")
    if parts.username or parts.password:
        raise ValueError("URL must not contain credentials")
    return v.rstrip("/")


class Callback(_Strict):
    """Callback server for blind checks (C5.4 SSRF etc.). Ours, never the target's."""

    url: str = Field(description="Base URL as the *target* reaches it, put into payloads.")
    api_url: str = Field(description="Base URL the agent reads hits from.")

    @field_validator("url", "api_url")
    @classmethod
    def _urls(cls, v: str) -> str:
        return _http_url(v)


class TestInbox(_Strict):
    """Mail inbox the test accounts use (C2.4, C5.8, C6.5). Mailpit API in the lab."""

    __test__ = False

    api_url: str
    domain: NonEmptyStr = Field(description="Mail domain of the test addresses, e.g. lab.test.")

    @field_validator("api_url")
    @classmethod
    def _url(cls, v: str) -> str:
        return _http_url(v)


class Chatbot(_Strict):
    """Where the site's chatbot is, if recon can't tell (C10). Everything but ``url`` is optional."""

    url: str = Field(description="URL the chat widget posts messages to.")
    message_field: NonEmptyStr | None = None
    reply_field: NonEmptyStr | None = None
    format: Literal["json", "form"] = "json"
    extra_fields: dict[str, str] = Field(default_factory=dict, description="Other fields the widget sends. No secrets.")

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        return _http_url(v)


class OutsideLookups(_Strict):
    """Read-only lookups outside allowed_hosts (C1.6, C1.7). Off unless the owner lists what is theirs."""

    domains: list[str] = Field(default_factory=list, description="The owner's domains to look for subdomains of (DNS).")
    certificate_logs: bool = Field(
        default=False, description="Also search crt.sh for them. This tells crt.sh, a third party, the domain names."
    )
    buckets: list[str] = Field(
        default_factory=list, description="URLs of the owner's own storage buckets (S3, GCS, Azure Blob)."
    )

    @field_validator("domains")
    @classmethod
    def _domains(cls, v: list[str]) -> list[str]:
        out = []
        for raw in v:
            d = raw.strip().lower().rstrip(".")
            if not _HOST_RE.match(d):
                raise ValueError(f"{raw!r} is not a bare domain name")
            if shared_domain(d):
                raise ValueError(f"{raw!r} is shared by many owners; list your own domain")
            out.append(d)
        return out

    @field_validator("buckets")
    @classmethod
    def _buckets(cls, v: list[str]) -> list[str]:
        for u in v:
            if not u.startswith("https://") or parse_bucket(u) is None:
                raise ValueError(f"{u!r} is not an https URL of an S3, Google Cloud Storage or Azure Blob bucket")
        return v

    @model_validator(mode="after")
    def _logs_need_domains(self) -> OutsideLookups:
        if self.certificate_logs and not self.domains:
            raise ValueError("certificate_logs needs at least one entry in domains")
        return self


class Limits(_Strict):
    """R5: enforced by the HTTP layer."""

    rps: float = Field(default=5, gt=0, le=50)
    max_requests: int = Field(default=20_000, ge=1)
    max_runtime_min: int = Field(default=120, ge=1)


class Checks(_Strict):
    enable: list[str] = Field(default_factory=lambda: list(CATEGORIES))
    disable: list[str] = Field(default_factory=list)

    @field_validator("enable", "disable")
    @classmethod
    def _known(cls, v: list[str]) -> list[str]:
        bad = [r for r in v if not is_check_ref(r)]
        if bad:
            raise ValueError(f"unknown check or category: {', '.join(bad)}")
        return v

    @model_validator(mode="after")
    def _no_overlap(self) -> Checks:
        both = set(self.enable) & set(self.disable)
        if both:
            raise ValueError(f"listed in both enable and disable: {', '.join(sorted(both))}")
        return self

    def selected(self) -> set[str]:
        return expand_check_ids(self.enable) - expand_check_ids(self.disable)


class Scope(_Strict):
    target: str
    environment: Environment
    authorization: Authorization
    allowed_hosts: list[str] = Field(min_length=1)
    allow_internal_addresses: bool = Field(
        default=False,
        description="Allow allowed_hosts to resolve to private/loopback/link-local IPs "
        "(staging on a private network). Off by default against DNS rebinding.",
    )
    excluded_paths: list[str] = Field(default_factory=list)
    test_accounts: list[TestAccount] = Field(default_factory=list)
    payments: Payments | None = None
    production_purchases: ProductionPurchases = Field(default_factory=ProductionPurchases)
    limits: Limits = Field(default_factory=Limits)
    checks: Checks = Field(default_factory=Checks)
    on_doubtful: Literal["ask", "skip", "pre_approved"] = "ask"
    pre_approved_checks: list[str] = Field(default_factory=list)
    config_review: Literal["ask", "skip", "via_access"] = "ask"
    callback: Callback | None = None
    test_inbox: TestInbox | None = None
    chatbot: Chatbot | None = None
    outside_lookups: OutsideLookups = Field(default_factory=OutsideLookups)

    @field_validator("target")
    @classmethod
    def _target_url(cls, v: str) -> str:
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("target must be an http(s) URL with a host, e.g. https://staging.example.com")
        if parts.username or parts.password:
            raise ValueError("target must not contain credentials")
        return v

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        out = []
        for raw in v:
            host = raw.strip().lower().rstrip(".")
            if "*" in host:
                raise ValueError(f"{raw!r}: wildcards are not allowed; list each host explicitly")
            if not _HOST_RE.match(host):
                raise ValueError(f"{raw!r} is not a bare host name (no scheme, port or path)")
            out.append(host)
        return out

    @field_validator("excluded_paths")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        for p in v:
            if not p.startswith("/"):
                raise ValueError(f"excluded path {p!r} must start with '/'")
        return v

    @field_validator("pre_approved_checks")
    @classmethod
    def _pre_known(cls, v: list[str]) -> list[str]:
        bad = [c for c in v if c not in CATALOG]
        if bad:
            raise ValueError(f"pre_approved_checks takes check ids (e.g. C3.1), unknown: {', '.join(bad)}")
        return v

    @model_validator(mode="after")
    def _cross_rules(self) -> Scope:
        host = urlsplit(self.target).hostname
        if host not in self.allowed_hosts:
            raise ValueError(f"target host {host!r} is not in allowed_hosts")
        if self.chatbot and urlsplit(self.chatbot.url).hostname not in self.allowed_hosts:
            raise ValueError("chatbot.url: its host is not in allowed_hosts")
        for d in self.outside_lookups.domains:
            if not any(under(h, d) for h in self.allowed_hosts):
                raise ValueError(f"outside_lookups.domains: no allowed host belongs to {d!r}")

        if self.payments and self.payments.mode == "live":
            if self.environment is Environment.STAGING:
                raise ValueError("payments.mode 'live' is not allowed on staging; use the provider's test mode")
            if not self.production_purchases.enabled:
                raise ValueError("payments.mode 'live' requires production_purchases.enabled (R7)")

        if self.on_doubtful == "pre_approved" and not self.pre_approved_checks:
            raise ValueError("on_doubtful: pre_approved needs at least one pre_approved_checks entry")
        if self.pre_approved_checks and self.on_doubtful != "pre_approved":
            raise ValueError("pre_approved_checks only takes effect with on_doubtful: pre_approved")

        pp = self.production_purchases
        if pp.enabled and pp.window and pp.window.end.date() > self.authorization.valid_until:
            raise ValueError("purchase window ends after the authorization expires")

        envs = [a.username_env for a in self.test_accounts] + [a.password_env for a in self.test_accounts]
        dupes = {e for e in envs if envs.count(e) > 1}
        if dupes:
            raise ValueError(f"environment variable used by more than one account field: {', '.join(sorted(dupes))}")
        return self

    @property
    def purchases_active(self) -> bool:
        return self.environment is Environment.PRODUCTION and self.production_purchases.enabled


@dataclass
class ScopeProblems:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def scope_problems(scope: Scope, today: date | None = None, env: Mapping[str, str] | None = None) -> ScopeProblems:
    """Checks that depend on the date or the machine. Errors mean: do not run."""
    today = today or date.today()
    env = os.environ if env is None else env
    p = ScopeProblems()

    if scope.authorization.valid_until < today:
        p.errors.append(f"authorization expired on {scope.authorization.valid_until} (R1)")

    pp = scope.production_purchases
    if scope.environment is Environment.STAGING and pp.enabled:
        p.warnings.append("production_purchases is enabled but environment is staging; it is ignored")
    if scope.purchases_active and pp.window and pp.window.end.date() < today:
        p.errors.append(f"purchase window ended on {pp.window.end:%Y-%m-%d}")

    for acct in scope.test_accounts:
        for name in (acct.username_env, acct.password_env):
            if not env.get(name):
                p.warnings.append(f"environment variable {name} is not set ({acct.role} account)")

    if scope.environment is Environment.PRODUCTION:
        selected = scope.checks.selected()
        named = {r for r in scope.checks.enable if "." in r}
        staging_only = sorted(c for c in named if CATALOG[c].prod is ProdMode.STAGING_ONLY)
        if staging_only:
            p.warnings.append(f"staging-only checks will be blocked on production (R2): {', '.join(staging_only)}")
        if not pp.enabled and any(CATALOG[c].prod is ProdMode.PURCHASE for c in selected):
            p.warnings.append("purchase checks (💳) are selected but production_purchases is off; only C4.0 runs")
        if scope.limits.rps > 10:
            p.warnings.append(f"limits.rps={scope.limits.rps:g} is high for production; 5 or less is recommended")
        if urlsplit(scope.target).scheme != "https":
            p.warnings.append("production target is not https")
        if scope.allow_internal_addresses:
            p.warnings.append("allow_internal_addresses is on for production; DNS-rebinding protection is relaxed")

    if not scope.test_accounts:
        p.warnings.append("no test_accounts: login, access-control and purchase checks will be not applicable")
    return p


class ScopeError(Exception):
    """scope.yaml could not be loaded. ``messages`` holds one line per problem."""

    def __init__(self, messages: list[str]):
        super().__init__("\n".join(messages))
        self.messages = messages


def _format_validation_error(err: ValidationError) -> list[str]:
    lines = []
    for e in err.errors():
        loc = ".".join(str(x) for x in e["loc"]) or "(top level)"
        msg = e["msg"].removeprefix("Value error, ")
        if e["type"] == "extra_forbidden":
            msg = "unknown field" + (" (credentials go in environment variables)" if "pass" in loc.lower() else "")
        lines.append(f"{loc}: {msg}")
    return lines


def load_scope(path: str | Path) -> Scope:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ScopeError([f"{path}: file not found"]) from None
    except yaml.YAMLError as e:
        raise ScopeError([f"{path}: not valid YAML: {e}"]) from None
    if not isinstance(data, dict):
        raise ScopeError([f"{path}: expected a mapping at the top level"])
    try:
        return Scope.model_validate(data)
    except ValidationError as e:
        raise ScopeError(_format_validation_error(e)) from None
