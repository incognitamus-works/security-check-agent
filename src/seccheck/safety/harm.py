"""Do-no-harm classification (P2, R8): is an action safe, doubtful or unsafe?

A check module describes what it is about to do as an ``ActionIntent``: the
request, what it will change (``effects``), whose data it touches and whether
it can be undone. ``classify`` turns that into a ``Harm`` level with reasons.

The classifier never takes the module's word for "this is harmless":

* A method other than GET/HEAD/OPTIONS always counts as a write, whatever
  ``effects`` says.
* A path that reads like a destructive action (``/orders/7/delete``,
  ``/account/cancel``) counts as a write even on GET.
* Unknown ownership and reversibility default to the cautious answer
  (``own_test_data=False``, ``reversible=False``).

Intents are built by check-module code, never from LLM output directly; the
orchestrator (B7) only asks modules to run, so it cannot declare an action
safe. The gate (``seccheck.safety.gate``) is what acts on the level.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum, StrEnum
from urllib.parse import unquote_plus, urlsplit

from seccheck.language import english_words
from seccheck.models.checks import CATALOG, ProdMode
from seccheck.models.scope import Environment, Scope

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Path words that mean "this request does something", even on GET. Matched as whole words. The words of
# other languages are in ``seccheck.language``, which turns them into these.
DESTRUCTIVE_WORDS = frozenset({
    "delete", "remove", "destroy", "drop", "truncate", "wipe", "purge", "erase", "erasure", "deletion",
    "unsubscribe", "deactivate", "cancel", "refund", "void", "empty",
})  # fmt: skip

# Words that name an action which changes something, though a GET to it often only shows a page. The network layer
# lets those through; checks that vary, repeat or read addresses in bulk leave them out (``names_an_action``).
ACTION_WORDS = DESTRUCTIVE_WORDS | frozenset({
    "accept", "activate", "add", "apply", "approve", "buy", "change", "claim", "clear", "confirm", "create", "decline",
    "disable", "enable", "generate", "install", "logoff", "logout", "pay", "publish", "redeem", "reject", "resend",
    "reset", "restore", "revoke", "save", "send", "set", "setup", "signout", "submit", "subscribe", "toggle",
    "transfer", "unpublish", "update", "vote", "withdraw",
})  # fmt: skip

_WORD_RE = re.compile(r"[a-z]+")
_CAMEL_RE = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


class Harm(IntEnum):
    SAFE = 0
    DOUBTFUL = 1
    UNSAFE = 2

    @property
    def label(self) -> str:
        return self.name.lower()


class Effect(StrEnum):
    READ = "read"
    WRITE = "write"  # creates or changes data (includes logging in, adding to cart)
    DELETE = "delete"
    PAY = "pay"  # moves money or store credit
    SEND = "send"  # sends an email, SMS or other message to someone


@dataclass(frozen=True)
class ActionIntent:
    """What a check module wants to do, in its own words, before it does it."""

    check_id: str
    method: str
    url: str
    what: str  # shown to the expert: "Submit an order for EUR 0.01 with a tampered price"
    risk: str = ""  # shown to the expert: what could go wrong
    effects: frozenset[Effect] = frozenset({Effect.READ})
    own_test_data: bool = False  # touches only data of the run's own test accounts / test inbox
    reversible: bool = False  # can be fully undone by the agent (cancel, refund, delete own item)
    real_recipients: bool = False  # a message would reach a real person (not our test inbox)
    intrusive: bool = False  # attack-like, though it changes nothing: on production the expert decides
    repeat: int = 1  # how many identical requests this approval covers (e.g. C2.1 login attempts)

    def __post_init__(self) -> None:
        if self.check_id not in CATALOG:
            raise ValueError(f"unknown check id {self.check_id!r}")
        if not self.what.strip():
            raise ValueError("an intent must say what it will do")
        if not 1 <= self.repeat <= 100:
            raise ValueError("repeat must be between 1 and 100")
        object.__setattr__(self, "method", self.method.upper())
        object.__setattr__(self, "effects", frozenset(Effect(e) for e in self.effects))


@dataclass
class Classification:
    level: Harm
    reasons: list[str] = field(default_factory=list)
    effects: frozenset[Effect] = frozenset()

    def raise_to(self, level: Harm, reason: str) -> None:
        self.level = max(self.level, level)
        self.reasons.append(f"{level.label}: {reason}")


def url_words(text: str) -> set[str]:
    """The lower-case words of a path or query, the way a server may read them.

    Percent-encoding is undone (``%64elete``, also twice), and ``deleteAccount`` gives "delete" and "account"
    as well as "deleteaccount". A known word of another language adds the English one: ``/obrisi`` gives "delete" too.
    """
    seen = [text]
    while len(seen) < 4 and (plain := unquote_plus(seen[-1])) != seen[-1]:
        seen.append(plain)
    return {w for t in seen for form in (t, _CAMEL_RE.sub(" ", t)) for w in _WORD_RE.findall(form.lower())} | english_words(text)


def looks_destructive(url: str) -> bool:
    """True if any word in the URL path or query names a destructive action."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    return bool(url_words(f"{parts.path} {parts.query}") & DESTRUCTIVE_WORDS)


def names_an_action(url: str) -> bool:
    """True if a word in the path or query names something the request would do: ``/approve``, ``/cart/add``, ``/logout``."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    return bool(url_words(f"{parts.path} {parts.query}") & ACTION_WORDS)


def effective_effects(intent: ActionIntent) -> frozenset[Effect]:
    """The effects the gate assumes: the declared ones, plus a write wherever the request implies one."""
    eff = set(intent.effects)
    if intent.method not in SAFE_METHODS and intent.method != "TCP":
        eff.add(Effect.WRITE)
    if intent.method != "TCP" and looks_destructive(intent.url):
        eff.add(Effect.WRITE)
    if eff - {Effect.READ}:
        eff.discard(Effect.READ)
    return frozenset(eff)


def classify(intent: ActionIntent, scope: Scope, now: datetime | None = None) -> Classification:
    prod = scope.environment is Environment.PRODUCTION
    meta = CATALOG[intent.check_id]
    eff = effective_effects(intent)
    c = Classification(Harm.SAFE, effects=eff)

    # R2: staging-only checks never act on production.
    if prod and meta.prod is ProdMode.STAGING_ONLY:
        c.raise_to(Harm.UNSAFE, f"{intent.check_id} is staging-only and this is production (R2)")

    if prod and intent.intrusive:
        c.raise_to(Harm.DOUBTFUL, "attack-like requests on the live site: they can set off alarms, blocking or errors")

    if eff == {Effect.READ}:
        if not c.reasons:
            c.reasons.append("safe: read-only")
        return c

    if Effect.SEND in eff:
        if intent.real_recipients:
            c.raise_to(Harm.UNSAFE, "would send a message to real people")
        elif not intent.own_test_data:
            c.raise_to(Harm.DOUBTFUL, "sends a message and the recipient is not confirmed to be our test inbox")

    if Effect.PAY in eff:
        _classify_payment(intent, scope, c, now)

    if Effect.DELETE in eff:
        if not intent.own_test_data:
            c.raise_to(
                Harm.UNSAFE if not intent.reversible or prod else Harm.DOUBTFUL,
                "deletes data that is not confirmed to belong to our test accounts",
            )
        elif not intent.reversible:
            c.raise_to(Harm.DOUBTFUL, "deletes our own test data and cannot be undone")
        elif prod:
            c.raise_to(Harm.DOUBTFUL, "deletes data on production")

    if Effect.WRITE in eff:
        why = "changes data" + (" (destructive-looking URL)" if looks_destructive(intent.url) else "")
        if not intent.own_test_data:
            if prod:
                c.raise_to(Harm.UNSAFE, f"{why} not confirmed to belong to our test accounts, on production (R2)")
            elif not intent.reversible:
                c.raise_to(Harm.DOUBTFUL, f"{why}, may touch data that isn't ours, and cannot be undone")
            else:
                c.raise_to(Harm.DOUBTFUL, f"{why} not confirmed to belong to our test accounts")
        elif not intent.reversible:
            c.raise_to(Harm.DOUBTFUL, f"{why} and cannot be undone")

    if not c.reasons:
        c.reasons.append("safe: only our own test data, and reversible")
    return c


def _classify_payment(intent: ActionIntent, scope: Scope, c: Classification, now: datetime | None) -> None:
    if scope.environment is Environment.STAGING:
        if scope.payments is None:
            c.raise_to(Harm.DOUBTFUL, "payment on staging, but scope.yaml doesn't confirm the provider is in test mode")
        elif scope.payments.mode != "test":
            c.raise_to(Harm.UNSAFE, "payment with live payment mode on staging")
        return
    pp = scope.production_purchases
    if not scope.purchases_active:
        c.raise_to(Harm.UNSAFE, "real payment on production without production_purchases approval (R7)")
    elif intent.check_id not in pp.allowed_checks:
        c.raise_to(Harm.UNSAFE, f"{intent.check_id} is not in production_purchases.allowed_checks (R7.3)")
    elif pp.window is not None:
        t = now or datetime.now(pp.window.start.tzinfo)
        if not pp.window.start <= t <= pp.window.end:
            c.raise_to(Harm.UNSAFE, "real payment outside the approved purchase window (R7)")
    # Inside R7: spend caps and the ledger are enforced by the purchase layer (B13).
