"""Safety core (build step B1): scope guard, limits, kill switch, audit log, scoped network access."""

from seccheck.safety.audit import AuditLog, redact_url
from seccheck.safety.context import SafetyContext, new_run_id
from seccheck.safety.errors import BudgetExceededError, OutOfScopeError, RunStoppedError, SafetyError
from seccheck.safety.guard import Decision, ScopeGuard, normalize_path
from seccheck.safety.limits import Budget, KillSwitch, RateLimiter
from seccheck.safety.net import GuardedTransport, ScopedTcp, make_http_client, tag

__all__ = [
    "AuditLog",
    "Budget",
    "BudgetExceededError",
    "Decision",
    "GuardedTransport",
    "KillSwitch",
    "OutOfScopeError",
    "RateLimiter",
    "RunStoppedError",
    "SafetyContext",
    "SafetyError",
    "ScopeGuard",
    "ScopedTcp",
    "make_http_client",
    "new_run_id",
    "normalize_path",
    "redact_url",
    "tag",
]
