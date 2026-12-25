"""Safety core: scope guard, limits, kill switch, audit log, scoped network access (B1-B2), do-no-harm gate (B3)."""

from seccheck.safety.audit import AuditHead, AuditLog, ChainCheck, redact_url, verify_audit_chain
from seccheck.safety.burst import BURST_MAX, fire_burst
from seccheck.safety.context import SafetyContext, new_run_id
from seccheck.safety.errors import (
    BudgetExceededError,
    OutOfScopeError,
    RunStoppedError,
    SafetyError,
    UngatedActionError,
)
from seccheck.safety.gate import (
    ApprovalAnswer,
    ApprovalRequest,
    CallbackApprover,
    ConsoleApprover,
    GateDecision,
    HarmGate,
    NoApprover,
    SkipRecord,
)
from seccheck.safety.guard import Decision, ScopeGuard, normalize_path
from seccheck.safety.harm import ActionIntent, Effect, Harm, classify
from seccheck.safety.limits import Budget, KillSwitch, RateLimiter
from seccheck.safety.net import GuardedTransport, ScopedTcp, TlsResult, make_http_client, tag, tls_handshake
from seccheck.safety.permits import PermitBook
from seccheck.safety.websocket import ScopedWebSocket, Upgrade, WebSocketError

__all__ = [
    "BURST_MAX",
    "ActionIntent",
    "ApprovalAnswer",
    "ApprovalRequest",
    "AuditHead",
    "AuditLog",
    "Budget",
    "BudgetExceededError",
    "CallbackApprover",
    "ChainCheck",
    "ConsoleApprover",
    "Decision",
    "Effect",
    "GateDecision",
    "GuardedTransport",
    "Harm",
    "HarmGate",
    "KillSwitch",
    "NoApprover",
    "OutOfScopeError",
    "PermitBook",
    "RateLimiter",
    "RunStoppedError",
    "SafetyContext",
    "SafetyError",
    "ScopeGuard",
    "ScopedTcp",
    "ScopedWebSocket",
    "SkipRecord",
    "TlsResult",
    "UngatedActionError",
    "Upgrade",
    "WebSocketError",
    "classify",
    "fire_burst",
    "make_http_client",
    "new_run_id",
    "normalize_path",
    "redact_url",
    "tag",
    "tls_handshake",
    "verify_audit_chain",
]
