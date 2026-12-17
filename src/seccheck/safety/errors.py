"""Exceptions raised by the safety core. Check modules must not catch and ignore these."""


class SafetyError(Exception):
    """Base for every refusal by the safety core."""


class OutOfScopeError(SafetyError):
    """The request targets something scope.yaml does not allow (R1)."""


class BudgetExceededError(SafetyError):
    """The run's request or runtime budget is spent (R5)."""


class RunStoppedError(SafetyError):
    """The kill switch was triggered; only cleanup requests may still go out (R7.6)."""


class UngatedActionError(SafetyError):
    """A state-changing request had no permit from the do-no-harm gate (R8)."""
