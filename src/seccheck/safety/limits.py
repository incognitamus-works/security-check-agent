"""Rate limit, request/runtime budget (R5) and kill switch (R3, R7.6).

Clocks and sleep are injectable so tests run instantly and deterministically.
"""

from __future__ import annotations

import asyncio
import signal
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

from seccheck.models.scope import Limits
from seccheck.safety.errors import BudgetExceededError, RunStoppedError

Clock = Callable[[], float]
Sleep = Callable[[float], Awaitable[None]]


class RateLimiter:
    """Spaces requests evenly at ``rps`` across all concurrent callers.

    Note for C4.4 race tests (B12): those need a burst of parallel requests, so
    they will get a separate, explicitly capped burst allowance rather than
    loosening this limiter.
    """

    def __init__(self, rps: float, clock: Clock = time.monotonic, sleep: Sleep = asyncio.sleep):
        if rps <= 0:
            raise ValueError("rps must be positive")
        self._interval = 1.0 / rps
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            now = self._clock()
            delay = self._next - now
            self._next = max(now, self._next) + self._interval
        if delay > 0:
            await self._sleep(delay)


class Budget:
    """Counts sent requests and run time. Cleanup requests (R7.5) are counted but never refused."""

    def __init__(self, limits: Limits, clock: Clock = time.monotonic):
        self.max_requests = limits.max_requests
        self.max_runtime_s = limits.max_runtime_min * 60
        self._clock = clock
        self._started = clock()
        self.used = 0
        self._lock = threading.Lock()

    @property
    def elapsed_s(self) -> float:
        return self._clock() - self._started

    def acquire(self, *, cleanup: bool = False) -> None:
        with self._lock:
            if not cleanup:
                if self.used >= self.max_requests:
                    raise BudgetExceededError(f"request budget of {self.max_requests} spent")
                if self.elapsed_s >= self.max_runtime_s:
                    raise BudgetExceededError(f"runtime budget of {self.max_runtime_s / 60:g} min spent")
            self.used += 1


class KillSwitch:
    """Stops a run. Triggered by ``stop()``, Ctrl+C (``install_sigint``) or a stop file.

    The stop file lets the owner halt a run from outside the process: create the
    file (e.g. ``runs/<id>/STOP``) and the next request is refused.
    """

    def __init__(self, stop_file: Path | None = None):
        self._event = threading.Event()
        self._reason: str | None = None
        self.stop_file = stop_file

    def stop(self, reason: str = "stopped by operator") -> None:
        if not self._event.is_set():
            self._reason = reason
            self._event.set()

    @property
    def stopped(self) -> bool:
        if not self._event.is_set() and self.stop_file is not None and self.stop_file.exists():
            self.stop(f"stop file {self.stop_file} found")
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        return self._reason

    def check(self, *, cleanup: bool = False) -> None:
        if self.stopped and not cleanup:
            raise RunStoppedError(self._reason or "run stopped")

    def install_sigint(self) -> None:
        """First Ctrl+C stops the run gracefully (cleanup still runs); a second one exits."""
        previous = signal.getsignal(signal.SIGINT)

        def handler(signum, frame):  # noqa: ANN001
            if self._event.is_set():
                signal.signal(signal.SIGINT, previous)
                raise KeyboardInterrupt
            self.stop("Ctrl+C")

        signal.signal(signal.SIGINT, handler)
