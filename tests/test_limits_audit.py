import asyncio
import sqlite3

import pytest

from seccheck.models.scope import Limits
from seccheck.safety import AuditLog, Budget, BudgetExceededError, KillSwitch, RateLimiter, RunStoppedError, redact_url
from tests.conftest import make_scope


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def test_rate_limiter_spaces_requests():
    clock = FakeClock()
    delays: list[float] = []

    async def sleep(s):
        delays.append(s)

    async def go():
        rl = RateLimiter(2, clock=clock, sleep=sleep)
        for _ in range(3):
            await rl.wait()
        clock.t = 10  # long pause: no catching up with a burst
        await rl.wait()
        await rl.wait()

    asyncio.run(go())
    assert delays == [0.5, 1.0, 0.5]


def test_rate_limiter_concurrent_callers_share_the_limit():
    clock = FakeClock()
    delays: list[float] = []

    async def sleep(s):
        delays.append(s)

    async def go():
        rl = RateLimiter(4, clock=clock, sleep=sleep)
        await asyncio.gather(*(rl.wait() for _ in range(4)))

    asyncio.run(go())
    assert sorted(delays) == [0.25, 0.5, 0.75]


def test_budget_requests_and_cleanup():
    b = Budget(Limits(max_requests=2))
    b.acquire()
    b.acquire()
    with pytest.raises(BudgetExceededError):
        b.acquire()
    b.acquire(cleanup=True)  # refunds still go out
    assert b.used == 3


def test_budget_runtime():
    clock = FakeClock()
    b = Budget(Limits(max_runtime_min=1), clock=clock)
    b.acquire()
    clock.t = 61
    with pytest.raises(BudgetExceededError, match="runtime"):
        b.acquire()


def test_kill_switch(tmp_path):
    k = KillSwitch(stop_file=tmp_path / "STOP")
    k.check()
    (tmp_path / "STOP").touch()
    with pytest.raises(RunStoppedError, match="stop file"):
        k.check()
    k.check(cleanup=True)
    assert k.stopped


def test_audit_append_only(tmp_path):
    log = AuditLog(tmp_path / "a.sqlite")
    log.start_run("r1", make_scope())
    eid = log.event("r1", "note", detail={"x": 1})
    for sql in (
        f"UPDATE events SET kind='x' WHERE id={eid}",
        f"DELETE FROM events WHERE id={eid}",
        "UPDATE runs SET target='x'",
        "DELETE FROM runs",
    ):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            log._db.execute(sql)
    assert [e["kind"] for e in log.events("r1")] == ["run_start", "note"]
    log.close()


def test_audit_survives_reopen(tmp_path):
    p = tmp_path / "a.sqlite"
    log = AuditLog(p)
    log.start_run("r1", make_scope())
    log.close()
    log = AuditLog(p)  # schema script is idempotent
    assert len(log.events("r1")) == 1
    log.close()


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://u:p@shop.test/a?b=1", "https://shop.test/a?b=1"),
        ("https://shop.test/reset?token=abc&lang=en", "https://shop.test/reset?token=REDACTED&lang=en"),
        ("https://shop.test/x?api_key=k&Session_ID=s&otp=1", "https://shop.test/x?api_key=REDACTED&Session_ID=REDACTED&otp=REDACTED"),
        ("https://shop.test:8443/p", "https://shop.test:8443/p"),
    ],
)
def test_redact_url(url, expected):
    assert redact_url(url) == expected
