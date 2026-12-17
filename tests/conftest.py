from __future__ import annotations

from collections.abc import Callable

import pytest

from seccheck.models.scope import Scope
from seccheck.safety import SafetyContext


def make_scope(target: str = "https://shop.test", **overrides) -> Scope:
    data = {
        "target": target,
        "environment": "staging",
        "authorization": {"owner": "Test Owner", "reference": "test-permission.pdf", "valid_until": "2099-01-01"},
        "allowed_hosts": ["shop.test", "api.shop.test", "127.0.0.1"],
        "excluded_paths": ["/admin/delete-all", "/logout"],
        "limits": {"rps": 50, "max_requests": 1000, "max_runtime_min": 60},
    }
    data.update(overrides)
    return Scope.model_validate(data)


async def _no_sleep(_s: float) -> None:
    return None


# Fake DNS so tests never touch the network. 93.184.215.14 is just a public address.
FAKE_DNS: dict[str, list[str]] = {
    "shop.test": ["93.184.215.14"],
    "api.shop.test": ["93.184.215.15"],
    "lab.test": ["127.0.0.1"],
    "rebind.test": ["127.0.0.1"],
}


class FakeResolver:
    def __init__(self, table: dict[str, list[str]] | None = None):
        self.table = dict(FAKE_DNS if table is None else table)
        self.calls: list[str] = []

    async def __call__(self, host: str) -> list[str]:
        self.calls.append(host)
        if host not in self.table:
            raise OSError(f"no such host {host}")
        return self.table[host]


@pytest.fixture
def scope() -> Scope:
    return make_scope()


@pytest.fixture
def ctx_factory(tmp_path) -> Callable[..., SafetyContext]:
    made: list[SafetyContext] = []

    def factory(scope: Scope | None = None, **kw) -> SafetyContext:
        kw.setdefault("sleep", _no_sleep)
        kw.setdefault("resolver", FakeResolver())
        c = SafetyContext.create(scope or make_scope(), runs_dir=tmp_path / "runs", run_id=f"t{len(made)}", **kw)
        made.append(c)
        return c

    yield factory
    for c in made:
        c.audit.close()
