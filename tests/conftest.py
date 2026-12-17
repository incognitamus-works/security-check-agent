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


@pytest.fixture
def scope() -> Scope:
    return make_scope()


@pytest.fixture
def ctx_factory(tmp_path) -> Callable[..., SafetyContext]:
    made: list[SafetyContext] = []

    def factory(scope: Scope | None = None, **kw) -> SafetyContext:
        kw.setdefault("sleep", _no_sleep)
        c = SafetyContext.create(scope or make_scope(), runs_dir=tmp_path / "runs", run_id=f"t{len(made)}", **kw)
        made.append(c)
        return c

    yield factory
    for c in made:
        c.audit.close()
