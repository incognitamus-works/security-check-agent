import asyncio

import pytest

from seccheck.safety.dns import AddressPinner, is_internal
from seccheck.safety.errors import OutOfScopeError
from tests.conftest import FakeResolver, make_scope


def pin(scope, host, table):
    return asyncio.run(AddressPinner(scope, FakeResolver(table)).pin(host))


@pytest.mark.parametrize(
    "ip",
    ["10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "fe80::1",
     "fc00::1", "::ffff:10.0.0.1", "224.0.0.1"],
)  # fmt: skip
def test_internal(ip):
    assert is_internal(ip)


@pytest.mark.parametrize("ip", ["93.184.215.14", "8.8.8.8", "2606:4700::1111"])
def test_public(ip):
    assert not is_internal(ip)


def test_public_resolution_pinned():
    assert pin(make_scope(), "shop.test", {"shop.test": ["93.184.215.14"]}) == "93.184.215.14"


def test_internal_resolution_refused():
    with pytest.raises(OutOfScopeError, match="internal"):
        pin(make_scope(), "shop.test", {"shop.test": ["192.168.0.10"]})


def test_mixed_answers_refused():
    with pytest.raises(OutOfScopeError, match="127.0.0.1"):
        pin(make_scope(), "shop.test", {"shop.test": ["93.184.215.14", "127.0.0.1"]})


def test_internal_allowed_when_scope_says_so():
    scope = make_scope(allow_internal_addresses=True)
    assert pin(scope, "shop.test", {"shop.test": ["10.0.0.5"]}) == "10.0.0.5"


def test_localhost_and_ip_literals_are_explicit():
    scope = make_scope("http://localhost:3000", allowed_hosts=["localhost", "127.0.0.1"])
    assert pin(scope, "localhost", {"localhost": ["127.0.0.1"]}) == "127.0.0.1"
    assert pin(scope, "127.0.0.1", {}) == "127.0.0.1"  # literal: no lookup


def test_unresolvable_refused():
    with pytest.raises(OutOfScopeError, match="does not resolve"):
        pin(make_scope(), "shop.test", {})


def test_concurrent_pins_resolve_once():
    res = FakeResolver({"shop.test": ["93.184.215.14"]})
    p = AddressPinner(make_scope(), res)

    async def go():
        return await asyncio.gather(*(p.pin("shop.test") for _ in range(5)))

    assert set(asyncio.run(go())) == {"93.184.215.14"}
    assert res.calls == ["shop.test"]
