"""DNS pinning against rebinding.

Each allowed host is resolved once per run and every later connection goes to
that same IP. Without this, a host in scope could be re-pointed mid-run (DNS
rebinding) at an internal address the owner never authorized, such as a cloud
metadata service or an admin interface on the private network.

Internal addresses (private, shared, loopback, link-local, reserved, multicast,
unspecified, also inside an IPv6 address) are refused unless:

* the host is ``localhost`` or an IP literal written into ``allowed_hosts``
  (the operator named it explicitly), or
* the scope sets ``allow_internal_addresses: true`` (staging on a private network).

If a lookup returns several addresses and any of them is internal and not
allowed, the host is refused: mixed answers are a rebinding signature.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable

from seccheck.models.scope import Scope
from seccheck.safety.errors import OutOfScopeError

Resolver = Callable[[str], Awaitable[list[str]]]


async def system_resolver(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for family, *_rest, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in seen:
            seen.append(ip)
    # Prefer IPv4 first: more predictable for logs and for owners' firewall rules.
    return sorted(seen, key=lambda a: ":" in a)


# Shared address space (RFC 6598): carrier and cloud networks, including Alibaba Cloud's metadata service.
_SHARED = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _inner_ipv4(a: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address a gateway would connect to for this IPv6 address: mapped, 6to4 or NAT64."""
    if a in _NAT64:
        return ipaddress.IPv4Address(int(a) & 0xFFFFFFFF)
    return a.ipv4_mapped or a.sixtofour


def is_internal(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address) and (inner := _inner_ipv4(a)) is not None:
        a = inner
    if a.version == 4 and a in _SHARED:
        return True
    return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified


def _ip_literal(host: str) -> str | None:
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return None


class AddressPinner:
    def __init__(self, scope: Scope, resolver: Resolver | None = None):
        self._allow_internal = scope.allow_internal_addresses
        self._resolver = resolver or system_resolver
        self._pins: dict[str, str] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def pinned(self, host: str) -> str | None:
        return self._pins.get(host.lower().rstrip("."))

    async def pin(self, host: str) -> str:
        """Return the IP to connect to for ``host`` (already scope-checked). Raises OutOfScopeError."""
        host = host.lower().rstrip(".")
        if host in self._pins:
            return self._pins[host]
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            if host in self._pins:
                return self._pins[host]
            ip = await self._decide(host)
            self._pins[host] = ip
            return ip

    async def _decide(self, host: str) -> str:
        literal = _ip_literal(host)
        if literal is not None:
            return literal  # named explicitly in allowed_hosts by the operator
        try:
            ips = await self._resolver(host)
        except OSError as e:
            raise OutOfScopeError(f"{host}: does not resolve ({e})") from None
        if not ips:
            raise OutOfScopeError(f"{host}: does not resolve")
        internal_ok = self._allow_internal or host == "localhost"
        bad = [ip for ip in ips if is_internal(ip)]
        if bad and not internal_ok:
            raise OutOfScopeError(
                f"{host} resolves to internal address {', '.join(bad)} "
                "(DNS-rebinding protection; set allow_internal_addresses for a private staging network)"
            )
        return ips[0]
