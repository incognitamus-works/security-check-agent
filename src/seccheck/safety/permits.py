"""Permits: the link between the do-no-harm gate and the network layer.

Every request that could change something (a method other than GET/HEAD/OPTIONS,
a destructive-looking URL, or a raw TCP probe that sends bytes) must match a
permit, or the network layer refuses it. Only the gate issues permits, and only
after the action was classified safe or approved by the expert. A permit is for
one exact method + URL, is used up after ``uses`` requests, and expires.

So a check module that forgets to ask the gate, or a redirect that turns an
approved POST into a POST somewhere else, is refused in code.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from seccheck.safety.harm import SAFE_METHODS, looks_destructive
from seccheck.safety.limits import Clock

PermitKey = tuple[str, str, str, int, str, str]

_DEFAULT_PORT = {"http": 80, "https": 443}


def permit_key(method: str, url: str) -> PermitKey:
    """Canonical (method, scheme, host, port, path, query) so the gate and the network agree on 'the same request'."""
    method = method.upper()
    if url.lower().startswith(("http://", "https://")):
        url = str(httpx.URL(url))  # same percent-encoding the httpx client and the proxy's re-parse produce
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port or _DEFAULT_PORT.get(scheme, 0)
    return (method, scheme, host, port, parts.path or "/", parts.query)


# Headers that ask a framework to treat the request as another method.
OVERRIDE_HEADERS = ("x-http-method-override", "x-http-method", "x-method-override")


def needs_permit(method: str, url: str, headers: Mapping[str, str] | None = None) -> bool:
    """``headers`` must look names up case-insensitively (httpx's and mitmproxy's do)."""
    if method.upper() not in SAFE_METHODS or looks_destructive(url):
        return True
    asked = [headers[h].strip().upper() for h in OVERRIDE_HEADERS if h in headers] if headers is not None else []
    return any(m not in SAFE_METHODS for m in asked)


@dataclass
class Permit:
    check_id: str
    gate_event_id: int  # the audit row that classified / approved this action
    uses_left: int
    expires_at: float


class PermitBook:
    def __init__(self, clock: Clock = time.monotonic, ttl_s: float = 600.0):
        self._clock = clock
        self._ttl = ttl_s
        self._permits: dict[PermitKey, list[Permit]] = {}
        self._lock = threading.Lock()

    def grant(self, method: str, url: str, *, check_id: str, gate_event_id: int, uses: int = 1) -> None:
        key = permit_key(method, url)
        p = Permit(check_id, gate_event_id, uses, self._clock() + self._ttl)
        with self._lock:
            self._permits.setdefault(key, []).append(p)

    def consume(self, method: str, url: str) -> Permit | None:
        """Use one request of a matching, unexpired permit. None means: refuse the request."""
        key = permit_key(method, url)
        now = self._clock()
        with self._lock:
            live = [p for p in self._permits.get(key, []) if p.expires_at > now and p.uses_left > 0]
            if not live:
                self._permits.pop(key, None)
                return None
            p = live[0]
            p.uses_left -= 1
            self._permits[key] = [q for q in live if q.uses_left > 0]
            return p

    def revoke_all(self) -> None:
        with self._lock:
            self._permits.clear()
