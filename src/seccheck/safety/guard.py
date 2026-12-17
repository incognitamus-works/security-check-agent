"""Scope guard (R1): decides in code whether a URL or TCP endpoint may be contacted.

The guard is deliberately strict and conservative:

* Hosts must match ``allowed_hosts`` exactly (after lower-casing and dropping a
  trailing dot). No suffix matching, so ``evil-example.com`` never passes as
  ``example.com``.
* Only a fixed set of ports is allowed (web ports, the target's own port, and
  the service ports C1.8 probes).
* Excluded paths are compared after normalising the request path the way a
  lenient server might: percent-decoding until stable, backslashes to slashes,
  duplicate slashes collapsed, ``.``/``..`` resolved, ``;params`` stripped and
  case folded. So ``/Admin/%2e%2e/admin//Delete-All;x`` still hits
  ``/admin/delete-all``.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from seccheck.models.scope import Scope

WEB_PORTS = frozenset({80, 443, 8080, 8443})

# C1.8 service ports. Several of these also speak HTTP (Elasticsearch, Kibana,
# CouchDB, RabbitMQ management), so they are allowed for HTTP as well.
SERVICE_PORTS = frozenset({
    1433,   # MS SQL
    3306,   # MySQL / MariaDB
    5432,   # PostgreSQL
    5601,   # Kibana
    5672,   # RabbitMQ AMQP
    5984,   # CouchDB
    6379,   # Redis
    9042,   # Cassandra
    9200,   # Elasticsearch
    11211,  # memcached
    15672,  # RabbitMQ management
    27017,  # MongoDB
})  # fmt: skip

_SCHEME_PORT = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str | None = None

    def __bool__(self) -> bool:
        return self.allowed


ALLOW = Decision(True)


def _deny(reason: str) -> Decision:
    return Decision(False, reason)


def normalize_path(raw: str) -> str:
    """Normalise a URL path for exclusion matching. Never used to rewrite requests."""
    path = raw or "/"
    for _ in range(5):  # undo double/triple encoding such as %252e
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    path = path.replace("\\", "/")
    path = "/".join(seg.split(";", 1)[0] for seg in path.split("/"))
    while "//" in path:
        path = path.replace("//", "/")
    if not path.startswith("/"):
        path = "/" + path
    path = posixpath.normpath(path)
    if path.startswith("//"):  # normpath keeps a leading double slash
        path = "/" + path.lstrip("/")
    return path.casefold()


def _normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


class ScopeGuard:
    def __init__(self, scope: Scope):
        self._hosts = frozenset(scope.allowed_hosts)
        target = urlsplit(scope.target)
        self._ports = WEB_PORTS | SERVICE_PORTS | {target.port or _SCHEME_PORT[target.scheme]}
        self._excluded = tuple(normalize_path(p).rstrip("/") or "/" for p in scope.excluded_paths)

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return self._hosts

    def _check_host_port(self, host: str | None, port: int) -> Decision:
        if not host:
            return _deny("no host")
        host = _normalize_host(host)
        if host not in self._hosts:
            return _deny(f"host {host!r} is not in allowed_hosts")
        if port not in self._ports:
            return _deny(f"port {port} is not an allowed port")
        return ALLOW

    def check_url(self, url: str) -> Decision:
        """Check a URL string. Tools that have already parsed the URL (httpx) must use
        ``check_parts`` with *their* parse, so the guard judges exactly the host the
        library will connect to (no parser-differential bypass)."""
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as e:
            return _deny(f"unparseable URL: {e}")
        has_userinfo = parts.username is not None or parts.password is not None
        return self.check_parts(parts.scheme, parts.hostname, port, parts.path, has_userinfo=has_userinfo)

    def check_parts(
        self, scheme: str, host: str | None, port: int | None, path: str, *, has_userinfo: bool = False
    ) -> Decision:
        scheme = scheme.lower()
        if scheme not in _SCHEME_PORT:
            return _deny(f"scheme {scheme or '(none)'!r} is not allowed")
        if has_userinfo:
            return _deny("URLs with embedded credentials are not allowed")
        d = self._check_host_port(host, port or _SCHEME_PORT[scheme])
        if not d:
            return d
        norm = normalize_path(path.split("?", 1)[0])
        for ex in self._excluded:
            if ex == "/" or norm == ex or norm.startswith(ex + "/"):
                return _deny(f"path matches excluded path {ex!r}")
        return ALLOW

    def check_tcp(self, host: str, port: int) -> Decision:
        if not 0 < port < 65536:
            return _deny(f"invalid port {port}")
        return self._check_host_port(host, port)
