"""C1 recon and exposure, the passive part (B8): C1.1, C1.3, C1.4, C1.5, C1.8.

All HTTP requests are GETs for paths a visitor could type. Many sites answer
every unknown path with the same page (single-page apps, soft 404s), so each
probe is compared with the answer for a random path that can't exist
(``catch_all``); only responses that differ and match a content signature
count. C1.8 only opens a TCP connection and reads what the service says
first; nothing is sent, so no gate permit is needed.

C1.2 (versions, nuclei) is in ``seccheck.checks.nuclei``. C1.6 (subdomains)
and C1.7 (cloud buckets) need lookups outside the scope and come later.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from seccheck.checks._common import CatchAll, ProbeModule, catch_all, fetch, join, record, target
from seccheck.checks.base import FindingDraft, NotApplicableError, RunContext
from seccheck.models.findings import Severity
from seccheck.safety import OutOfScopeError, ScopedTcp

# -- C1.1 signatures ---------------------------------------------------------------------


def _text(r: httpx.Response, limit: int = 200_000) -> str:
    try:
        return r.text[:limit]
    except UnicodeDecodeError:
        return ""


def _not_html(r: httpx.Response) -> bool:
    head = r.content[:512].lstrip().lower()
    return "html" not in r.headers.get("content-type", "").lower() and not head.startswith((b"<!doctype", b"<html"))


def _re(pattern: str, flags: int = 0) -> Callable[[httpx.Response], bool]:
    rx = re.compile(pattern, flags)
    return lambda r: bool(rx.search(_text(r)))


def _magic(*prefixes: bytes) -> Callable[[httpx.Response], bool]:
    return lambda r: r.content.startswith(prefixes)


def _env(r: httpx.Response) -> bool:
    lines = [ln for ln in _text(r).splitlines() if re.match(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{1,60}\s*=", ln)]
    return _not_html(r) and len(lines) >= 2


def _all(*tests: Callable[[httpx.Response], bool]) -> Callable[[httpx.Response], bool]:
    return lambda r: all(t(r) for t in tests)


@dataclass(frozen=True)
class Exposure:
    path: str
    kind: str  # vcs, config, backup, debug, api_docs, admin
    test: Callable[[httpx.Response], bool]
    severity: Severity
    statuses: tuple[int, ...] = (200,)


_SQL = _re(r"(?i)\b(CREATE TABLE|INSERT INTO|DROP TABLE)\b")
_ARCHIVE = _magic(b"PK\x03\x04", b"\x1f\x8b", b"Rar!", b"7z\xbc\xaf")
_ADMIN = _re(r"(?i)\b(admin|administrator|log ?in|sign ?in|password|dashboard|phpmyadmin|adminer)\b")

EXPOSURES: tuple[Exposure, ...] = (
    Exposure("/.git/HEAD", "vcs", _re(r"^ref: refs/|^[0-9a-f]{40}\s*$", re.M), Severity.HIGH),
    Exposure("/.git/config", "vcs", _re(r"^\[core\]", re.M), Severity.HIGH),
    Exposure("/.svn/entries", "vcs", _all(_not_html, _re(r"^\d+\s*$|^dir\s*$", re.M)), Severity.HIGH),
    Exposure("/.hg/hgrc", "vcs", _re(r"^\[paths\]", re.M), Severity.HIGH),
    Exposure("/.DS_Store", "vcs", _magic(b"\x00\x00\x00\x01Bud1"), Severity.LOW),
    Exposure("/.env", "config", _env, Severity.HIGH),
    Exposure("/.env.local", "config", _env, Severity.HIGH),
    Exposure("/.env.production", "config", _env, Severity.HIGH),
    Exposure("/.htpasswd", "config", _all(_not_html, _re(r"^[\w.-]+:\$?[\w./$]{10,}", re.M)), Severity.HIGH),
    Exposure("/.npmrc", "config", _re(r"_authToken|_auth\s*="), Severity.HIGH),
    Exposure("/.aws/credentials", "config", _re(r"aws_access_key_id"), Severity.HIGH),
    Exposure("/web.config", "config", _re(r"<configuration"), Severity.MEDIUM),
    Exposure("/docker-compose.yml", "config", _all(_not_html, _re(r"^services:", re.M)), Severity.MEDIUM),
    Exposure("/wp-config.php.bak", "config", _re(r"DB_PASSWORD"), Severity.HIGH),
    *(Exposure(p, "backup", _all(_not_html, _SQL), Severity.HIGH)
      for p in ("/backup.sql", "/dump.sql", "/db.sql", "/database.sql", "/data.sql")),
    *(Exposure(p, "backup", _ARCHIVE, Severity.HIGH)
      for p in ("/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip", "/backup.tgz")),
    Exposure("/phpinfo.php", "debug", _re(r"phpinfo\(\)|<title>PHP \d"), Severity.MEDIUM),
    Exposure("/info.php", "debug", _re(r"phpinfo\(\)|<title>PHP \d"), Severity.MEDIUM),
    Exposure("/server-status", "debug", _re(r"Apache Server Status"), Severity.MEDIUM),
    Exposure("/server-info", "debug", _re(r"Apache Server Information"), Severity.MEDIUM),
    Exposure("/actuator/env", "debug", _re(r'"propertySources"|"activeProfiles"'), Severity.HIGH),
    Exposure("/actuator", "debug", _re(r'"_links"\s*:'), Severity.LOW),
    Exposure("/debug/pprof/", "debug", _re(r"pprof|goroutine"), Severity.MEDIUM),
    Exposure("/metrics", "debug", _all(_not_html, _re(r"^# (HELP|TYPE) ", re.M)), Severity.MEDIUM),
    Exposure("/_profiler", "debug", _re(r"Symfony Profiler"), Severity.MEDIUM),
    Exposure("/elmah.axd", "debug", _re(r"Error Log for"), Severity.MEDIUM),
    Exposure("/console", "debug", _re(r"Werkzeug|Interactive Console"), Severity.HIGH),
    *(Exposure(p, "api_docs", _re(r"(?i)swagger|openapi"), Severity.LOW)
      for p in ("/api-docs/", "/swagger-ui.html", "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
                "/swagger/", "/api/swagger.json")),
    *(Exposure(p, "admin", _ADMIN, Severity.LOW, (200, 401))
      for p in ("/admin", "/administrator/", "/wp-admin/", "/phpmyadmin/", "/adminer.php", "/manager/html")),
)  # fmt: skip

LISTING_DIRS = ("/ftp", "/backup/", "/backups/", "/uploads/", "/files/", "/logs/", "/log/", "/tmp/", "/private/",
                "/support/logs", "/encryptionkeys", "/static/", "/assets/", "/data/", "/export/")  # fmt: skip
_LISTING_RE = re.compile(r"(?i)<title>\s*(index of|listing directory|directory listing for)\b")
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"'?#]+)["']""", re.I)
SENSITIVE_EXT = (".bak", ".sql", ".key", ".pem", ".kdbx", ".zip", ".tar", ".gz", ".env", ".log", ".old", ".pfx",
                 ".p12", ".db", ".sqlite", ".yml", ".yaml", ".conf", ".cfg", ".pyc", ".csv")  # fmt: skip

_KIND_TEXT = {
    "vcs": ("Source-control data is downloadable", "The full source code and its history (often with passwords and "
            "keys committed by mistake) can be downloaded.", "Block access to version-control folders on the web "
            "server, and deploy without them."),
    "config": ("Configuration file with secrets is downloadable", "Database passwords, API keys and other secrets "
               "can be read by anyone.", "Remove the file from the web root, block dot-files on the web server, and "
               "rotate every secret it contained."),
    "backup": ("Backup or database dump is downloadable", "Customer data, password hashes and source code can be "
               "downloaded in one file.", "Remove backups from the web root and store them off the server."),
    "debug": ("Debug or monitoring page is public", "Internal details (versions, paths, environment, traffic) help "
              "attackers, and some debug pages leak secrets or allow code execution.", "Turn debug pages off in "
              "production or restrict them to the internal network."),
    "api_docs": ("API documentation is public", "Attackers get a complete, up-to-date map of the API, including "
                 "admin operations.", "Publish API docs only if intended; otherwise restrict them to staff."),
    "admin": ("Admin interface is reachable from the internet", "The admin login can be attacked directly (default "
              "passwords, credential stuffing).", "Restrict admin interfaces by network (VPN, IP allow-list) and "
              "protect them with strong authentication."),
}


def _draft(title: str, sev: Severity, url: str, desc: str, impact: str, fix: str, ev: str, *tags: str,
           repro: tuple[str, ...] = ()) -> FindingDraft:  # fmt: skip
    return FindingDraft(title=title, severity=sev, url=url, description=desc, business_impact=impact,
                        recommendation=fix, evidence_ids=(ev,), tags=tags,
                        reproduction=repro or (f"GET {url}",))  # fmt: skip


# -- C1.3 secrets in client code -----------------------------------------------------------

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], Severity], ...] = (
    ("a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), Severity.HIGH),
    ("an AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.HIGH),
    ("a Stripe secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{10,}"), Severity.HIGH),
    ("a Stripe test secret key", re.compile(r"\b[sr]k_test_[A-Za-z0-9]{10,}"), Severity.MEDIUM),
    ("a GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"), Severity.HIGH),
    ("a Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), Severity.HIGH),
    ("a Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), Severity.LOW),
    ("a hard-coded secret", re.compile(
        r"""(?i)["']?\b(?:client_?secret|api_?secret|secret_?key|private_?key|access_?token|api_?key|password)["']?"""
        r"""\s*[:=]\s*["'](?=[^"']*\d)(?=[^"']*[A-Za-z])[^"'\s]{12,}["']"""), Severity.LOW),
)  # fmt: skip

# -- C1.5 verbose errors -------------------------------------------------------------------

ERROR_SIGNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Node.js stack trace", re.compile(r"\bat (?:[\w.$<>\[\] ]+ \()?(?:/|[A-Za-z]:\\)[^\s()<]+:\d+:\d+")),
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("Java stack trace", re.compile(r"\bat [\w$.]+\([\w$]+\.java:\d+\)")),
    (".NET error page", re.compile(r"Server Error in '/' Application|System\.\w+Exception")),
    ("PHP error with file path", re.compile(r"(?:Fatal error|Warning|Notice|Parse error):.{0,200} on line \d+")),
    ("SQL error", re.compile(r"SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax|PG::\w+Error|SQLITE_ERROR")),
    ("Django debug page", re.compile(r"You're seeing this error because you have <code>DEBUG = True")),
    ("Laravel/Whoops debug page", re.compile(r"Whoops! There was an error|Illuminate\\")),
    ("Spring Boot error page", re.compile(r"Whitelabel Error Page")),
)  # fmt: skip

SERVICES = {
    1433: "MS SQL", 3306: "MySQL / MariaDB", 5432: "PostgreSQL", 5601: "Kibana", 5672: "RabbitMQ (AMQP)",
    5984: "CouchDB", 6379: "Redis", 9042: "Cassandra", 9200: "Elasticsearch", 11211: "memcached",
    15672: "RabbitMQ management", 27017: "MongoDB",
}  # fmt: skip


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class ExposureModule(ProbeModule):
    check_ids = ("C1.1", "C1.3", "C1.4", "C1.5", "C1.8")

    def checks(self):
        return {
            "C1.1": (self._exposure_targets, self._exposure),
            "C1.3": (self._script_targets, self._secrets),
            "C1.4": (self._hidden_targets, self._hidden),
            "C1.5": (self._error_targets, self._errors),
            "C1.8": (self._service_targets, self._service),
        }

    async def _differs(self, rc: RunContext, check_id: str, url: str, r: httpx.Response) -> bool:
        suffix = "." + p.rsplit(".", 1)[1] if "." in (p := urlsplit(url).path.rsplit("/", 1)[-1]) else ""
        ca: CatchAll = await catch_all(rc, check_id, target(rc), suffix=suffix)
        return not ca.matches(r)

    # -- C1.1 exposed files, listings, source maps ----------------------------------------

    async def _exposure_targets(self, check_id: str, rc: RunContext) -> list[str]:
        base = target(rc)
        urls = [join(base, e.path) for e in EXPOSURES] + [join(base, d) for d in LISTING_DIRS]
        for s in rc.sitemap.scripts[:10]:
            urls.append(s.url.split("?")[0] + ".map")
        return urls

    async def _exposure(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        path = urlsplit(url).path
        r = await fetch(rc, check_id, url, follow=False)
        if r is None:
            return []
        if 300 <= r.status_code < 400 and r.headers.get("location"):
            loc = r.headers["location"]
            if urlsplit(loc).netloc in ("", urlsplit(url).netloc) and urlsplit(loc).path.rstrip("/") == path.rstrip("/"):
                r = await fetch(rc, check_id, join(url, urlsplit(loc).path)) or r  # /dir -> /dir/
        if r.status_code not in (200, 401) or not await self._differs(rc, check_id, url, r):
            return []

        if path.endswith(".map"):
            if r.status_code == 200 and _re(r'"mappings"\s*:')(r) and _re(r'"sources"\s*:')(r):
                return [_draft(
                    "JavaScript source map is public", Severity.LOW, url,
                    "The source map for a production script can be downloaded, which rebuilds the original source code "
                    "with comments and file names.",
                    "Attackers can read the front-end code as written, which makes finding weaknesses and hidden API "
                    "calls easier.", "Don't deploy .map files, or serve them only to staff.",
                    record(rc, check_id, r, f"source map {path}"), "source_map",
                )]  # fmt: skip
            return []

        if r.status_code == 200 and _LISTING_RE.search(_text(r, 20_000)):
            names = sorted({h.rstrip("/").rsplit("/", 1)[-1] for h in _HREF_RE.findall(_text(r))} - {"", ".", ".."})
            risky = [n for n in names if n.lower().endswith(SENSITIVE_EXT)]
            listed = ", ".join(risky[:15]) + (" ..." if len(risky) > 15 else "")
            return [_draft(
                f"Directory listing is on: {path}", Severity.HIGH if risky else Severity.MEDIUM, url,
                f"The server lists the contents of {path} ({len(names)} entries)."
                + (f" It includes files that look sensitive: {listed}." if risky else ""),
                "Anyone can browse and download files that were never meant to be linked, such as backups, keys "
                "and internal documents.",
                "Turn off directory listing on the web server and move private files out of the web root.",
                record(rc, check_id, r, f"listing {path}"), "directory_listing",
            )]  # fmt: skip

        for e in EXPOSURES:
            if e.path == path and r.status_code in e.statuses:
                if not e.test(r) and not (e.kind == "admin" and r.status_code == 401):
                    return []
                title, impact, fix = _KIND_TEXT[e.kind]
                tags = ("admin_panel_exposed",) if e.kind == "admin" else (f"exposed_{e.kind}",)
                return [_draft(
                    f"{title}: {path}", e.severity, url,
                    f"GET {path} returned {r.status_code} with content that matches {e.kind.replace('_', ' ')} "
                    "(not the site's normal page for unknown paths).",
                    impact, fix, record(rc, check_id, r, f"exposed {path}"), *tags,
                )]  # fmt: skip
        return []

    # -- C1.3 secrets in client code ------------------------------------------------------

    async def _script_targets(self, check_id: str, rc: RunContext) -> list[str]:
        own = set(rc.scope.allowed_hosts)
        urls = [target(rc)]
        urls += [s.url for s in rc.sitemap.scripts if (urlsplit(s.url).hostname or "") in own]
        return urls[:26]

    async def _secrets(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or r.status_code != 200 or len(r.content) > 8 * 1024 * 1024:
            return []
        text = _text(r, 8 * 1024 * 1024)
        out = []
        for what, rx, sev in SECRET_PATTERNS:
            hits = rx.findall(text)
            if not hits:
                continue
            # The value itself never goes into the finding; the evidence note is redacted at capture.
            m = rx.search(text)
            assert m is not None
            line = text.count("\n", 0, m.start()) + 1
            snippet = text[max(0, m.start() - 60): m.end() + 20].replace("\n", " ")
            ev = rc.evidence.record_note(f"{what} in {url} (line {line}): {snippet}", check_id=check_id,
                                         label=f"secret in {urlsplit(url).path}", matches=len(hits))  # fmt: skip
            out.append(_draft(
                f"Client-side code contains {what}", sev, url,
                f"{len(hits)} match(es) for {what} in code every visitor downloads (first at line {line}). "
                "The value is not repeated here; the evidence holds a redacted excerpt.",
                "Anyone can copy the key and use it with the owner's account: costs, data access, or sending as "
                "the business, depending on the key.",
                "Remove the secret from client code, rotate it now, and move the call that needs it to the server.",
                ev, "client_secret", repro=(f"GET {url}", f"Search for {what} near line {line}."),
            ))  # fmt: skip
        return out

    # -- C1.4 hidden and old endpoints ----------------------------------------------------

    async def _hidden_targets(self, check_id: str, rc: RunContext) -> list[str]:
        base = target(rc)
        urls = []
        for path in rc.sitemap.robots_disallow:
            if "*" not in path and "$" not in path and path not in ("/", ""):
                urls.append(join(base, path))
        for e in rc.sitemap.endpoints:
            m = re.search(r"/v(\d+)/", e.path)
            if m and int(m.group(1)) > 1 and "{" not in e.path:
                for old in range(int(m.group(1)) - 1, 0, -1):
                    urls.append(join(base, e.path.replace(m.group(0), f"/v{old}/", 1)))
        return urls[:20]

    async def _hidden(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or r.status_code != 200 or not await self._differs(rc, check_id, url, r):
            return []
        path = urlsplit(url).path
        if path.rstrip("/") in {p.rstrip("/") for p in rc.sitemap.robots_disallow}:
            return [_draft(
                f"Path hidden in robots.txt is reachable: {path}", Severity.LOW, url,
                f"robots.txt asks search engines not to index {path}, which tells everyone it exists, and it answers "
                "without a login.",
                "robots.txt is a public list of what the owner would rather not show; attackers read it first.",
                "Protect private paths with authentication instead of hiding them; keep robots.txt for SEO only.",
                record(rc, check_id, r, f"robots path {path}"), "robots_path",
            )]  # fmt: skip
        return [_draft(
            f"Older API version still answers: {path}", Severity.LOW, url,
            "An older version of a versioned API endpoint is still live next to the current one.",
            "Old API versions often miss fixes and checks the new one has.",
            "Retire old API versions, or give them the same protections as the current one.",
            record(rc, check_id, r, f"old API {path}"), "old_api_version",
        )]  # fmt: skip

    # -- C1.5 verbose errors --------------------------------------------------------------

    async def _error_targets(self, check_id: str, rc: RunContext) -> list[str]:
        base = target(rc)
        token = secrets.token_hex(4)
        prefixes = {"/"}
        for e in rc.sitemap.api_endpoints():
            seg = e.path.strip("/").split("/", 1)[0]
            if seg and "{" not in seg:
                prefixes.add(f"/{seg}/")
        return [join(base, f"{p}seccheck-missing-{token}") for p in sorted(prefixes)][:6]

    async def _errors(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None:
            return []
        text = _text(r)
        signs = [name for name, rx in ERROR_SIGNS if len(rx.findall(text)) >= (2 if "stack" in name else 1)]
        if not signs:
            return []
        prefix = urlsplit(url).path.rsplit("/", 1)[0] + "/"
        return [_draft(
            f"Error page reveals internals under {prefix}", Severity.MEDIUM, url,
            f"Requesting a path that doesn't exist returned {r.status_code} with: {', '.join(signs)}.",
            "Stack traces and error details reveal file paths, framework versions and code structure, which make "
            "other attacks easier.",
            "Show a generic error page in production and log the details on the server only.",
            record(rc, check_id, r, f"error page {prefix}"), "verbose_errors",
            repro=(f"GET {prefix}<any missing name>", "The response contains a stack trace or debug details."),
        )]  # fmt: skip

    # -- C1.8 open services ---------------------------------------------------------------

    async def _service_targets(self, check_id: str, rc: RunContext) -> list[str]:
        hosts = [h for h in rc.scope.allowed_hosts if not _is_loopback(h)]
        if not hosts:
            raise NotApplicableError(
                "every allowed host is this machine (loopback); exposure to the internet is judged on the deployed site"
            )
        return [f"tcp://{h}:{p}" for h in hosts for p in sorted(SERVICES)]

    async def _service(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port or 0
        try:
            banner = await ScopedTcp(rc.safety).probe(host, port, check_id=check_id, timeout=3.0, max_read=512)
        except (OutOfScopeError, OSError, TimeoutError):
            return []
        name = SERVICES.get(port, f"port {port}")
        shown = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in banner.decode("latin-1"))[:200]
        ev = rc.evidence.record_note(f"TCP {host}:{port} accepted a connection; first bytes: {shown!r}",
                                     check_id=check_id, label=f"open {name}")  # fmt: skip
        return [_draft(
            f"{name} port is reachable: {host}:{port}", Severity.MEDIUM, url,
            f"{host} accepts connections on port {port} ({name}) from the internet"
            + (f"; it answered with {len(banner)} bytes before anything was sent." if banner else ".")
            + " Whether it needs a password was not tested (that needs a probe request and the expert's approval).",
            "Databases and caches open to the internet are a leading cause of mass data leaks and ransom attacks.",
            f"Close port {port} to the internet with a firewall; let only the application servers reach it.",
            ev, "open_service", repro=(f"Connect to {host}:{port} with a TCP client (e.g. nc {host} {port}).",),
        )]  # fmt: skip
