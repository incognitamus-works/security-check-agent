"""The site map recon produces (A2), and the ``SiteFacts`` the planner reads from it.

Saved as ``runs/<run_id>/sitemap.json``. URLs in it are redacted the same way
as evidence (B5), form fields are names and types only, and cookies are names
and flags only, so the file holds no secrets.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from seccheck.checks.applicability import Feature, SiteFacts


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Page(_M):
    url: str
    status: int | None = None
    title: str = ""
    content_type: str = ""
    depth: int = 0
    via: str = "link"  # start | link | route | sitemap | redirect
    logged_in: bool = False  # first seen in the logged-in crawl
    status_logged_in: int | None = None  # status in the logged-in crawl, if it was visited there


class FormField(_M):
    name: str
    type: str
    required: bool = False
    hint: str = ""


class Form(_M):
    page: str
    action: str | None  # None: inputs outside any <form> (typical in single-page apps)
    method: str
    button: str = ""  # what its first submit button says
    explicit_method: bool = False  # the HTML names the method; if not, a script usually sends the form
    fields: list[FormField] = Field(default_factory=list)
    enctype: str = ""
    kinds: list[str] = Field(default_factory=list)  # login, registration, password_reset, search, upload, ...


class Endpoint(_M):
    method: str | None  # None when only the path is known (e.g. from a JS string)
    path: str  # template: numeric ids -> {id}, long tokens -> {token}, JS expressions -> {param}
    host: str
    query_params: list[str] = Field(default_factory=list)
    body_params: list[str] = Field(default_factory=list)  # field names of a POST form
    body_values: dict[str, str] = Field(default_factory=dict)  # field -> the word the site's script always sends in it
    api: bool = False
    sources: list[str] = Field(default_factory=list)  # xhr, js, form, html, robots, sitemap
    statuses: list[int] = Field(default_factory=list)
    content_types: list[str] = Field(default_factory=list)
    examples: list[str] = Field(default_factory=list)  # up to 3 redacted URLs seen
    logged_in: bool = False  # first seen in the logged-in crawl

    @property
    def key(self) -> tuple[str | None, str, str]:
        return (self.method, self.host, self.path)

    def label(self) -> str:
        return f"{self.method or '*'} {self.path}"


class Script(_M):
    url: str
    bytes: int = 0
    sha256: str = ""
    endpoints: int = 0
    routes: int = 0


class CookieInfo(_M):
    name: str
    domain: str = ""
    path: str = "/"
    secure: bool = False
    http_only: bool = False
    same_site: str = ""
    seen_on: str = ""


class Tech(_M):
    name: str
    evidence: str


class OAuthLink(_M):
    """An address that starts a sign-in with another service: the provider's own, or one of ours that leads there."""

    url: str
    source: str  # link: complete, from a page | redirect: ours, leads to a provider | js: may be only the first part


class Flow(_M):
    kind: str  # login, registration, password_reset, otp, oauth, basket, checkout, payment, coupon
    pages: list[str] = Field(default_factory=list)
    routes: list[str] = Field(default_factory=list)
    endpoints: list[str] = Field(default_factory=list)  # "METHOD /path"
    forms: list[str] = Field(default_factory=list)  # "page -> action"


class Skipped(_M):
    url: str
    reason: str


class SiteMap(_M):
    target: str
    run_id: str
    started_at: datetime
    finished_at: datetime | None = None
    mode: str = "http"  # http | browser
    logged_in: bool = False  # a second crawl was done, signed in as a user test account
    pages: list[Page] = Field(default_factory=list)
    routes: list[str] = Field(default_factory=list)  # client-side routes, as URLs
    forms: list[Form] = Field(default_factory=list)
    endpoints: list[Endpoint] = Field(default_factory=list)
    scripts: list[Script] = Field(default_factory=list)
    cookies: list[CookieInfo] = Field(default_factory=list)
    tech: list[Tech] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    features: dict[str, list[str]] = Field(default_factory=dict)  # Feature name -> reasons
    flows: list[Flow] = Field(default_factory=list)
    oauth_links: list[OAuthLink] = Field(default_factory=list)
    robots_disallow: list[str] = Field(default_factory=list)
    external_hosts: list[str] = Field(default_factory=list)
    skipped: list[Skipped] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    languages: dict[str, int] = Field(default_factory=dict)  # language code -> pages in it; "unknown" if it can't be told

    def facts(self) -> SiteFacts:
        return SiteFacts(
            features=frozenset(Feature[name] for name in self.features),
            platforms=frozenset(self.platforms),
        )

    def flow(self, kind: str) -> Flow | None:
        return next((f for f in self.flows if f.kind == kind), None)

    def api_endpoints(self) -> list[Endpoint]:
        return [e for e in self.endpoints if e.api]

    def login_only_pages(self) -> list[Page]:
        """Pages that only turned up, or only opened, after logging in."""
        return [p for p in self.pages if p.logged_in or (
            (p.status or 0) >= 400 and p.status_logged_in is not None and p.status_logged_in < 400)]  # fmt: skip

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: str | Path) -> SiteMap:
        return cls.model_validate_json(Path(path).read_text(encoding="utf-8"))


# -- endpoint templates ---------------------------------------------------------------

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_TOKENISH_RE = re.compile(r"^(?=.*\d)[A-Za-z0-9_\-]{16,}$")


def template_path(path: str) -> str:
    """/api/Products/42 -> /api/Products/{id}; uuids and long tokens too, so one endpoint isn't listed per id."""
    out = []
    for seg in path.split("/"):
        if seg in ("null", "undefined", "NaN"):  # an id the page didn't have (not logged in)
            out.append("{param}")
        elif seg.isdigit():
            out.append("{id}")
        elif _UUID_RE.match(seg):
            out.append("{uuid}")
        elif _TOKENISH_RE.match(seg) or seg.startswith("[REDACTED:"):
            out.append("{token}")
        else:
            out.append(seg)
    path = "/".join(out) or "/"
    return path.rstrip("/") if len(path) > 1 else path  # /api/Challenges/ == /api/Challenges


def split_url(url: str) -> tuple[str, str, list[str]]:
    """(host[:port], templated path, query parameter names)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    names = list(dict.fromkeys(k for k, _ in parse_qsl(parts.query, keep_blank_values=True)))
    return host, template_path(parts.path or "/"), names
