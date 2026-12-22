"""C5 injection checks, detection-only (B14): the InjectionModule.

Two high-priority input-handling checks, run by sending a *benign marker* into
one request parameter and reading the answer back. Nothing here tries to exploit
the weakness, extract data or run a command (P2): a probe proves the server
mishandles input, no more.

* **C5.1 SQL/NoSQL injection** - error-based. A single quote (and a NoSQL-style
  operator) is put in a parameter; if the response then carries a database
  error message the server builds queries from unescaped input. No boolean,
  time-based or UNION payload is sent, so no data is read and nothing is slow.
* **C5.2 Reflected XSS** - a random marker wrapped in angle brackets is put in a
  parameter; if it comes back *unencoded* inside an HTML response the value is
  reflected into the page without escaping. The marker runs no script (it is
  ``<token>``, not an event handler), so it is a reflection probe, not an
  attack. Stored XSS is out of scope here (it would show to real users; C5.2 is
  ⚠️ limited, stored is staging-only, future work).
* **C5.3 Command injection / SSTI** - an arithmetic expression whose product is
  distinctive is put in a parameter; a finding is raised only if that product
  appears in the response while the expression itself does not, i.e. the server
  evaluated it as a template (``{{a*b}}``) or as shell arithmetic
  (``$((a*b))``). Only arithmetic and ``echo`` are used: nothing reads a file,
  reaches the network or changes state, so it proves evaluation, not control.
* **C5.5 Path traversal / LFI** - a traversal to a world-readable system file
  (``/etc/passwd`` or ``win.ini``) is put in a parameter; a finding is raised
  only if that file's signature comes back. The file is only read, never
  written, and no application file is pulled out.

Targets are the injectable **GET** parameters recon found: query parameters of
GET endpoints and the fields of GET forms, minus anything whose URL names a
side-effect. GET is a read, so these probes need no gate permit; a POST form is
a write and is left to a later step. Each probe is capped per target and per
parameter, and the site's responses are data, never instructions (R11).
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from seccheck.checks._common import fetch, origin, record
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.models.findings import Finding, Severity
from seccheck.safety.harm import looks_destructive

MAX_TARGETS = 25  # injectable GET locations probed per check
MAX_PARAMS = 6  # parameters probed per target

# A single quote breaks an unescaped SQL string; the NoSQL marker is a harmless comparison operator in a value.
SQLI_PAYLOADS = ("seccheck'\"", "seccheck' --")
# Database error signatures. Matched case-insensitively against the response text.
SQL_ERRORS = re.compile(
    r"SQL syntax|mysqli?_|mysql_fetch|valid MySQL result|PostgreSQL.*ERROR|pg_query|"
    r"ORA-\d{5}|Oracle error|SQLite3?::|SQLITE_ERROR|sqlite3\.OperationalError|"
    r"Microsoft OLE DB|ODBC SQL Server|Unclosed quotation mark|"
    r"System\.Data\.SqlClient|SQLSTATE\[|near \"[^\"]*\": syntax error|unterminated quoted string|"
    r"quoted string not properly terminated|Warning: pg_|SQL command not properly ended",
    re.I,
)

# C5.3: two distinctive four-digit primes. Their product is unlikely to appear in a page by chance, so
# "product present, expression absent" means the server evaluated the expression rather than echoing it.
_EVAL_A, _EVAL_B = 1289, 1699
_EVAL_EXPR = f"{_EVAL_A}*{_EVAL_B}"
_EVAL_PRODUCT = str(_EVAL_A * _EVAL_B)  # "2190011"
# Template-engine expressions (SSTI). Only arithmetic; no object/attribute access.
SSTI_PAYLOADS = (f"{{{{{_EVAL_EXPR}}}}}", f"${{{_EVAL_EXPR}}}", f"#{{{_EVAL_EXPR}}}", f"<%= {_EVAL_EXPR} %>")
# Shell command injection, via arithmetic/echo only (harmless): nothing reads a file or reaches the network.
CMD_PAYLOADS = (f";echo $(({_EVAL_EXPR}))", f"| echo $(({_EVAL_EXPR}))", f"$(echo $(({_EVAL_EXPR})))",
                f"& set /a {_EVAL_EXPR}")  # fmt: skip

# C5.5: traverse to a world-readable system file; detect its signature, never application source.
TRAVERSAL_PAYLOADS = ("../../../../../../../../etc/passwd", "....//....//....//....//etc/passwd",
                      "/etc/passwd", "..\\..\\..\\..\\..\\..\\windows\\win.ini")  # fmt: skip
TRAVERSAL_SIG = re.compile(r"root:[^:\r\n]*:0:0:|\[fonts\]|for 16-bit app support", re.I)


def _set_query_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def _is_html(response: httpx.Response) -> bool:
    return "html" in response.headers.get("content-type", "").lower()


@dataclass(frozen=True)
class Target:
    """One GET location with named parameters that a probe can vary."""

    url: str  # full URL carrying any other parameters at their recon values
    params: tuple[str, ...]
    source: str  # "endpoint" or "form", for notes

    def with_param(self, name: str, value: str) -> str:
        return _set_query_param(self.url, name, value)


def injectable_targets(rc: RunContext) -> list[Target]:
    """GET endpoints and GET forms with named parameters, templated placeholders dropped.

    Side-effect URLs (``/delete``, ``/logout`` ...) are excluded: a probe must only read.
    """
    base = origin(rc.scope.target)
    out: list[Target] = []
    seen: set[str] = set()

    def add(url: str, params: list[str], source: str) -> None:
        names = tuple(dict.fromkeys(p for p in params if p and "{" not in p))
        if not names or looks_destructive(url):
            return
        key = urlsplit(url).path + "?" + ",".join(sorted(names))
        if key in seen:
            return
        seen.add(key)
        out.append(Target(url, names[:MAX_PARAMS], source))

    for e in rc.sitemap.endpoints:
        if e.method not in (None, "GET") or "{" in e.path or not e.query_params:
            continue
        example = next((x for x in e.examples if x.startswith(("http://", "https://"))), None)
        url = example if example and "[REDACTED" not in example else base + e.path
        add(url, list(e.query_params), "endpoint")

    for f in rc.sitemap.forms:
        if f.method.upper() != "GET" or f.action is None or not f.action.startswith(("http://", "https://")):
            continue
        fields = [fld.name for fld in f.fields if fld.type in ("text", "search", "email", "url", "number", "tel")]
        add(f.action, fields, "form")

    return out


class InjectionModule(CheckModule):
    check_ids = ("C5.1", "C5.2", "C5.3", "C5.5")

    def _probe_for(self, check_id: str):  # noqa: ANN202
        return {"C5.1": self._sqli, "C5.2": self._xss, "C5.3": self._eval_injection,
                "C5.5": self._traversal}[check_id]  # fmt: skip

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        targets = injectable_targets(rc)
        if not targets:
            raise NotApplicableError("recon found no injectable GET parameter (query string or GET form) to probe")
        rc.note(check_id, f"probed {min(len(targets), MAX_TARGETS)} GET location(s) with marker payloads only")
        out: list[FindingDraft] = []
        probe = self._probe_for(check_id)
        for t in targets[:MAX_TARGETS]:
            for name in t.params:
                out += await probe(rc, check_id, t, name)
        return _merge(out)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if not finding.url or not (loc := _finding_param(finding)):
            return None
        t = Target(finding.url, (loc,), "endpoint")
        probe = self._probe_for(check_id)
        again = [d for d in await probe(rc, check_id, t, loc) if d.title == finding.title]
        if again:
            return VerifyResult(True, tuple(e for d in again for e in d.evidence_ids), "probed again: still present")
        return VerifyResult(False, (), "probed again: not seen the second time")

    # -- C5.1 SQL injection (error-based) ---------------------------------------------------

    async def _sqli(self, rc: RunContext, check_id: str, t: Target, name: str) -> list[FindingDraft]:
        for payload in SQLI_PAYLOADS:
            r = await fetch(rc, check_id, t.with_param(name, payload))
            if r is None:
                continue
            if (m := SQL_ERRORS.search(r.text)) is not None:
                ev = record(rc, check_id, r, f"sqli error {name}")
                return [self._sqli_finding(rc, t, name, m.group(0), ev)]
        return []

    def _sqli_finding(self, rc: RunContext, t: Target, name: str, signature: str, ev: str) -> FindingDraft:
        label = f"{urlsplit(t.url).path} ({name})"
        return FindingDraft(
            title=f"Database error from a quote in a parameter (SQL injection): {label}",
            severity=Severity.CRITICAL, url=t.url,
            description=f"Putting a single quote in the '{name}' parameter made the server return a database error "
                        f"(\"{signature.strip()[:60]}\"). The query is built from unescaped input, so it can be "
                        "rewritten by an attacker. Only a quote was sent; no data was read and no table was touched.",
            business_impact="SQL injection can expose or change the whole database: customer records, password "
                            "hashes, orders and prices.",
            recommendation="Use parameterised queries / prepared statements everywhere; never build SQL by "
                           "concatenating input. Stop returning database errors to the client.",
            reproduction=(f"GET {t.with_param(name, SQLI_PAYLOADS[0])}", "The response carries a database error."),
            evidence_ids=(ev,), tags=("sqli", f"param:{name}"),
        )  # fmt: skip

    # -- C5.2 reflected XSS (unencoded reflection) ------------------------------------------

    async def _xss(self, rc: RunContext, check_id: str, t: Target, name: str) -> list[FindingDraft]:
        token = "sc" + secrets.token_hex(5)
        marker = f"<{token}>"  # angle brackets, no script: proves reflection without running anything
        r = await fetch(rc, check_id, t.with_param(name, marker))
        if r is None or not _is_html(r):
            return []
        if marker in r.text:  # came back verbatim: the brackets were not HTML-encoded
            ev = record(rc, check_id, r, f"reflected marker {name}")
            return [self._xss_finding(rc, t, name, ev)]
        return []

    def _xss_finding(self, rc: RunContext, t: Target, name: str, ev: str) -> FindingDraft:
        label = f"{urlsplit(t.url).path} ({name})"
        return FindingDraft(
            title=f"Parameter reflected into HTML without encoding (reflected XSS): {label}",
            severity=Severity.HIGH, url=t.url,
            description=f"A marker with angle brackets put in the '{name}' parameter came back unencoded in the HTML "
                        "page, so the value is written into the page without escaping. A harmless marker was used; no "
                        "script was injected.",
            business_impact="Reflected XSS lets an attacker run script in a victim's browser from a crafted link: "
                            "stealing sessions, acting as the user, or defacing the page.",
            recommendation="HTML-encode all user input on output (contextually), and set a Content-Security-Policy "
                           "that blocks inline script.",
            reproduction=(f"GET {t.with_param(name, '<marker>')}", "The marker comes back with its angle brackets "
                          "intact in the HTML."),
            evidence_ids=(ev,), tags=("xss", "reflected_xss", f"param:{name}"),
        )  # fmt: skip

    # -- C5.3 command injection / SSTI (arithmetic evaluation) ------------------------------

    async def _eval_injection(self, rc: RunContext, check_id: str, t: Target, name: str) -> list[FindingDraft]:
        for kind, payloads in (("ssti", SSTI_PAYLOADS), ("command", CMD_PAYLOADS)):
            for payload in payloads:
                r = await fetch(rc, check_id, t.with_param(name, payload))
                if r is None:
                    continue
                # Evaluated, not echoed: the product is in the response but the expression that made it is not.
                if _EVAL_PRODUCT in r.text and _EVAL_EXPR not in r.text:
                    ev = record(rc, check_id, r, f"{kind} eval {name}")
                    return [self._eval_finding(rc, t, name, kind, ev)]
        return []

    def _eval_finding(self, rc: RunContext, t: Target, name: str, kind: str, ev: str) -> FindingDraft:
        label = f"{urlsplit(t.url).path} ({name})"
        if kind == "ssti":
            title = f"Template expression evaluated from a parameter (server-side template injection): {label}"
            desc = (f"An arithmetic template expression in the '{name}' parameter was evaluated by the server: its "
                    f"product ({_EVAL_PRODUCT}) came back while the expression did not. Template injection commonly "
                    "leads to remote code execution. Only arithmetic was sent; nothing else was done.")
            impact = ("Server-side template injection usually means an attacker can run code on the server, a full "
                      "compromise of the site and its data.")
            rec = ("Never render user input as a template. Pass it as data to a sandboxed template, and keep logic "
                   "out of templates.")
            tags = ("ssti", "command_injection", f"param:{name}")
        else:
            title = f"Shell arithmetic evaluated from a parameter (command injection): {label}"
            desc = (f"A shell arithmetic expression in the '{name}' parameter was evaluated by the server: its "
                    f"product ({_EVAL_PRODUCT}) came back while the expression did not, so input reaches a shell. "
                    "Only arithmetic/echo was sent; no file was read and nothing was changed.")
            impact = ("Command injection lets an attacker run operating-system commands on the server: full control "
                      "of the host, its files and its network.")
            rec = ("Don't pass user input to a shell. Use APIs that take an argument list, validate strictly against "
                   "an allow-list, and run with least privilege.")
            tags = ("command_injection", f"param:{name}")
        return FindingDraft(
            title=title, severity=Severity.CRITICAL, url=t.url, description=desc, business_impact=impact,
            recommendation=rec, evidence_ids=(ev,), tags=tags,
            reproduction=(f"GET {t.with_param(name, '<arithmetic expression>')}",
                          f"The response contains {_EVAL_PRODUCT}, the evaluated product, not the expression."),
        )  # fmt: skip

    # -- C5.5 path traversal / local file inclusion -----------------------------------------

    async def _traversal(self, rc: RunContext, check_id: str, t: Target, name: str) -> list[FindingDraft]:
        for payload in TRAVERSAL_PAYLOADS:
            r = await fetch(rc, check_id, t.with_param(name, payload))
            if r is None:
                continue
            if (m := TRAVERSAL_SIG.search(r.text)) is not None:
                ev = record(rc, check_id, r, f"traversal {name}")
                return [self._traversal_finding(rc, t, name, m.group(0), ev)]
        return []

    def _traversal_finding(self, rc: RunContext, t: Target, name: str, signature: str, ev: str) -> FindingDraft:
        label = f"{urlsplit(t.url).path} ({name})"
        return FindingDraft(
            title=f"Parameter reads a file outside the web root (path traversal): {label}",
            severity=Severity.HIGH, url=t.url,
            description=f"A traversal path in the '{name}' parameter returned the contents of a system file "
                        f"(signature \"{signature.strip()[:40]}\"). The server joins the parameter onto a file path "
                        "without confining it. Only a world-readable system file was read.",
            business_impact="Path traversal exposes configuration, source and secrets on disk, and can escalate to "
                            "code execution where the included file is interpreted.",
            recommendation="Resolve the requested path and confirm it stays within the intended directory; prefer "
                           "an id-to-file lookup over taking a path from the client.",
            reproduction=(f"GET {t.with_param(name, '../../../etc/passwd')}", "A system file comes back."),
            evidence_ids=(ev,), tags=("path_traversal", "lfi", f"param:{name}"),
        )  # fmt: skip


def _finding_param(finding: Finding) -> str | None:
    return next((t.removeprefix("param:") for t in finding.tags if t.startswith("param:")), None)


def _merge(drafts: list[FindingDraft]) -> list[FindingDraft]:
    """One finding per (title). A parameter reflected on many pages is still one class of bug."""
    from seccheck.checks._common import merge_same_title

    return merge_same_title(drafts)
