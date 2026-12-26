"""C1.2 tech stack and known-vulnerable versions (B8): version headers, plus nuclei's tech and CVE templates.

nuclei runs in the Docker sandbox (``seccheck.tools.docker_nuclei``), so all its
traffic goes through the scoping proxy. Only templates tagged ``tech`` or
``cve`` run, minus anything tagged intrusive, DoS, fuzzing, brute force or
out-of-band; requests that would change something are refused by the proxy
anyway (R8). If Docker, the images or the templates are missing, the header
check still runs and the outcome says nuclei didn't.
"""

from __future__ import annotations

import re
from typing import Any

from seccheck.checks._common import fetch, may_probe, record, target
from seccheck.checks.base import CheckModule, FindingDraft, RunContext, VerifyResult
from seccheck.models.findings import Finding, Severity
from seccheck.safety.proxy import ScopingProxy
from seccheck.tools import docker_nuclei as dn
from seccheck.tools.external import nuclei_args

VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-runtime")
_HAS_VERSION = re.compile(r"\d+\.\d+")
EXCLUDE_TAGS = "dos,fuzz,fuzzing,intrusive,bruteforce,brute-force,oast,sqli,xss,rce,lfi,ssrf,traversal,injection"
# Templates whose matches can't be trusted. FingerprintHub names thousands of products from one loose word each
# (a script called polyfills.js is enough for one of them), and nothing backs a match up.
UNRELIABLE_TEMPLATES = frozenset({"fingerprinthub-web-fingerprints"})
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


def scan_args(base: list[str], target_url: str, *, template_id: str | None = None) -> list[str]:
    args = [*base, "-u", target_url, "-silent", "-omit-raw", "-timeout", "10", "-retries", "0",
            "-c", "10", "-bs", "10", "-mhe", "30", "-t", dn.TEMPLATES_DIR]  # fmt: skip
    if template_id:
        return [*args, "-id", template_id]
    return [*args, "-tags", "tech,cve", "-etags", EXCLUDE_TAGS, "-eid", ",".join(sorted(UNRELIABLE_TEMPLATES))]


class NucleiModule(CheckModule):
    check_ids = ("C1.2",)

    def __init__(self, *, use_nuclei: bool = True, timeout_s: float = 900.0):
        self.use_nuclei = use_nuclei
        self.timeout_s = timeout_s

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        out = await self._headers(check_id, target(rc), rc)
        if not self.use_nuclei:
            rc.partial(check_id, "nuclei turned off for this run; version headers checked only")
            return out
        if reason := await dn.unavailable_reason():
            rc.partial(check_id, f"{reason}; version headers checked only")
            return out
        if not await may_probe(
            rc, check_id, target(rc),
            "Run nuclei's technology and known-vulnerability templates against the site",
            "Thousands of requests within the run's rate limit and budget. Templates that attack or overload are left "
            "out, but a firewall may still see a scan and block this computer.",
        ):  # fmt: skip
            rc.partial(check_id, "nuclei was not allowed; version headers checked only")
            return out
        results, err = await self._scan(rc, check_id, target(rc))
        if results is None:
            rc.partial(check_id, f"nuclei failed: {err}; version headers checked only")
            return out
        rc.note(check_id, f"nuclei {dn.NUCLEI_VERSION}: {len(results)} result(s) from tech and CVE templates")
        return out + self._drafts(rc, check_id, results)

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        tid = next((t.removeprefix("nuclei:") for t in finding.tags if t.startswith("nuclei:")), None)
        if tid is None:  # a header finding: ask again
            again = [d for d in await self._headers(check_id, finding.url or target(rc), rc) if d.title == finding.title]
            return VerifyResult(bool(again), tuple(e for d in again for e in d.evidence_ids),
                                "headers fetched again" if again else "header not seen the second time")  # fmt: skip
        if tid == "tech-summary":
            return None  # an inventory, not a claim to reproduce
        if await dn.unavailable_reason():
            return None
        results, _ = await self._scan(rc, check_id, finding.url or target(rc), template_id=tid)
        if results is None:
            return None
        return VerifyResult(bool(results), (), f"nuclei template {tid} run again: {len(results)} match(es)")

    # -- headers ---------------------------------------------------------------------------

    async def _headers(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None:
            return []
        shown = {h: r.headers[h] for h in VERSION_HEADERS if h in r.headers and _HAS_VERSION.search(r.headers[h])}
        if not shown:
            return []
        listing = "; ".join(f"{k}: {v}" for k, v in shown.items())
        return [FindingDraft(
            title="Response headers reveal software versions", severity=Severity.LOW, url=url,
            description=f"The server names its software and version in response headers ({listing}).",
            business_impact="Attackers can match the exact versions against published vulnerabilities without "
            "probing further.",
            recommendation="Remove or shorten these headers (e.g. ServerTokens Prod, expose_php Off, "
            "app.disable('x-powered-by')).",
            evidence_ids=(record(rc, check_id, r, f"version headers {url}"),), tags=("version_disclosure",),
            reproduction=(f"GET {url}", "Look at the Server / X-Powered-By headers."),
        )]  # fmt: skip

    # -- nuclei ----------------------------------------------------------------------------

    async def _scan(
        self, rc: RunContext, check_id: str, url: str, *, template_id: str | None = None
    ) -> tuple[list[dict[str, Any]] | None, str]:
        ctx = rc.safety
        try:
            async with ScopingProxy(ctx, default_tool="nuclei", listen_host="127.0.0.1") as proxy:
                async with dn.sandbox(ctx, proxy) as box:
                    base = nuclei_args(ctx, proxy, check_id=check_id, proxy_url=box.proxy_url)
                    code, results, err = await dn.run_in_sandbox(
                        ctx, box, scan_args(base, url, template_id=template_id), timeout=self.timeout_s
                    )
        except dn.NucleiUnavailableError as e:
            return None, str(e)
        if code not in (0, 1) and not results:
            return None, f"exit code {code}: {err.strip().splitlines()[-1] if err.strip() else 'no output'}"
        return results, ""

    def _drafts(self, rc: RunContext, check_id: str, results: list[dict[str, Any]]) -> list[FindingDraft]:
        tech: dict[str, set[str]] = {}
        out: list[FindingDraft] = []
        seen: set[tuple[str, str]] = set()
        for res in results:
            info = res.get("info", {})
            tid = str(res.get("template-id", "unknown"))
            if tid in UNRELIABLE_TEMPLATES:
                continue
            name = str(info.get("name", tid))
            tags = info.get("tags", [])
            tags = tags.split(",") if isinstance(tags, str) else list(tags or [])
            matched = str(res.get("matched-at") or res.get("host") or target(rc))
            extracted = [str(x) for x in (res.get("extracted-results") or [])][:5]
            sev = str(info.get("severity", "info")).lower()
            if "tech" in tags and sev == "info":
                label = name + (f" ({', '.join(extracted)})" if extracted else "")
                if res.get("matcher-name"):
                    label = f"{name}: {res['matcher-name']}"
                tech.setdefault(label, set()).add(matched)
                continue
            if (tid, matched) in seen:
                continue
            seen.add((tid, matched))
            cves = (info.get("classification") or {}).get("cve-id") or []
            cves = [cves] if isinstance(cves, str) else list(cves)
            keep = {k: res.get(k) for k in ("template-id", "matched-at", "matcher-name", "extracted-results", "type")}
            keep["info"] = {k: info.get(k) for k in ("name", "severity", "tags", "reference", "classification")}
            ev = rc.evidence.record_note(f"nuclei {tid} matched {matched}", check_id=check_id,
                                         label=f"nuclei {tid}", result=keep)  # fmt: skip
            out.append(FindingDraft(
                title=f"{name}" + (f" ({', '.join(c.upper() for c in cves)})" if cves else ""),
                severity=_SEV.get(sev, Severity.INFO), url=matched,
                description=(str(info.get("description") or name).strip()[:800]
                             + (f" Extracted: {', '.join(extracted)}." if extracted else "")),
                business_impact="A known weakness with a public description; known vulnerabilities are the first "
                "thing automated attacks try.",
                recommendation=str((info.get("remediation") or "Update the affected software to a fixed version "
                                    "and follow the vendor advisory.")).strip()[:600],
                evidence_ids=(ev,), tags=(f"nuclei:{tid}", *(c.lower() for c in cves)),
                reproduction=(f"nuclei -u {matched} -id {tid}",),
            ))  # fmt: skip
        if tech:
            listing = "; ".join(sorted(tech))
            ev = rc.evidence.record_note(f"nuclei technology detections: {listing}", check_id=check_id,
                                         label="nuclei tech")  # fmt: skip
            out.append(FindingDraft(
                title="Technologies detected", severity=Severity.INFO, url=target(rc),
                description=f"nuclei's technology templates recognised: {listing}.",
                business_impact="Not a weakness by itself; it tells attackers which known issues to try.",
                recommendation="Keep these components updated, and hide versions where the software allows.",
                evidence_ids=(ev,), tags=("nuclei:tech-summary",),
            ))  # fmt: skip
        return out
