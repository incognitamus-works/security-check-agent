"""C1.6 subdomains that could be taken over, and C1.7 public storage buckets (B17c part 3).

Both only read. What they look at outside ``allowed_hosts`` comes from ``outside_lookups`` in scope.yaml:

* **C1.6** looks up DNS for the allowed hosts and, for the domains the owner lists, for a short list of usual
  names, names the crawl saw and (if switched on) names in public certificate logs. An alias (CNAME) to a
  name that no longer exists can often be claimed by someone else. Subdomains outside ``allowed_hosts`` are
  never contacted, only looked up. Nothing is ever claimed or registered to prove a finding.
* **C1.7** finds storage links in the site's pages and scripts. It asks a bucket for a listing of one entry
  only if the owner listed that bucket as theirs; others are named in the notes. No file is opened, and
  writing is never tried.
"""

from __future__ import annotations

import ipaddress
import json
import re

from seccheck.checks._common import fetch
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.checks.mail_tls import DnsLookup
from seccheck.models.findings import Finding, Severity
from seccheck.models.outside import BUCKET_LINK, Bucket, ct_log_url, parse_bucket, under

COMMON_NAMES = ("www", "api", "app", "admin", "beta", "blog", "cdn", "dev", "docs", "help", "media", "old", "portal",
                "shop", "staging", "static", "status", "support", "test")  # fmt: skip
MAX_NAMES = 150  # names looked up per run
MAX_CHAIN = 5
MAX_PAGES = 15  # pages and scripts read for storage links
MAX_CT_BYTES = 3_000_000
_NAME = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$")

# Services where the name disappears with the resource and a new customer can pick the same one.
CLAIMABLE = ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "azureedge.net",
             "azurefd.net", "blob.core.windows.net", "elasticbeanstalk.com", "herokudns.com")  # fmt: skip
# Services whose names always resolve; only their "nothing here" page shows that the resource is gone.
GONE_PAGES = {
    "github.io": "There isn't a GitHub Pages site here",
    "amazonaws.com": "NoSuchBucket",
    "herokuapp.com": "no-such-app",
    "myshopify.com": "Sorry, this shop is currently unavailable",
}


def _is_name(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return bool(_NAME.match(host)) and not host.endswith(".localhost")


class OutsideModule(CheckModule):
    check_ids = ("C1.6", "C1.7")

    def __init__(self, dns_factory=DnsLookup):
        self._dns_factory = dns_factory

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        return await (self._subdomains(rc) if check_id == "C1.6" else self._buckets(rc))

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if not finding.url:
            return None
        if check_id == "C1.6":
            host = finding.url.removeprefix("https://").rstrip("/")
            again = await self._judge_name(rc, self._dns_factory(rc, check_id), host)
        else:
            bucket = parse_bucket(finding.url)
            again = await self._judge_bucket(rc, bucket) if bucket else None
        if again is not None and again.title == finding.title:
            return VerifyResult(True, again.evidence_ids, "looked up again: still present")
        return VerifyResult(False, (), "looked up again: not seen the second time")

    # -- C1.6 ----------------------------------------------------------------------------------

    async def _subdomains(self, rc: RunContext) -> list[FindingDraft]:
        cfg = rc.scope.outside_lookups
        hosts = [h for h in rc.scope.allowed_hosts if _is_name(h)]
        if not hosts:
            raise NotApplicableError("the site has no domain name (this machine or an IP address)")
        if not cfg.domains:
            rc.note("C1.6", "only the allowed hosts were looked up; list your domain under outside_lookups.domains to "
                            "look for other subdomains")  # fmt: skip
        dns = self._dns_factory(rc, "C1.6")
        names = list(hosts)
        for d in cfg.domains:
            names += [h for h in rc.sitemap.external_hosts if under(h, d)]
            names += [f"{n}.{d}" for n in COMMON_NAMES]
        if cfg.certificate_logs:
            for d in cfg.domains:
                names += await self._from_certificate_logs(rc, d)
        names = [n for n in dict.fromkeys(names) if _is_name(n)]
        if len(names) > MAX_NAMES:
            rc.partial("C1.6", f"{len(names)} names found; only the first {MAX_NAMES} were looked up")
        out, seen, failed = [], [], 0
        for name in names[:MAX_NAMES]:
            found = await dns.exists(name)
            aliases = await dns.query(name, "CNAME")
            if found is None or aliases is None:
                failed += 1
            elif found or aliases:
                seen.append(name)
                if aliases and (draft := await self._judge_name(rc, dns, name)):
                    out.append(draft)
        if failed:
            rc.partial("C1.6", f"{failed} of {len(names[:MAX_NAMES])} DNS lookups failed; those names were not judged")
        rc.evidence.record_note("Names that exist: " + (", ".join(seen) or "none"), check_id="C1.6", label="subdomains")
        rc.note("C1.6", f"{len(seen)} name(s) exist (listed in the evidence)")
        return out

    async def _from_certificate_logs(self, rc: RunContext, domain: str) -> list[str]:
        answer = await rc.outside.get(ct_log_url(domain), "C1.6", max_bytes=MAX_CT_BYTES) if rc.outside else None
        try:
            rows = json.loads(answer.text) if answer and answer.status == 200 and not answer.truncated else None
        except ValueError:
            rows = None
        if not isinstance(rows, list):
            rc.partial("C1.6", f"the certificate log gave no usable answer for {domain}; only DNS names were used")
            return []
        text = "\n".join(str(r.get("name_value", "")) for r in rows if isinstance(r, dict)).lower()
        found = (n.strip().removeprefix("*.") for n in text.splitlines())
        return sorted({n for n in found if under(n, domain)})

    async def _judge_name(self, rc: RunContext, dns, host: str) -> FindingDraft | None:
        chain: list[str] = []
        name = host
        for _ in range(MAX_CHAIN):
            aliases = await dns.query(name, "CNAME")
            if not aliases:
                break
            name = aliases[0].lower().rstrip(".")
            if name in chain:
                break
            chain.append(name)
        if not chain:
            return None
        end = chain[-1]
        path = " -> ".join([host, *chain])
        exists = await dns.exists(end)
        if exists is None:
            rc.partial("C1.6", f"{host}: the alias target {end} could not be looked up")
            return None
        if exists is False and any(under(end, d) for d in rc.scope.outside_lookups.domains):
            rc.note("C1.6", f"{host} points to {end}, which doesn't exist; it is inside your own domain, so nobody else "
                            "can claim it")  # fmt: skip
            return None
        if exists is False:
            claimable = any(under(end, s) for s in CLAIMABLE)
            ev = rc.evidence.record_note(f"{path}: {end} does not exist (NXDOMAIN)", check_id="C1.6", label=f"DNS {host}")
            return self._takeover(host, path, Severity.HIGH if claimable else Severity.MEDIUM, ev, (
                f"{end} does not exist any more. " + (
                    "It belongs to a cloud service where a new customer may be able to register the same name."
                    if claimable else "If that name can be registered, whoever does so controls the subdomain.")))  # fmt: skip
        service = next((s for s in GONE_PAGES if under(end, s)), None)
        if service is None:
            return None
        if host not in rc.scope.allowed_hosts:
            rc.note("C1.6", f"{host} points to {service}; add it to allowed_hosts to check that the page there still exists")
            return None
        for scheme in ("https", "http"):
            r = await fetch(rc, "C1.6", f"{scheme}://{host}/", follow=False)
            if r is not None:
                if r.status_code == 404 and GONE_PAGES[service].lower() in r.text.lower():
                    ev = rc.evidence.record_http(r, check_id="C1.6", label=f"{host}: nothing there")
                    return self._takeover(host, path, Severity.HIGH, ev,
                                          f"{service} answers that nothing is set up under this name.")  # fmt: skip
                break
        return None

    @staticmethod
    def _takeover(host: str, path: str, severity: Severity, ev: str, why: str) -> FindingDraft:
        return FindingDraft(
            title=f"Subdomain points to something that is gone: {host}", severity=severity, url=f"https://{host}/",
            description=f"DNS sends {path}. {why} The check did not try to claim it, so whether that works today is "
                        "not confirmed.",
            business_impact="Someone else could put their own site on your domain: a convincing fake login page, or one "
                            "that can read cookies shared across the domain.",
            recommendation="Delete the DNS record if the service is no longer used, or set the service up again. Remove "
                           "DNS records before deleting cloud resources.",
            reproduction=(f"nslookup -type=CNAME {host}", "Look up the name it points to"),
            evidence_ids=(ev,), tags=("subdomain_takeover",),
        )  # fmt: skip

    # -- C1.7 ----------------------------------------------------------------------------------

    async def _buckets(self, rc: RunContext) -> list[FindingDraft]:
        own = {(b.provider, b.name): b for u in rc.scope.outside_lookups.buckets if (b := parse_bucket(u))}
        linked = {(b.provider, b.name): b for b in await self._linked(rc)}
        others = [f"{p} {n}" for p, n in linked if (p, n) not in own]
        if others:
            rc.partial("C1.7", f"the site links to storage that was not checked: {', '.join(others[:10])}"
                               + (f" and {len(others) - 10} more" if len(others) > 10 else "")
                               + "; if it is yours, list it under outside_lookups.buckets")  # fmt: skip
        elif not own:
            rc.note("C1.7", "no storage links found in the pages and scripts read")
        return [d for b in own.values() if (d := await self._judge_bucket(rc, b))]

    async def _linked(self, rc: RunContext) -> list[Bucket]:
        links = [f"https://{h}/" for h in rc.sitemap.external_hosts]
        urls = [p.url for p in rc.sitemap.pages if p.status == 200] + [s.url for s in rc.sitemap.scripts]
        for url in list(dict.fromkeys([rc.scope.target, *urls]))[:MAX_PAGES]:
            r = await fetch(rc, "C1.7", url)
            if r is not None and r.status_code == 200:
                links += [f"https://{m}" for m in BUCKET_LINK.findall(r.text.replace("\\/", "/"))]
        return [b for u in dict.fromkeys(links) if (b := parse_bucket(u))]

    async def _judge_bucket(self, rc: RunContext, b: Bucket) -> FindingDraft | None:
        what = f"{b.provider} {b.name}"
        a = await rc.outside.get(b.list_url, "C1.7") if rc.outside else None
        if a is None:
            rc.partial("C1.7", f"{what}: no answer; not assessed")
            return None
        listing = a.status == 200 and re.search(r"<(ListBucketResult|EnumerationResults)\b", a.text)
        gone = a.status == 404 and "<Code>NoSuchBucket</Code>" in a.text
        if not listing and not gone:
            if a.status in (401, 403, 404, 409):
                rc.note("C1.7", f"{what}: no public listing (HTTP {a.status})")
            else:
                rc.partial("C1.7", f"{what}: unclear answer (HTTP {a.status}); for S3, list the regional address")
            return None
        # File names may be private, so the evidence holds only what kind of answer came back.
        ev = rc.evidence.record_note(f"GET {b.list_url}: HTTP {a.status}, {'a file listing' if listing else 'NoSuchBucket'}",
                                     check_id="C1.7", label=what)  # fmt: skip
        if gone:
            return FindingDraft(
                title=f"Storage bucket does not exist any more: {what}", severity=Severity.HIGH, url=b.list_url,
                description=f"The bucket {b.name} is listed as yours, but {b.provider} says it does not exist. Bucket "
                            "names are shared by all customers, so someone else may be able to create it. The check did "
                            "not try.",
                business_impact="If the site still loads files from it, whoever creates the bucket decides what your "
                                "visitors get, including scripts.",
                recommendation="Remove every link to the bucket, or create it again in your own account.",
                reproduction=(f"GET {b.list_url}", "The answer is NoSuchBucket"),
                evidence_ids=(ev,), tags=("bucket_takeover",),
            )  # fmt: skip
        return FindingDraft(
            title=f"Anyone can list the files in a storage bucket: {what}", severity=Severity.MEDIUM, url=b.list_url,
            description=f"{b.provider} lists the contents of {b.name} without a login. The check asked for one entry and "
                        "opened no file; whether private files are in there, or can be opened, was not checked.",
            business_impact="Outsiders can see every file name and find backups, invoices or uploads that were never "
                            "meant to be public.",
            recommendation="Turn off public listing (S3 Block Public Access, or the provider's equivalent), and keep "
                           "public website files in a bucket of their own.",
            reproduction=(f"GET {b.list_url} without logging in", "The answer is a file listing"),
            evidence_ids=(ev,), tags=("public_bucket",),
        )  # fmt: skip
