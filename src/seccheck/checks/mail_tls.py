"""C8.4 email spoofing protection (SPF, DKIM, DMARC) and C8.5 TLS and certificates (B8).

C8.4 reads public DNS records for the target's mail domain through the
system's resolver. Nothing is sent to the target. Each query is written to the
audit log. The mail domain is taken to be the last two labels of the target's
host name (three for ``co.uk``-style suffixes), which fits most sites.

C8.5 does TLS handshakes on the target's HTTPS port (what any browser does,
no request is sent) and one GET to the plain-HTTP site to see if it redirects
to HTTPS. Domain expiry needs a lookup at a third-party RDAP service and is
not done; the report says so.

Both are not applicable when the target is an IP address or this machine.
"""

from __future__ import annotations

import ipaddress
import ssl
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from seccheck.checks._common import ProbeModule, fetch, record
from seccheck.checks.base import FindingDraft, NotApplicableError, RunContext
from seccheck.models.findings import Severity
from seccheck.safety import OutOfScopeError, tls_handshake

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp", "mx")
_TWO_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}
CERT_WARN_DAYS = 30


def _host(rc: RunContext) -> str:
    return (urlsplit(rc.scope.target).hostname or "").lower()


def _no_domain_reason(host: str) -> str | None:
    if host == "localhost" or host.endswith(".localhost"):
        return "the target is this machine (localhost); judged on the deployed site"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None if "." in host else "the target host has no domain name"
    return "the target is this machine (loopback); judged on the deployed site" if ip.is_loopback else (
        "the target is an IP address, so it has no domain name")  # fmt: skip


def mail_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _TWO_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _draft(title: str, sev: Severity, url: str, desc: str, impact: str, fix: str, ev: str, *tags: str,
           repro: tuple[str, ...] = ()) -> FindingDraft:  # fmt: skip
    return FindingDraft(title=title, severity=sev, url=url, description=desc, business_impact=impact,
                        recommendation=fix, evidence_ids=(ev,), tags=tags, reproduction=repro)  # fmt: skip


class DnsLookup:
    """TXT and MX lookups with dnspython, logged in the audit log. Tests replace ``query``."""

    def __init__(self, rc: RunContext, check_id: str):
        self.rc = rc
        self.check_id = check_id

    async def query(self, name: str, rdtype: str) -> list[str] | None:
        """Answers as text; [] if the name has no such record; None if the lookup failed."""
        import dns.asyncresolver
        import dns.exception
        import dns.resolver

        ctx = self.rc.safety
        ctx.kill.check()
        try:
            answer = await dns.asyncresolver.resolve(name, rdtype, lifetime=6.0)
            if rdtype == "TXT":
                out = [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
            else:
                out = [r.to_text() for r in answer]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            out = []
        except dns.exception.DNSException as e:
            ctx.audit.event(ctx.run_id, "error", tool="dns", check_id=self.check_id, method=rdtype, target=name,
                            detail=f"{type(e).__name__}: {e}")  # fmt: skip
            return None
        ctx.audit.event(ctx.run_id, "dns", tool="dns", check_id=self.check_id, method=rdtype, target=name,
                        detail={"answers": len(out)})  # fmt: skip
        return out

    async def exists(self, name: str) -> bool | None:
        """False if the name does not exist at all (NXDOMAIN); None if the lookup failed."""
        import dns.asyncresolver
        import dns.exception
        import dns.resolver

        ctx = self.rc.safety
        ctx.kill.check()
        try:
            await dns.asyncresolver.resolve(name, "A", lifetime=6.0)
            found = True
        except dns.resolver.NXDOMAIN:
            found = False
        except dns.resolver.NoAnswer:
            found = True
        except dns.exception.DNSException as e:
            ctx.audit.event(ctx.run_id, "error", tool="dns", check_id=self.check_id, method="A", target=name,
                            detail=f"{type(e).__name__}: {e}")  # fmt: skip
            return None
        ctx.audit.event(ctx.run_id, "dns", tool="dns", check_id=self.check_id, method="A", target=name,
                        detail={"exists": found})  # fmt: skip
        return found


class MailTlsModule(ProbeModule):
    check_ids = ("C8.4", "C8.5")

    def __init__(self, dns_factory=DnsLookup):
        self._dns_factory = dns_factory

    def checks(self):
        return {"C8.4": (self._mail_targets, self._mail), "C8.5": (self._tls_targets, self._tls)}

    # -- C8.4 -------------------------------------------------------------------------------

    async def _mail_targets(self, check_id: str, rc: RunContext) -> list[str]:
        host = _host(rc)
        if reason := _no_domain_reason(host):
            raise NotApplicableError(reason)
        return [f"dns://{mail_domain(host)}"]

    async def _mail(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        domain = urlsplit(url).hostname or ""
        dns = self._dns_factory(rc, check_id)
        txt = await dns.query(domain, "TXT")
        dmarc = await dns.query(f"_dmarc.{domain}", "TXT")
        mx = await dns.query(domain, "MX")
        if txt is None or dmarc is None:
            rc.partial(check_id, f"DNS lookups for {domain} failed; SPF/DMARC not judged")
            return []
        spf = [t for t in txt if t.lower().startswith("v=spf1")]
        dmarc_rec = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
        dkim_found = []
        for sel in DKIM_SELECTORS:
            ans = await dns.query(f"{sel}._domainkey.{domain}", "TXT")
            if ans and any("p=" in a for a in ans):
                dkim_found.append(sel)
                break
        ev = rc.evidence.record_note(
            f"DNS for {domain}: SPF {spf or 'none'}; DMARC {dmarc_rec or 'none'}; MX {mx or 'none'}; "
            f"DKIM selectors found: {dkim_found or 'none of ' + ', '.join(DKIM_SELECTORS)}",
            check_id=check_id, label=f"mail DNS {domain}",
        )  # fmt: skip
        sends_mail = bool(mx)
        out: list[FindingDraft] = []
        spoof = ("Anyone can send email that appears to come from @" + domain +
                 ": phishing of customers and staff, invoice fraud, and the domain's mail landing in spam.")  # fmt: skip
        repro_spf = (f"Look up the TXT records of {domain} (e.g. nslookup -type=TXT {domain}).",)
        if not spf:
            out.append(_draft(
                f"No SPF record for {domain}", Severity.MEDIUM, url,
                f"{domain} publishes no SPF record, so receiving servers can't tell which servers may send its mail.",
                spoof, "Publish an SPF record listing your mail senders, ending in -all"
                + ("" if sends_mail else "; a domain that sends no mail should publish v=spf1 -all") + ".",
                ev, "no_spf", repro=repro_spf,
            ))  # fmt: skip
        elif len(spf) > 1:
            out.append(_draft(
                f"More than one SPF record for {domain}", Severity.MEDIUM, url,
                f"{domain} has {len(spf)} SPF records; the standard allows one, so receivers treat SPF as broken.",
                spoof, "Merge them into a single v=spf1 record.", ev, "no_spf", repro=repro_spf,
            ))  # fmt: skip
        else:
            rec = spf[0].lower().split()
            all_term = next((t for t in rec if t.endswith("all")), None)
            if all_term in ("+all", "all"):
                out.append(_draft(
                    f"SPF record allows every server ({all_term}) for {domain}", Severity.HIGH, url,
                    f"The SPF record ends in {all_term}, which authorises any server in the world to send as {domain}.",
                    spoof, "End the SPF record with -all (or ~all while testing).", ev, "no_spf", repro=repro_spf,
                ))  # fmt: skip
            elif all_term in (None, "?all"):
                out.append(_draft(
                    f"SPF record doesn't reject other senders for {domain}", Severity.MEDIUM, url,
                    f"The SPF record ends in {all_term or 'no all term'}, so mail from other servers isn't failed.",
                    spoof, "End the SPF record with -all (or ~all while testing).", ev, "weak_spf", repro=repro_spf,
                ))  # fmt: skip
        repro_dmarc = (f"Look up the TXT record of _dmarc.{domain}.",)
        if not dmarc_rec:
            out.append(_draft(
                f"No DMARC record for {domain}", Severity.MEDIUM, url,
                f"_dmarc.{domain} has no DMARC policy, so receivers get no instruction to reject mail that fails SPF "
                "and DKIM, and the owner gets no reports of spoofing.", spoof,
                f"Publish v=DMARC1; p=none; rua=mailto:dmarc@{domain} to start collecting reports, then move to "
                "p=quarantine and p=reject.", ev, "no_dmarc", repro=repro_dmarc,
            ))  # fmt: skip
        else:
            tags = {k.strip().lower(): v.strip().lower() for k, _, v in
                    (part.partition("=") for part in dmarc_rec[0].split(";"))}  # fmt: skip
            if tags.get("p", "none") == "none":
                out.append(_draft(
                    f"DMARC policy for {domain} only monitors (p=none)", Severity.LOW, url,
                    "The DMARC record exists but tells receivers to deliver spoofed mail anyway.", spoof,
                    "Once the reports show legitimate mail passes, set p=quarantine, then p=reject.", ev, "weak_dmarc",
                    repro=repro_dmarc,
                ))  # fmt: skip
        if sends_mail and not dkim_found:
            out.append(_draft(
                f"No DKIM key found for {domain} under common selectors", Severity.INFO, url,
                f"No DKIM key was found under the usual selector names ({', '.join(DKIM_SELECTORS)}). DKIM keys can "
                "use any selector name, so this only means none of the common ones is used.",
                "Without DKIM, forwarded mail fails DMARC and spoofing is harder for receivers to spot.",
                "Check that your mail provider signs outgoing mail with DKIM and the key is published.", ev,
                repro=(f"Look up <selector>._domainkey.{domain} for your provider's selector.",),
            ))  # fmt: skip
        return out

    # -- C8.5 -------------------------------------------------------------------------------

    async def _tls_targets(self, check_id: str, rc: RunContext) -> list[str]:
        host = _host(rc)
        if reason := _no_domain_reason(host):
            if "IP address" not in reason:
                raise NotApplicableError(reason)
        rc.note(check_id, "domain expiry not checked (needs a third-party RDAP lookup)")
        parts = urlsplit(rc.scope.target)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return [f"{parts.scheme}://{parts.netloc or host}" if parts.scheme == "https" else f"http://{host}:{port}"]

    async def _tls(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.scheme == "http":
            return await self._plain_http(check_id, url, rc)
        port = parts.port or 443
        try:
            ok = await tls_handshake(rc.safety, host, port, check_id=check_id, verify=True)
            raw = ok if ok.error is None else await tls_handshake(rc.safety, host, port, check_id=check_id, verify=False)
        except OutOfScopeError:
            return []
        if raw.error is not None:
            rc.partial(check_id, f"TLS handshake with {host}:{port} failed: {raw.error}")
            return []
        out: list[FindingDraft] = []
        info = _cert_info(raw.cert_der)
        ev = rc.evidence.record_note(
            f"TLS {host}:{port}: {raw.version} {raw.cipher}; certificate {info}; verification: "
            f"{'ok' if ok.error is None else ok.error}", check_id=check_id, label=f"TLS {host}:{port}",
        )  # fmt: skip
        repro = (f"openssl s_client -connect {host}:{port} -servername {host}",)
        if ok.error is not None:
            out.append(_draft(
                "TLS certificate is not trusted", Severity.HIGH, url,
                f"A normal TLS client rejects the certificate of {host}: {ok.error}.",
                "Visitors see a security warning (and many leave), and those who click through are open to "
                "interception.", "Install a certificate from a public CA that covers this host name, with the full "
                "chain.", ev, "tls_untrusted", repro=repro,
            ))  # fmt: skip
        if info.get("not_after"):
            days = (info["not_after"] - datetime.now(UTC)).days
            if days < 0:
                out.append(_draft("TLS certificate has expired", Severity.HIGH, url,
                                  f"The certificate expired {-days} day(s) ago ({info['not_after']:%Y-%m-%d}).",
                                  "Browsers block the site with a full-page warning.",
                                  "Renew the certificate and automate renewal (e.g. ACME).", ev, repro=repro))  # fmt: skip
            elif days < CERT_WARN_DAYS:
                out.append(_draft(f"TLS certificate expires in {days} day(s)", Severity.MEDIUM, url,
                                  f"The certificate is valid until {info['not_after']:%Y-%m-%d}.",
                                  "If it isn't renewed in time, browsers block the site.",
                                  "Renew now and automate renewal.", ev, repro=repro))  # fmt: skip
        for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            res = await tls_handshake(rc.safety, host, port, check_id=check_id, verify=False,
                                      min_version=version, max_version=version)  # fmt: skip
            if res.local_error:
                rc.partial(check_id, f"{version.name} not tested: this Python's OpenSSL can't offer it")
            elif res.error is None:
                out.append(_draft(
                    f"Server accepts {version.name.replace('v1_1', ' 1.1').replace('v1', ' 1.0')}", Severity.MEDIUM, url,
                    f"{host}:{port} completed a handshake using {version.name}, which is deprecated (RFC 8996).",
                    "Old protocols have known weaknesses and fail PCI DSS for card payments.",
                    "Allow TLS 1.2 and 1.3 only.", ev, "legacy_tls",
                    repro=(f"openssl s_client -connect {host}:{port} -{version.name.lower().replace('v', '').replace('.', '_')}",),
                ))  # fmt: skip
        out += await self._http_redirect(check_id, host, rc)
        return out

    async def _http_redirect(self, check_id: str, host: str, rc: RunContext) -> list[FindingDraft]:
        url = urlunsplit(("http", host, "/", "", ""))
        r = await fetch(rc, check_id, url, follow=False)
        if r is None:
            return []
        loc = r.headers.get("location", "")
        if 300 <= r.status_code < 400 and loc.lower().startswith("https://"):
            return []
        return [_draft(
            "Plain HTTP doesn't redirect to HTTPS", Severity.LOW, url,
            f"http://{host}/ answered {r.status_code}" + (f" redirecting to {loc}" if loc else "") + " instead of "
            "redirecting to HTTPS.", "Visitors who type the address or follow old links stay on unencrypted HTTP.",
            "Redirect every plain-HTTP request to HTTPS with a 301, and add HSTS.",
            record(rc, check_id, r, f"plain HTTP {host}"), "no_https_redirect", repro=(f"GET {url}",),
        )]  # fmt: skip

    async def _plain_http(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        host = urlsplit(url).hostname or ""
        try:
            res = await tls_handshake(rc.safety, host, 443, check_id=check_id, verify=False, timeout=5.0)
        except OutOfScopeError:
            res = None
        r = await fetch(rc, check_id, url, follow=False)
        ev = record(rc, check_id, r, f"plain HTTP {url}") if r is not None else rc.evidence.record_note(
            f"{url}: no response", check_id=check_id)  # fmt: skip
        has_https = res is not None and res.error is None
        return [_draft(
            "Target is served over plain HTTP", Severity.MEDIUM if not has_https else Severity.LOW, url,
            f"The scope's target is {url}" + (", although HTTPS answers on port 443" if has_https else
                                              " and nothing answers HTTPS on port 443") + ".",
            "Logins, sessions and customer data travel unencrypted and can be read or changed on the network.",
            "Serve the site over HTTPS only, redirect HTTP to HTTPS, and add HSTS.", ev, "no_https",
            repro=(f"GET {url}",),
        )]  # fmt: skip


def _cert_info(der: bytes | None) -> dict:
    if not der:
        return {}
    from cryptography import x509

    cert = x509.load_der_x509_certificate(der)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_after": cert.not_valid_after_utc,
        "sans": sans[:10],
    }
