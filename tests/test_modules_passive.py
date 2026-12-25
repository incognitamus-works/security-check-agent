"""First check modules, build step B8: C1, C7, C8.4, C8.5 and the nuclei wrapper.

Offline tests use fake sites behind the scoped client (a weak one and a
hardened one that must give no findings), a local TLS server and a local TCP
listener. Done when: Juice Shop's exposed files and missing headers are found
(``test_juice_shop_passive_modules``, marked ``lab``).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import socket
import ssl
from pathlib import Path

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import ModuleRegistry
from seccheck.checks.client_side import ClientSideModule
from seccheck.checks.exposure import ExposureModule
from seccheck.checks.mail_tls import MailTlsModule, mail_domain
from seccheck.checks.nuclei import NucleiModule
from seccheck.evidence import verify_evidence
from seccheck.models.findings import OutcomeStatus, Severity, VerificationStatus
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Endpoint, Flow, Page, Script, SiteMap
from tests.conftest import FakeResolver, make_scope

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"
SECRET_ENV = "DB_PASSWORD=hunter2-very-secret-9\nAPI_KEY=k3y-abcdef-123456\n"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"

INDEX = (
    "<html><head><title>Shop</title>"
    '<script src="https://cdn.other.test/lib.js"></script>'
    '<script src="https://cdn.signed.test/ok.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
    '<script src="/app.js"></script></head><body>shop</body></html>'
)
STACK = (
    "<html><title>Error</title><body>Error: Unexpected path<br>"
    "at /srv/app/routes/x.js:42:18<br>at Layer.handle (/srv/app/node_modules/express/lib/router/layer.js:95:5)"
    "</body></html>"
)
LISTING = '<html><head><title>listing directory /ftp</title></head><body><a href="ftp/backup.sql">b</a><a href="ftp/legal.md">l</a></body></html>'


def weak_site(request: httpx.Request) -> httpx.Response:
    path, q = request.url.path, dict(request.url.params)
    html = {"content-type": "text/html; charset=utf-8", "server": "nginx/1.18.0", "x-powered-by": "Express"}
    text = {"content-type": "text/plain"}
    if path == "/":
        return httpx.Response(200, headers=html, text=INDEX)
    if path == "/.git/HEAD":
        return httpx.Response(200, headers=text, text="ref: refs/heads/main\n")
    if path == "/.env":
        return httpx.Response(200, headers=text, text=SECRET_ENV)
    if path == "/ftp":
        return httpx.Response(200, headers=html, text=LISTING)
    if path == "/metrics":
        return httpx.Response(200, headers=text, text="# HELP up whatever\n# TYPE up gauge\nup 1\n")
    if path == "/app.js":
        return httpx.Response(200, headers={"content-type": "application/javascript"},
                              text=f'var cfg={{k:"{STRIPE}"}};\n//# sourceMappingURL=app.js.map')  # fmt: skip
    if path == "/app.js.map":
        return httpx.Response(200, headers={"content-type": "application/json"}, text='{"version":3,"sources":["a.ts"],"mappings":"AAAA"}')
    if path.startswith("/rest/"):
        return httpx.Response(500, headers=html, text=STACK)
    if path == "/private":
        return httpx.Response(200, headers=text, text="internal notes")
    if path == "/redirect":
        return httpx.Response(302, headers={"location": q.get("to", "/")})
    if path == "/api/me":
        origin = request.headers.get("origin", "")
        return httpx.Response(200, json={"id": 1}, headers={
            "access-control-allow-origin": origin, "access-control-allow-credentials": "true"})  # fmt: skip
    return httpx.Response(200, headers=html, text=INDEX)  # single-page app: everything else is the index


def hardened_site(request: httpx.Request) -> httpx.Response:
    sec = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=63072000; includeSubDomains",
        "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY",
    }  # fmt: skip
    if request.url.path == "/":
        return httpx.Response(200, headers={**sec, "content-type": "text/html"},
                              text='<html><script src="/app.js"></script></html>')  # fmt: skip
    if request.url.path == "/app.js":
        return httpx.Response(200, headers={**sec, "content-type": "application/javascript"}, text="var x=1;")
    if request.url.path == "/redirect":
        return httpx.Response(302, headers={**sec, "location": "/home"})
    return httpx.Response(404, headers={**sec, "content-type": "text/html"}, text="<html>Not found</html>")


def site_map(target: str = "https://shop.test") -> SiteMap:
    return SiteMap(
        target=target, run_id="recon-1", started_at=dt.datetime.now(dt.UTC), mode="http",
        pages=[Page(url=target + "/", status=200, title="Shop")],
        scripts=[Script(url=target + "/app.js")],
        robots_disallow=["/private"],
        endpoints=[
            Endpoint(method="GET", path="/redirect", host="shop.test", query_params=["to"]),
            Endpoint(method="GET", path="/api/me", host="shop.test", api=True, statuses=[200], examples=[target + "/api/me"]),
            Endpoint(method="GET", path="/rest/products", host="shop.test", api=True),
        ],
        features={Feature.API.name: ["test"], Feature.CHECKOUT.name: ["test"]},
        flows=[Flow(kind="checkout", pages=[target + "/#/checkout"])],
    )  # fmt: skip


def run(coro):
    return asyncio.run(coro)


def web_modules():
    return [ExposureModule(), ClientSideModule(), NucleiModule(use_nuclei=False)]


def _run_site(ctx_factory, handler, scope=None):
    scope = scope or make_scope(checks={"enable": ["C1", "C7", "C8"], "disable": ["C1.8", "C8.4", "C8.5"]})
    ctx = ctx_factory(scope)
    orch = Orchestrator(ctx, registry=ModuleRegistry(web_modules()), transport=httpx.MockTransport(handler))
    return ctx, run(orch.run(site_map()))


def test_weak_site_findings(ctx_factory):
    ctx, res = _run_site(ctx_factory, weak_site)
    titles = {f.title: f for f in res.findings}

    for t in ("Source-control data is downloadable: /.git/HEAD", "Configuration file with secrets is downloadable: /.env",
              "Directory listing is on: /ftp", "Debug or monitoring page is public: /metrics",
              "JavaScript source map is public", "Client-side code contains a Stripe secret key",
              "Error page reveals internals under /rest/", "Path hidden in robots.txt is reachable: /private",
              "Missing Content-Security-Policy header", "Missing X-Content-Type-Options: nosniff",
              "Page can be framed by other sites (clickjacking)", "Open redirect",
              "CORS trusts any origin with credentials (Origin: https://seccheck-cors-test.invalid)",
              "Third-party scripts on a payment page without Subresource Integrity",
              "Response headers reveal software versions"):  # fmt: skip
        assert t in titles, (t, sorted(titles))
    # Nothing was found for the single-page app's catch-all answer to other paths.
    assert not any("/.svn" in t or "/backup.zip" in t or "/phpinfo" in t for t in titles)
    assert titles["Directory listing is on: /ftp"].severity is Severity.HIGH  # lists backup.sql
    assert "cdn.other.test" in titles["Third-party scripts on a payment page without Subresource Integrity"].description
    assert "cdn.signed.test" not in titles["Third-party scripts on a payment page without Subresource Integrity"].description
    # Every finding was re-probed and reproduced.
    assert all(f.status is VerificationStatus.CONFIRMED for f in res.findings if f.check_id != "C8.3"), [
        (f.title, f.status) for f in res.findings if f.status is not VerificationStatus.CONFIRMED
    ]
    # Tags line up with the chain rules: an exposed admin area is not on this site, so no admin chain.
    assert "verbose_errors" in titles["Error page reveals internals under /rest/"].tags

    # Secrets never reach disk: not in evidence, not in findings.
    raw = (ctx.run_dir / "evidence.sqlite").read_bytes() + (ctx.run_dir / "results.json").read_bytes()
    for s in ("hunter2-very-secret-9", "k3y-abcdef-123456", STRIPE):
        assert s.encode() not in raw
    assert verify_evidence(ctx.run_dir / "evidence.sqlite") == []
    # All of it was GETs through the scoped client; the outside origins were only named, never contacted.
    sent = ctx.audit.events(ctx.run_id, "request")
    assert sent and {e["method"] for e in sent} == {"GET"}
    assert not any("invalid" in (e["target"] or "") .split("?")[0] for e in sent)


def test_hardened_site_has_no_findings(ctx_factory):
    _, res = _run_site(ctx_factory, hardened_site)
    assert res.findings == [], [(f.check_id, f.title) for f in res.findings]
    for cid in ("C1.1", "C1.3", "C1.4", "C1.5", "C7.1", "C7.3", "C7.4", "C7.5", "C7.6", "C1.2"):
        assert res.outcome(cid).status is OutcomeStatus.RAN, (cid, res.outcome(cid))
    assert "nuclei turned off" in res.outcome("C1.2").reason


def test_finding_that_goes_away_is_not_reproduced(ctx_factory):
    calls = {"n": 0}

    def flaky(request):
        if request.url.path == "/.git/HEAD":
            calls["n"] += 1
            if calls["n"] > 1:
                return hardened_site(request)
        return weak_site(request)

    _, res = _run_site(ctx_factory, flaky)
    git = next(f for f in res.findings if "/.git/HEAD" in f.title)
    assert git.status is VerificationStatus.NOT_REPRODUCED


def test_loopback_target_makes_deployment_checks_not_applicable(ctx_factory):
    scope = make_scope("http://127.0.0.1:3000", allowed_hosts=["127.0.0.1"], checks={"enable": ["C1.8", "C8.4", "C8.5"]})
    ctx = ctx_factory(scope)
    orch = Orchestrator(ctx, registry=ModuleRegistry([ExposureModule(), MailTlsModule()]))
    res = run(orch.run(site_map("http://127.0.0.1:3000")))
    for cid in ("C1.8", "C8.4", "C8.5"):
        o = res.outcome(cid)
        assert o.status is OutcomeStatus.NOT_APPLICABLE and "this machine" in o.reason, o
    assert ctx.audit.events(ctx.run_id, "request") == []


# -- C8.4 -------------------------------------------------------------------------------------


class FakeDns:
    records: dict[tuple[str, str], list[str]] = {}

    def __init__(self, rc, check_id):
        self.asked = []

    async def query(self, name, rdtype):
        return list(self.records.get((name, rdtype), []))


@pytest.mark.parametrize("records, expect", [
    ({}, {"No SPF record for shop.test", "No DMARC record for shop.test"}),
    ({("shop.test", "TXT"): ["v=spf1 include:mail.test +all"], ("_dmarc.shop.test", "TXT"): ["v=DMARC1; p=none"],
      ("shop.test", "MX"): ["10 mx.shop.test."]},
     {"SPF record allows every server (+all) for shop.test", "DMARC policy for shop.test only monitors (p=none)",
      "No DKIM key found for shop.test under common selectors"}),
    ({("shop.test", "TXT"): ["v=spf1 -all"], ("_dmarc.shop.test", "TXT"): ["v=DMARC1; p=reject"]}, set()),
])  # fmt: skip
def test_mail_dns(ctx_factory, records, expect):
    FakeDns.records = records
    ctx = ctx_factory(make_scope(checks={"enable": ["C8.4"]}))
    orch = Orchestrator(ctx, registry=ModuleRegistry([MailTlsModule(dns_factory=FakeDns)]))
    res = run(orch.run(site_map()))
    assert {f.title for f in res.findings} == expect
    assert res.outcome("C8.4").status is OutcomeStatus.RAN


def test_mail_domain():
    assert mail_domain("www.shop.example.com") == "example.com"
    assert mail_domain("shop.example.co.uk") == "example.co.uk"


# -- C8.5 with a local TLS server ------------------------------------------------------------


def _self_signed(tmp_path, days: int):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.test")]), critical=False)
            .sign(key, hashes.SHA256()))  # fmt: skip
    cert_p, key_p = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))  # fmt: skip
    return cert_p, key_p


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_tls_certificate_problems(ctx_factory, tmp_path):
    cert_p, key_p = _self_signed(tmp_path, days=10)
    port = _free_port()
    scope = make_scope(f"https://lab.test:{port}", allowed_hosts=["lab.test"], allow_internal_addresses=True,
                       checks={"enable": ["C8.5"]})  # fmt: skip

    async def go():
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.minimum_version = ssl.TLSVersion.TLSv1_2
        sctx.load_cert_chain(cert_p, key_p)

        async def handle(reader, writer):
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", port, ssl=sctx)
        async with server:
            ctx = ctx_factory(scope)
            orch = Orchestrator(ctx, registry=ModuleRegistry([MailTlsModule()]),
                                transport=httpx.MockTransport(lambda r: httpx.Response(301, headers={"location": "https://lab.test/"})))  # fmt: skip
            return ctx, await orch.run(site_map(f"https://lab.test:{port}"))

    ctx, res = run(go())
    titles = {f.title for f in res.findings}
    assert "TLS certificate is not trusted" in titles
    assert any(t.startswith("TLS certificate expires in") for t in titles), titles
    assert not any("accepts TLS" in t for t in titles)  # the server only speaks TLS 1.2+
    assert "domain expiry not checked" in res.outcome("C8.5").reason
    handshakes = [e for e in ctx.audit.events(ctx.run_id, "request") if e["method"] == "TLS"]
    assert handshakes and all(e["target"] == f"tls://lab.test:{port}" for e in handshakes)


# -- C1.8 with a local listener --------------------------------------------------------------


def test_open_service_port(ctx_factory, monkeypatch):
    from seccheck.checks import exposure

    port = _free_port()
    monkeypatch.setattr(exposure, "SERVICES", {port: "Test DB"})
    scope = make_scope(f"http://lab.test:{port}", allowed_hosts=["lab.test"], allow_internal_addresses=True,
                       checks={"enable": ["C1.8"]})  # fmt: skip

    async def go():
        async def handle(reader, writer):
            writer.write(b"\x0a5.7.0-TestDB\x00 hello")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", port)
        async with server:
            ctx = ctx_factory(scope)
            orch = Orchestrator(ctx, registry=ModuleRegistry([ExposureModule()]))
            return ctx, await orch.run(site_map(f"http://lab.test:{port}"))

    ctx, res = run(go())
    (f,) = res.findings
    assert f.title == f"Test DB port is reachable: lab.test:{port}" and f.status is VerificationStatus.CONFIRMED
    tcp = [e for e in ctx.audit.events(ctx.run_id, "request") if e["method"] == "TCP"]
    assert tcp and all(json.loads(e["detail"])["payload_bytes"] == 0 for e in tcp)  # connect and read only


# -- nuclei ------------------------------------------------------------------------------------


NUCLEI_LINES = [
    {"template-id": "fingerprinthub-web-fingerprints", "info": {"name": "FingerprintHub Technology Fingerprint", "severity": "info",
                                                                "tags": ["tech"]}, "matcher-name": "guessed-product", "matched-at": "https://shop.test/"},
    {"template-id": "tech-detect", "info": {"name": "Wappalyzer Technology Detection", "severity": "info",
                                            "tags": ["tech"]}, "matcher-name": "express", "matched-at": "https://shop.test/"},
    {"template-id": "CVE-2021-0000", "info": {"name": "Old Widget RCE", "severity": "critical", "tags": ["cve", "widget"],
                                              "classification": {"cve-id": ["cve-2021-0000"]}},
     "matched-at": "https://shop.test/widget"},
    {"template-id": "CVE-2021-0000", "info": {"name": "Old Widget RCE", "severity": "critical", "tags": ["cve"]},
     "matched-at": "https://shop.test/widget"},
]  # fmt: skip


def test_nuclei_results_become_findings(ctx_factory, monkeypatch):
    from seccheck.checks import nuclei as mod

    async def ready():
        return None

    async def fake_scan(self, rc, check_id, url, *, template_id=None):
        return (NUCLEI_LINES[2:3] if template_id else NUCLEI_LINES), ""

    monkeypatch.setattr(mod.dn, "unavailable_reason", ready)
    monkeypatch.setattr(mod.NucleiModule, "_scan", fake_scan)
    ctx = ctx_factory(make_scope(checks={"enable": ["C1.2"]}))
    orch = Orchestrator(ctx, registry=ModuleRegistry([NucleiModule()]), transport=httpx.MockTransport(hardened_site))
    res = run(orch.run(site_map()))
    by_title = {f.title: f for f in res.findings}
    cve = by_title["Old Widget RCE (CVE-2021-0000)"]
    assert cve.severity is Severity.CRITICAL and cve.status is VerificationStatus.CONFIRMED and "cve-2021-0000" in cve.tags
    tech = by_title["Technologies detected"]
    assert "guessed-product" not in tech.description  # one loose keyword is no proof
    assert "express" in tech.description and tech.status is VerificationStatus.UNVERIFIED
    assert len(res.findings) == 2  # the duplicate match was folded
    assert "4 result(s)" in res.outcome("C1.2").reason


def test_nuclei_unavailable_is_reported(ctx_factory, monkeypatch):
    from seccheck.checks import nuclei as mod

    async def missing():
        return "nuclei not run: the Docker engine is not running"

    monkeypatch.setattr(mod.dn, "unavailable_reason", missing)
    ctx = ctx_factory(make_scope(checks={"enable": ["C1.2"]}))
    orch = Orchestrator(ctx, registry=ModuleRegistry([NucleiModule()]), transport=httpx.MockTransport(weak_site))
    res = run(orch.run(site_map()))
    o = res.outcome("C1.2")
    assert o.status is OutcomeStatus.RAN and "Docker engine is not running" in o.reason
    assert [f.title for f in res.findings] == ["Response headers reveal software versions"]


def test_nuclei_args_point_at_the_relay(ctx_factory):
    from seccheck.checks.nuclei import scan_args
    from seccheck.safety.proxy import ScopingProxy
    from seccheck.tools.external import nuclei_args

    ctx = ctx_factory()
    proxy = ScopingProxy(ctx)
    proxy.port = 1234
    args = scan_args(nuclei_args(ctx, proxy, check_id="C1.2", proxy_url="http://relay:3128"), "https://shop.test")
    assert args[args.index("-proxy") + 1] == "http://relay:3128"
    assert {"-no-interactsh", "-omit-raw"} <= set(args) and args[args.index("-pt") + 1] == "http"
    assert "intrusive" in args[args.index("-etags") + 1]


# -- against the running lab -------------------------------------------------------------------


def _lab_up() -> bool:
    from seccheck.lab import setup as lab

    try:
        return all(s.up for s in run(lab.status()))
    except Exception:  # noqa: BLE001
        return False


def _nuclei_ready() -> bool:
    from seccheck.tools import docker_nuclei as dn

    try:
        return run(dn.unavailable_reason()) is None
    except Exception:  # noqa: BLE001
        return False


lab_only = pytest.mark.skipif(not _lab_up(), reason="lab not running (seccheck lab up)")


@pytest.mark.lab
@lab_only
def test_juice_shop_passive_modules(ctx_factory):
    """B8 done-when: exposed files and missing headers on Juice Shop."""
    from seccheck.checks.base import installed_modules
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope
    from seccheck.orchestrator import run_orchestrator

    env = load_env_file(LAB / ".env.lab")
    ctx = ctx_factory(load_scope(LAB / "scope.juiceshop.yaml"), resolver=None)
    # This B8 test is about the passive, read-only modules; the modules that log in or write (B10 auth,
    # B11 access control, B12 money, B13a account/payments/CSRF, B14 input-abuse/data-exposure/availability)
    # send gated POSTs by design. DataExposureModule logs in (C8.1/C8.8), InputAbuseModule writes, and
    # AvailabilityModule posts a depth-bomb for C6.3.
    active = ("AuthModule", "AccountModule", "AccessControlModule", "MoneyModule", "PaymentsModule", "MoneyRecordsModule", "CacheModule",
              "RequestForgeryModule", "InputAbuseModule", "DataExposureModule", "AvailabilityModule", "NewAccountModule", "OAuthModule",
              "FlowStepsModule", "GraphQLModule", "WebSocketModule")  # fmt: skip
    passive = [m for m in installed_modules() if m.name not in active]
    mods = [NucleiModule(use_nuclei=False) if isinstance(m, NucleiModule) else m for m in passive]
    res = run(run_orchestrator(ctx, env=env, browser=False, login=False, registry=ModuleRegistry(mods)))
    titles = {f.title: f for f in res.findings}
    for t in ("Directory listing is on: /ftp", "Directory listing is on: /encryptionkeys",
              "Debug or monitoring page is public: /metrics", "API documentation is public: /api-docs/",
              "Path hidden in robots.txt is reachable: /ftp", "Missing Content-Security-Policy header",
              "Error page reveals internals under /rest/",
              "Third-party scripts loaded without Subresource Integrity",
              "CORS allows every origin (Access-Control-Allow-Origin: *)"):  # fmt: skip
        assert t in titles, (t, sorted(titles))
        assert titles[t].status is VerificationStatus.CONFIRMED, t
    assert titles["Directory listing is on: /ftp"].severity is Severity.HIGH
    for cid in ("C1.8", "C8.4", "C8.5"):
        assert res.outcome(cid).status is OutcomeStatus.NOT_APPLICABLE
    sent = ctx.audit.events(ctx.run_id, "request")
    assert {e["method"] for e in sent} <= {"GET", "HEAD", "OPTIONS"}
    secrets = [v for k, v in env.items() if k in ("SC_JS_PASS1", "SC_JS_PASS2")]
    raw = (ctx.run_dir / "evidence.sqlite").read_bytes()
    assert not any(s.encode() in raw for s in secrets)


@pytest.mark.lab
@lab_only
@pytest.mark.skipif(not _nuclei_ready(), reason="nuclei not set up (seccheck tools nuclei-setup)")
def test_nuclei_sandbox_on_juice_shop(ctx_factory):
    """nuclei in its sandbox: finds the tech stack, and nothing it sends gets past the proxy's rules."""
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope

    ctx = ctx_factory(load_scope(LAB / "scope.juiceshop.yaml"), resolver=None)
    orch = Orchestrator(ctx, registry=ModuleRegistry([NucleiModule(timeout_s=600)]), env=load_env_file(LAB / ".env.lab"))
    res = run(orch.run(site_map("http://127.0.0.1:3000")))
    o = res.outcome("C1.2")
    assert o.status is OutcomeStatus.RAN and "nuclei v3.11.1" in o.reason, o
    assert any(f.title == "Technologies detected" for f in res.findings)
    nuclei_sent = [e for e in ctx.audit.events(ctx.run_id, "request") if e["tool"] == "nuclei"]
    assert len(nuclei_sent) > 100
    assert all(e["target"].startswith("http://127.0.0.1:3000/") and e["method"] in ("GET", "HEAD", "OPTIONS")
               for e in nuclei_sent)  # fmt: skip
    # nuclei did try to leave scope (other ports, other hosts) and to send writes; the proxy refused them.
    refused = [e for e in ctx.audit.events(ctx.run_id) if e["tool"] == "nuclei" and e["kind"] in ("blocked", "refused_ungated")]
    assert refused
    # The sandbox is gone afterwards.
    from seccheck.tools import docker_nuclei as dn

    code, out, _ = run(dn.docker("ps", "-a", "--filter", f"name=seccheck-{ctx.run_id}", "--format", "{{.Names}}"))
    assert out.strip() == ""


def test_same_issue_at_several_urls_is_one_finding():
    from seccheck.checks._common import merge_same_title
    from seccheck.checks.base import FindingDraft

    def d(url, sev, ev):
        return FindingDraft(title="CORS allows every origin", severity=sev, description="Desc.", business_impact="b",
                            recommendation="r", url=url, evidence_ids=(ev,))  # fmt: skip

    (m,) = merge_same_title([d("https://a/1", Severity.LOW, "E1"), d("https://a/2", Severity.MEDIUM, "E2"),
                             d("https://a/2", Severity.LOW, "E3")])  # fmt: skip
    assert m.url == "https://a/1" and m.severity is Severity.MEDIUM and m.evidence_ids == ("E1", "E2", "E3")
    assert m.description == "Desc. Also seen at: https://a/2."


def _redirects(ctx_factory, handler, *examples: str):
    sm = site_map()
    sm.endpoints = [Endpoint(method="GET", path="/away", host="shop.test", query_params=["to"], examples=list(examples))]
    ctx = ctx_factory(make_scope(checks={"enable": ["C7.5"]}))
    orch = Orchestrator(ctx, registry=ModuleRegistry([ClientSideModule()]), transport=httpx.MockTransport(handler))
    return [f for f in run(orch.run(sm)).findings if f.title == "Open redirect"]


def test_redirect_allow_list_that_only_looks_inside_the_value(ctx_factory):
    allowed = "https://partner.test/shop"

    def loose(request: httpx.Request) -> httpx.Response:
        to = request.url.params.get("to", "")
        return httpx.Response(302, headers={"location": to}) if allowed in to else httpx.Response(406)

    def strict(request: httpx.Request) -> httpx.Response:
        to = request.url.params.get("to", "")
        return httpx.Response(302, headers={"location": to}) if to == allowed else httpx.Response(406)

    used = f"https://shop.test/away?to={allowed}"
    (f,) = _redirects(ctx_factory, loose, used)
    assert f.status is VerificationStatus.CONFIRMED and "as long as a listed address appears" in f.description
    assert _redirects(ctx_factory, strict, used) == []
    assert _redirects(ctx_factory, loose) == []  # no address the site itself uses is known, so nothing to try


def test_redirect_keeps_the_other_parameters(ctx_factory):
    def site(request: httpx.Request) -> httpx.Response:
        q = request.url.params
        return httpx.Response(302, headers={"location": q["to"]}) if q.get("lang") == "en" else httpx.Response(400)

    (f,) = _redirects(ctx_factory, site, "https://shop.test/away?lang=en&to=/home")
    assert "any site named in its parameter" in f.description
