"""C1.6 subdomains and C1.7 buckets (B17c part 3), and the guarded client for lookups outside the scope.

DNS is faked and nothing touches the network. Safety tests check that only the exact lookups listed in
scope.yaml ever leave, whatever the site links to.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest
from pydantic import ValidationError

from seccheck.checks.base import ModuleRegistry
from seccheck.checks.outside import OutsideModule
from seccheck.models.findings import OutcomeStatus, Severity, VerificationStatus
from seccheck.models.outside import parse_bucket
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Page, SiteMap
from seccheck.safety.outside import OutsideClient
from tests.conftest import FAKE_DNS, FakeResolver, make_scope
from tests.test_orchestrator import run

S3 = "https://shop-media.s3.eu-central-1.amazonaws.com"
OUTSIDE_IPS = {h: ["93.184.215.20"] for h in ("crt.sh", "shop-media.s3.eu-central-1.amazonaws.com",
                                              "storage.googleapis.com", "acct.blob.core.windows.net")}  # fmt: skip
LISTING = '<?xml version="1.0"?><ListBucketResult><Contents><Key>secret-invoice.pdf</Key></Contents></ListBucketResult>'


class FakeDns:
    """``cname``: alias table. ``gone``: names that don't exist. Names in neither exist only if in ``live``."""

    def __init__(self, cname=None, live=()):
        self.cname, self.live, self.asked = cname or {}, set(live), []

    def __call__(self, rc, check_id):
        return self

    async def query(self, name, rdtype):
        self.asked.append(name)
        return [self.cname[name] + "."] if name in self.cname else []

    async def exists(self, name):
        self.asked.append(name)
        while name in self.cname:
            name = self.cname[name]
        return name in self.live


class Net:
    def __init__(self, pages=None, outside=None):
        self.pages, self.outside, self.seen = pages or {}, outside or {}, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        host = request.headers["host"]
        self.seen.append(f"{host}{request.url.raw_path.decode()}")
        if host in self.outside:
            status, text = self.outside[host]
            return httpx.Response(status, text=text)
        return httpx.Response(200, html=self.pages.get(host, "<p>hi</p>")) if not isinstance(
            self.pages.get(host), httpx.Response) else self.pages[host]  # fmt: skip


def go(ctx_factory, check, *, dns=None, net=None, hosts=("shop.test",), external=(), target="https://shop.test", **lookups):
    scope = make_scope(target, checks={"enable": [check]}, allowed_hosts=list(hosts), outside_lookups=lookups)
    net = net or Net()
    ctx = ctx_factory(scope, resolver=FakeResolver({**FAKE_DNS, **OUTSIDE_IPS, "blog.shop.test": ["93.184.215.16"]}))
    sm = SiteMap(target=target, run_id="r", started_at=datetime.now(UTC), external_hosts=list(external),
                 pages=[Page(url=target + "/", status=200, title="Shop")])  # fmt: skip
    orch = Orchestrator(ctx, registry=ModuleRegistry([OutsideModule(dns_factory=dns or FakeDns())]), env={},
                        transport=httpx.MockTransport(net))  # fmt: skip
    res = run(orch.run(sm))
    return res, net, str(res.outcome(check))


# -- scope setting -----------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [
    {"domains": ["github.io"]}, {"domains": ["co.uk"]}, {"domains": ["test"]}, {"domains": ["other.example"]},
    {"certificate_logs": True}, {"buckets": ["https://example.com/files"]},
    {"buckets": ["http://shop-media.s3.amazonaws.com"]}, {"buckets": ["https://s3.amazonaws.com/"]},
])  # fmt: skip
def test_bad_settings_are_refused(bad):
    with pytest.raises(ValidationError):
        make_scope(outside_lookups=bad)


@pytest.mark.parametrize("url, provider, name", [
    (S3 + "/a/b.png", "Amazon S3", "shop-media"),
    ("https://s3.eu-west-1.amazonaws.com/shop-media/x.js", "Amazon S3", "shop-media"),
    ("https://storage.googleapis.com/shop-media/x.js", "Google Cloud Storage", "shop-media"),
    ("https://shop-media.storage.googleapis.com/x.js", "Google Cloud Storage", "shop-media"),
    ("https://acct.blob.core.windows.net/files/x", "Azure Blob", "acct/files"),
    ("https://shop.s3-website-eu-west-1.amazonaws.com/", None, None),
    ("https://s3.amazonaws.com.evil.test/shop-media", None, None),
])  # fmt: skip
def test_parse_bucket(url, provider, name):
    b = parse_bucket(url)
    assert (b and (b.provider, b.name)) == (provider and (provider, name))


# -- only the listed lookups leave -------------------------------------------------------------


@pytest.mark.parametrize("url", [
    "https://crt.sh/?q=%25.other.example&output=json", "https://crt.sh/", S3 + "/secret-invoice.pdf", S3 + "/",
    "http://crt.sh/?q=%25.shop.test&output=json", "https://other.s3.amazonaws.com/?list-type=2&max-keys=1",
    "https://shop.test/",
])  # fmt: skip
def test_other_outside_requests_are_blocked(ctx_factory, url):
    net = Net()
    ctx = ctx_factory(make_scope(outside_lookups={"domains": ["shop.test"], "certificate_logs": True, "buckets": [S3]}))
    assert run(OutsideClient(ctx, httpx.MockTransport(net)).get(url, "C1.7")) is None
    assert net.seen == [] and list(ctx.audit.events(ctx.run_id, kind="blocked"))


def test_nothing_leaves_without_the_setting(ctx_factory):
    page = f'<img src="{S3}/logo.png">'
    for check in ("C1.6", "C1.7"):
        _, net, _ = go(ctx_factory, check, net=Net({"shop.test": page}), external=["old.shop.test"])
        assert all(s.startswith("shop.test/") for s in net.seen), net.seen


def test_outside_answers_are_cut_off_and_not_redirected(ctx_factory):
    ctx = ctx_factory(make_scope(outside_lookups={"buckets": [S3]}), resolver=FakeResolver(OUTSIDE_IPS))
    url = parse_bucket(S3).list_url
    big = run(OutsideClient(ctx, httpx.MockTransport(lambda r: httpx.Response(200, text="x" * 5000))).get(
        url, "C1.7", max_bytes=100))  # fmt: skip
    assert len(big.text) == 100 and big.truncated
    moved = httpx.MockTransport(lambda r: httpx.Response(301, headers={"location": "https://evil.test/"}))
    assert run(OutsideClient(ctx, moved).get(url, "C1.7")).status == 301


# -- C1.6 --------------------------------------------------------------------------------------

DOMAIN = {"domains": ["shop.test"]}


def test_dangling_aliases(ctx_factory):
    dns = FakeDns({"old.shop.test": "gone.azurewebsites.net", "beta.shop.test": "x.vanished.example",
                   "app.shop.test": "here.azurewebsites.net", "docs.shop.test": "missing.shop.test"},
                  live={"shop.test", "here.azurewebsites.net"})  # fmt: skip
    res, net, _ = go(ctx_factory, "C1.6", dns=dns, **DOMAIN)
    assert {f.title.rsplit(" ", 1)[-1]: f.severity for f in res.findings} == {
        "old.shop.test": Severity.HIGH, "beta.shop.test": Severity.MEDIUM}
    assert all(f.status is VerificationStatus.CONFIRMED for f in res.findings)
    assert net.seen == []  # DNS only: no subdomain is contacted


def test_certificate_log_names(ctx_factory):
    rows = json.dumps([{"name_value": "*.shop.test\nlegacy.shop.test"}, {"name_value": "shop.test.evil.example"}])
    dns = FakeDns({"legacy.shop.test": "gone.cloudapp.net"}, live={"shop.test"})
    res, net, _ = go(ctx_factory, "C1.6", dns=dns, net=Net(outside={"crt.sh": (200, rows)}), certificate_logs=True, **DOMAIN)
    assert [f.title.rsplit(" ", 1)[-1] for f in res.findings] == ["legacy.shop.test"]
    assert net.seen == ["crt.sh/?q=%25.shop.test&output=json"]
    assert "shop.test.evil.example" not in dns.asked


def test_broken_certificate_log_is_said(ctx_factory):
    _, _, outcome = go(ctx_factory, "C1.6", net=Net(outside={"crt.sh": (502, "busy")}), certificate_logs=True, **DOMAIN)
    assert "no usable answer" in outcome


def test_gone_page_only_checked_on_allowed_hosts(ctx_factory):
    dns = FakeDns({"blog.shop.test": "shop.github.io"}, live={"shop.test", "shop.github.io"})
    gone = httpx.Response(404, html="<p>There isn't a GitHub Pages site here.</p>")
    res, net, outcome = go(ctx_factory, "C1.6", dns=dns, net=Net({"blog.shop.test": gone}), **DOMAIN)
    assert res.findings == [] and net.seen == [] and "add it to allowed_hosts" in outcome
    res, _, _ = go(ctx_factory, "C1.6", dns=dns, net=Net({"blog.shop.test": gone}), hosts=("shop.test", "blog.shop.test"))
    assert [f.severity for f in res.findings] == [Severity.HIGH]
    res, _, _ = go(ctx_factory, "C1.6", dns=dns, net=Net(), hosts=("shop.test", "blog.shop.test"))
    assert res.findings == []


def test_ip_target_not_applicable(ctx_factory):
    res, _, _ = go(ctx_factory, "C1.6", hosts=("127.0.0.1",), target="http://127.0.0.1")
    assert res.outcome("C1.6").status is OutcomeStatus.NOT_APPLICABLE


# -- C1.7 --------------------------------------------------------------------------------------

S3_HOST = "shop-media.s3.eu-central-1.amazonaws.com"


@pytest.mark.parametrize("answer, title", [
    ((200, LISTING), "Anyone can list the files"),
    ((404, "<Error><Code>NoSuchBucket</Code></Error>"), "does not exist any more"),
    ((403, "<Error><Code>AccessDenied</Code></Error>"), None),
])  # fmt: skip
def test_listed_bucket(ctx_factory, answer, title):
    res, net, outcome = go(ctx_factory, "C1.7", net=Net(outside={S3_HOST: answer}), buckets=[S3])
    assert [title in f.title for f in res.findings] == ([True] if title else [])
    assert all(f.status is VerificationStatus.CONFIRMED for f in res.findings)
    assert {s for s in net.seen if "amazonaws" in s} == {S3_HOST + "/?list-type=2&max-keys=1"}
    assert "secret-invoice" not in res.model_dump_json()
    assert title or "no public listing" in outcome


def test_linked_bucket_that_is_not_listed_is_only_named(ctx_factory):
    page = '<script>var u="https:\\/\\/storage.googleapis.com\\/other-files\\/x.js"</script>'
    res, net, outcome = go(ctx_factory, "C1.7", net=Net({"shop.test": page}), buckets=[S3])
    assert "Google Cloud Storage other-files" in outcome and res.findings == []
    assert not any("googleapis" in s for s in net.seen)
