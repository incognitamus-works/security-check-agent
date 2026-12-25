"""C9.1 platform checks (C9, B18): WordPress, WooCommerce, Shopify, Magento.

Every probe is a GET, so the tests stand up a mock site with ``httpx.MockTransport``
and run the module through the orchestrator, as the other passive modules are tested.
A weak site shows each finding; a hardened one shows none; a site on no known
platform is not applicable.
"""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest

from seccheck.checks.base import ModuleRegistry
from seccheck.checks.platform import PlatformModule
from seccheck.models.findings import OutcomeStatus, Severity
from seccheck.orchestrator import Orchestrator
from seccheck.recon.sitemap import Page, Script, SiteMap
from tests.conftest import make_scope
from tests.test_orchestrator import run

XMLRPC_LIVE = "XML-RPC server accepts POST requests only."
WP_USERS = '[{"id": 1, "name": "Alice Admin", "slug": "alice"}, {"id": 2, "name": "Bob", "slug": "bob"}]'
WP_README = "<h1>WordPress</h1><p>Version 6.2.1</p>"
WP_JSON = '{"name": "Shop", "description": "Just another site", "generator": "WordPress 6.2.1"}'
MAGE_VERSION = "Magento/2.4.3 (Community)"

WEAK_WP = {
    "/xmlrpc.php": httpx.Response(405, text=XMLRPC_LIVE),
    "/wp-json/wp/v2/users": httpx.Response(200, text=WP_USERS, headers={"content-type": "application/json"}),
    "/readme.html": httpx.Response(200, text=WP_README),
    "/wp-json/": httpx.Response(200, text=WP_JSON, headers={"content-type": "application/json"}),
}
HARD_WP = {
    "/xmlrpc.php": httpx.Response(403, text="Forbidden"),
    "/wp-json/wp/v2/users": httpx.Response(401, text='{"code":"rest_cannot_access"}',
                                           headers={"content-type": "application/json"}),
    "/readme.html": httpx.Response(404, text="Not found"),
    "/wp-json/": httpx.Response(200, text='{"name":"Shop","description":"A site"}',
                                headers={"content-type": "application/json"}),
}


class Net:
    def __init__(self, routes: dict[str, httpx.Response], default: httpx.Response | None = None):
        self.routes = routes
        self.default = default or httpx.Response(404, text="Not found")
        self.seen: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode().split("?")[0]
        self.seen.append(path)
        return self.routes.get(path, self.default)


def go(ctx_factory, *, routes, platforms, scripts=(), pages=None, env="staging", target="https://shop.test"):
    scope = make_scope(target, environment=env, checks={"enable": ["C9.1"]})
    ctx = ctx_factory(scope)
    sm = SiteMap(
        target=target, run_id="r", started_at=datetime.now(UTC), platforms=list(platforms),
        pages=pages or [Page(url=target + "/", status=200, title="Shop")],
        scripts=[Script(url=u) for u in scripts],
    )
    net = Net(routes)
    orch = Orchestrator(ctx, registry=ModuleRegistry([PlatformModule()]), env={}, transport=httpx.MockTransport(net))
    res = run(orch.run(sm))
    return res, net


def _tags(res):
    return {t for f in res.findings for t in f.tags}


# -- WordPress ---------------------------------------------------------------------------------


def test_weak_wordpress_is_fully_flagged(ctx_factory):
    res, _ = go(ctx_factory, routes=WEAK_WP, platforms=["wordpress"],
                scripts=["https://shop.test/wp-content/plugins/contact-form-7/js/index.js?ver=5.7.1"])
    assert res.outcome("C9.1").status is OutcomeStatus.RAN
    tags = _tags(res)
    assert {"xmlrpc_enabled", "user_enumeration", "version_disclosure", "plugin_disclosure"} <= tags
    users = next(f for f in res.findings if "user_enumeration" in f.tags)
    assert users.severity is Severity.MEDIUM and users.url.endswith("/wp-json/wp/v2/users")
    ver = next(f for f in res.findings if "version_disclosure" in f.tags)
    assert "6.2.1" in ver.description
    plug = next(f for f in res.findings if "plugin_disclosure" in f.tags)
    assert "contact-form-7" in plug.description and "5.7.1" in plug.description


def test_hardened_wordpress_has_no_findings(ctx_factory):
    res, _ = go(ctx_factory, routes=HARD_WP, platforms=["wordpress"],
                scripts=["https://shop.test/wp-includes/js/jquery.js"])  # core asset, not a plugin
    assert res.outcome("C9.1").status is OutcomeStatus.RAN
    assert res.findings == []


def test_woocommerce_uses_the_wordpress_probes(ctx_factory):
    res, net = go(ctx_factory, routes=WEAK_WP, platforms=["woocommerce"])
    assert "/xmlrpc.php" in net.seen and "/wp-json/wp/v2/users" in net.seen
    assert "xmlrpc_enabled" in _tags(res)


def test_user_listing_that_is_not_json_is_not_flagged(ctx_factory):
    routes = {**WEAK_WP, "/wp-json/wp/v2/users": httpx.Response(200, text="<html>login required</html>",
                                                                headers={"content-type": "text/html"})}
    res, _ = go(ctx_factory, routes=routes, platforms=["wordpress"])
    assert "user_enumeration" not in _tags(res)


def test_wordpress_version_from_the_rest_generator(ctx_factory):
    routes = {**HARD_WP, "/wp-json/": httpx.Response(200, text=WP_JSON, headers={"content-type": "application/json"})}
    res, _ = go(ctx_factory, routes=routes, platforms=["wordpress"])
    ver = [f for f in res.findings if "version_disclosure" in f.tags]
    assert ver and "6.2.1" in ver[0].description


# -- Magento and Shopify -----------------------------------------------------------------------


def test_magento_version_is_flagged(ctx_factory):
    res, net = go(ctx_factory, routes={"/magento_version": httpx.Response(200, text=MAGE_VERSION)},
                  platforms=["magento"])
    assert "/magento_version" in net.seen
    ver = [f for f in res.findings if "version_disclosure" in f.tags]
    assert ver and "2.4.3" in ver[0].description and ver[0].severity is Severity.LOW


def test_shopify_is_noted_not_probed(ctx_factory):
    res, net = go(ctx_factory, routes={}, platforms=["shopify"])
    assert res.outcome("C9.1").status is OutcomeStatus.RAN and res.findings == []
    # No WordPress or Magento paths are tried on a Shopify store (the only "target" is a site-map read).
    assert net.seen == []
    assert "Shopify" in (res.outcome("C9.1").reason or "")


# -- not applicable ----------------------------------------------------------------------------


def test_no_known_platform_is_not_applicable(ctx_factory):
    res, net = go(ctx_factory, routes=WEAK_WP, platforms=[])
    assert res.outcome("C9.1").status is OutcomeStatus.NOT_APPLICABLE
    assert net.seen == []  # nothing probed when the precondition isn't met


def test_runs_on_production_too(ctx_factory):
    res, _ = go(ctx_factory, routes=WEAK_WP, platforms=["wordpress"], env="production",
                target="https://shop.test")
    assert res.outcome("C9.1").status is OutcomeStatus.RAN
    assert "xmlrpc_enabled" in _tags(res)
