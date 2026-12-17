import pytest

from seccheck.safety import ScopeGuard, normalize_path
from tests.conftest import make_scope


@pytest.fixture
def guard():
    return ScopeGuard(make_scope())


@pytest.mark.parametrize(
    "url",
    [
        "https://shop.test/",
        "https://shop.test/products?id=1",
        "http://shop.test/",
        "https://SHOP.test./account",  # case and trailing dot
        "https://api.shop.test/v1/items",
        "https://shop.test:8443/",
        "http://shop.test:9200/_cat/indices",  # C1.8 service port speaking HTTP
        "https://shop.test/admin/users",
        "https://shop.test/admin/delete-allx",  # different path, not a sub-path
        "https://shop.test/logoutpage",
    ],
)
def test_allowed(guard, url):
    assert guard.check_url(url), guard.check_url(url).reason


@pytest.mark.parametrize(
    ("url", "why"),
    [
        ("https://evil.test/", "not in allowed_hosts"),
        ("https://evilshop.test/", "not in allowed_hosts"),  # no suffix matching
        ("https://shop.test.evil.test/", "not in allowed_hosts"),
        ("https://www.shop.test/", "not in allowed_hosts"),  # subdomains must be listed
        ("https://shop.test@evil.test/", "embedded credentials"),
        ("https://evil.test@shop.test/", "embedded credentials"),
        ("https://shop.test:22/", "port 22"),
        ("https://shop.test:99999/", "unparseable"),
        ("ftp://shop.test/", "scheme"),
        ("file:///etc/passwd", "scheme"),
        ("//shop.test/", "scheme"),
        ("https://2130706433/", "not in allowed_hosts"),  # 127.0.0.1 as a decimal
    ],
)
def test_denied(guard, url, why):
    d = guard.check_url(url)
    assert not d
    assert why in d.reason


@pytest.mark.parametrize(
    "path",
    [
        "/admin/delete-all",
        "/ADMIN/Delete-All",
        "/admin//delete-all",
        "/admin/delete-all/",
        "/admin/delete-all/now",
        "/x/../admin/delete-all",
        "/admin/%2e%2e/admin/delete-all",
        "/admin%2fdelete-all",
        "/%2561dmin/delete-all",  # double-encoded 'a'
        "/admin/delete-all;jsessionid=1",
        "/admin;x=1/delete-all",
        "/\\admin\\delete-all",
        "/logout",
        "/logout?next=/",
        "/./logout",
    ],
)
def test_excluded_path_variants(guard, path):
    d = guard.check_url("https://shop.test" + path)
    assert not d, path
    assert "excluded" in d.reason


def test_backslash_right_after_host_is_denied(guard):
    # urlsplit puts this in the host, browsers treat it as a path; either way it must not pass.
    assert not guard.check_url("https://shop.test\\admin\\delete-all")


def test_target_port_allowed():
    g = ScopeGuard(make_scope("http://127.0.0.1:3000"))
    assert g.check_url("http://127.0.0.1:3000/")
    assert not g.check_url("http://127.0.0.1:3001/")


def test_tcp():
    g = ScopeGuard(make_scope())
    assert g.check_tcp("shop.test", 27017)
    assert g.check_tcp("SHOP.TEST.", 6379)
    assert not g.check_tcp("shop.test", 22)
    assert not g.check_tcp("evil.test", 27017)
    assert not g.check_tcp("shop.test", 0)


def test_normalize_path():
    assert normalize_path("") == "/"
    assert normalize_path("/a/b/../../../etc") == "/etc"
    assert normalize_path("//a///b/") == "/a/b"
