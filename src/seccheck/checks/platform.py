"""C9.1 platform checks for WordPress, WooCommerce, Shopify and Magento (C9, B18).

The precondition is a recognised platform (``applicability.KNOWN_PLATFORMS``),
which recon finds from markers in the HTML and JavaScript. Every probe here is a
plain ``GET`` of a well-known public path, so the check is safe on production:
nothing is sent that changes state, no credential is tried, and no user, order
or file is enumerated beyond what the platform itself publishes without a login.

What it looks at, by platform:

* **WordPress / WooCommerce** - ``xmlrpc.php`` still answering (a brute-force and
  pingback-amplification surface), the REST route ``/wp-json/wp/v2/users`` that
  lists author accounts without a login (user enumeration), the version in
  ``readme.html`` or the ``generator`` the REST index reports, and the plugin
  names and versions that the site's own pages and scripts disclose.
* **Magento** - the version string at ``/magento_version``.
* **Shopify** - it is a hosted platform with no version to disclose and no
  xmlrpc/REST-user surface of its own; the check says so rather than probe for
  things that can't be there.

Matching known CVEs to the plugin and core versions found needs a vulnerability
feed, which would be an outside lookup (R1); that is future work. The check
reports the versions it can read so the owner can match them by hand, and flags
the two reachable surfaces (xmlrpc, user listing) that are findings on their own.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from seccheck.checks._common import ProbeModule, fetch, header, join, origin, record, target
from seccheck.checks.base import FindingDraft, NotApplicableError, RunContext
from seccheck.models.findings import Severity

# Markers recon stores in ``sitemap.platforms`` (lower case); WooCommerce runs on WordPress.
WORDPRESS = frozenset({"wordpress", "woocommerce"})

_WP_VERSION = re.compile(r"(?:Version|WordPress)\s+(\d+\.\d+(?:\.\d+)?)", re.I)
_GENERATOR = re.compile(r'"generator"\s*:\s*"([^"]+)"', re.I)
_MAGE_VERSION = re.compile(r"(?:Magento|MAGE)\s*[/-]?\s*(\d+\.\d+(?:\.\d+)?)", re.I)
# wp-content/plugins/<slug>/.../file.js?ver=1.2.3  (the version is optional)
_PLUGIN = re.compile(r"/wp-content/plugins/([a-z0-9][a-z0-9_-]{1,40})/[^\s\"'?]*(?:\?[^\s\"']*?\bver=(\d[\w.-]*))?", re.I)
_XMLRPC_BODY = re.compile(r"XML-RPC server accepts POST requests only|methodCall|XML-RPC", re.I)
_USER_FIELDS = ("slug", "name", "id")


def _draft(title: str, sev: Severity, url: str, desc: str, impact: str, fix: str, ev: str, *tags: str,
           repro: tuple[str, ...] = ()) -> FindingDraft:  # fmt: skip
    return FindingDraft(title=title, severity=sev, url=url, description=desc, business_impact=impact,
                        recommendation=fix, evidence_ids=(ev,) if ev else (), tags=tags,
                        reproduction=repro or (f"GET {url}",))  # fmt: skip


def _platforms(rc: RunContext) -> set[str]:
    return {p.lower() for p in rc.sitemap.platforms}


class PlatformModule(ProbeModule):
    check_ids = ("C9.1",)

    def checks(self):
        return {"C9.1": (self._targets, self._probe)}

    async def _targets(self, check_id: str, rc: RunContext) -> list[str]:
        base = origin(target(rc))
        plats = _platforms(rc)
        urls: list[str] = []
        if plats & WORDPRESS:
            urls += [join(base, "xmlrpc.php"), join(base, "wp-json/wp/v2/users"), join(base, "readme.html"),
                     join(base, "wp-json/")]  # fmt: skip
        if "magento" in plats:
            urls.append(join(base, "magento_version"))
        # The plugin and Shopify findings read the site map, not a new URL; the root stands in for them on verify.
        urls.append(base + "/")
        return list(dict.fromkeys(urls))

    async def _probe(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        path = urlsplit(url).path.rstrip("/") or "/"
        if path.endswith("/xmlrpc.php"):
            return await self._xmlrpc(check_id, url, rc)
        if path.endswith("/wp-json/wp/v2/users"):
            return await self._wp_users(check_id, url, rc)
        if path.endswith("/readme.html") or path.endswith("/wp-json"):
            return await self._wp_version(check_id, url, rc)
        if path.endswith("/magento_version"):
            return await self._magento_version(check_id, url, rc)
        if path == "/":
            return self._plugins(check_id, rc) + self._shopify_note(check_id, rc)
        return []

    # -- WordPress ---------------------------------------------------------------------------

    async def _xmlrpc(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or r.status_code >= 500 or r.status_code in (403, 404):
            return []
        # A live xmlrpc.php answers a GET with a short notice that it only takes POST.
        if not _XMLRPC_BODY.search(r.text[:2000]):
            return []
        ev = record(rc, check_id, r, "xmlrpc.php is enabled")
        return [_draft(
            "WordPress XML-RPC is enabled (xmlrpc.php)", Severity.MEDIUM, url,
            "xmlrpc.php answers requests. It lets a caller try many passwords in one request (system.multicall) and "
            "ask the server to fetch a URL (pingback), which can be used to brute-force logins and to attack other "
            "hosts through yours.",
            "Attackers can guess passwords far faster than through the login form, and use the site to amplify "
            "attacks on others.",
            "Turn off XML-RPC if nothing uses it (most sites don't), or block xmlrpc.php at the web server; if it is "
            "needed, disable the pingback and multicall methods and rate-limit it.",
            ev, "xmlrpc_enabled",
            repro=(f"GET {url}", "It answers that it accepts POST requests, so the endpoint is live."),
        )]

    async def _wp_users(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or r.status_code != 200 or "json" not in (header(r, "content-type") or "").lower():
            return []
        try:
            users = r.json()
        except ValueError:
            return []
        if not isinstance(users, list) or not users or not all(isinstance(u, dict) for u in users):
            return []
        if not any(any(k in u for k in _USER_FIELDS) for u in users):
            return []
        ev = record(rc, check_id, r, "wp/v2/users lists accounts")
        return [_draft(
            "WordPress lists user accounts without a login (user enumeration)", Severity.MEDIUM, url,
            f"The REST route returns {len(users)} account(s), including the login slug of each, to anyone. The slug is "
            "the user name used to log in.",
            "Attackers get a ready list of valid user names to aim password guessing and phishing at, the admin "
            "account included.",
            "Restrict the users REST route to logged-in requests (many security plugins and a short filter do this), "
            "and don't let author pages or the REST API expose login slugs.",
            ev, "user_enumeration",
            repro=(f"GET {url}", "A JSON array of accounts with their login slugs comes back."),
        )]

    async def _wp_version(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or r.status_code != 200:
            return []
        if url.endswith("/readme.html"):
            hay = r.text[:4000]
        else:  # wp-json index: {... "generator":"WordPress 6.4.2" ...}
            gen = _GENERATOR.search(r.text[:20000])
            hay = gen.group(1) if gen else r.text[:20000]
        m = _WP_VERSION.search(hay)
        if not m:
            return []
        version = m.group(1)
        ev = record(rc, check_id, r, f"WordPress version {version}")
        return [_draft(
            "WordPress version is disclosed", Severity.LOW, url,
            f"The site tells anyone it runs WordPress {version}. Knowing the exact version lets an attacker look up "
            "which public vulnerabilities apply before trying anything.",
            "It makes the site easier to target: an attacker can match the version to known exploits without probing.",
            "Remove readme.html after updates and hide the version from the generator tag and the REST index; keep "
            "core, themes and plugins updated so a known version isn't also an exploitable one.",
            ev, "version_disclosure",
            repro=(f"GET {url}", f"The response names WordPress {version}."),
        )]

    def _plugins(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if not (_platforms(rc) & WORDPRESS):
            return []
        found: dict[str, str] = {}  # slug -> version ("" if unknown)
        sources = [p.url for p in rc.sitemap.pages] + [s.url for s in rc.sitemap.scripts]
        sources += [e.path for e in rc.sitemap.endpoints]
        for text in sources:
            for slug, ver in _PLUGIN.findall(text or ""):
                s = slug.lower()
                if ver and not found.get(s):
                    found[s] = ver
                else:
                    found.setdefault(s, "")
        if not found:
            return []
        listed = ", ".join(f"{s} {v}" if v else s for s, v in sorted(found.items()))
        versioned = [s for s, v in found.items() if v]
        ev = rc.evidence.record_note(f"Plugins disclosed by the site: {listed}", check_id=check_id, label="WordPress plugins")
        base = origin(target(rc))
        return [_draft(
            "WordPress plugins and versions are disclosed", Severity.LOW, base + "/",
            f"The site's own pages and scripts name {len(found)} plugin(s)" + (f", with a version for {len(versioned)} of "
            f"them: {listed}." if versioned else f": {listed}.") + " A plugin's version is the most common way in: most "
            "WordPress break-ins are through a known hole in an out-of-date plugin, not WordPress itself.",
            "An attacker can list the plugins and their versions, match them to published vulnerabilities, and attack "
            "the weakest one without any probing.",
            "Keep plugins updated and remove ones you don't use; strip version query strings from plugin assets; "
            "match the versions found here against a vulnerability database (wpscan, the plugin's changelog).",
            ev, "plugin_disclosure",
            repro=("Read the site's HTML and scripts", "They reference /wp-content/plugins/<name>/... with ?ver=<version>."),
        )]

    # -- Magento -----------------------------------------------------------------------------

    async def _magento_version(self, check_id: str, url: str, rc: RunContext) -> list[FindingDraft]:
        r = await fetch(rc, check_id, url)
        if r is None or r.status_code != 200:
            return []
        m = _MAGE_VERSION.search(r.text[:500])
        if not m:
            return []
        version = m.group(1)
        ev = record(rc, check_id, r, f"Magento edition/version {version}")
        return [_draft(
            "Magento version is disclosed", Severity.LOW, url,
            f"The path /magento_version tells anyone the store runs Magento {version}. The exact version maps to "
            "published vulnerabilities an attacker can look up.",
            "It makes the store easier to target without probing.",
            "Block /magento_version at the web server and keep Magento patched; its security patches are released on a "
            "schedule and are worth tracking.",
            ev, "version_disclosure",
            repro=(f"GET {url}", f"The response names Magento {version}."),
        )]

    # -- Shopify -----------------------------------------------------------------------------

    def _shopify_note(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if "shopify" in _platforms(rc) and not (_platforms(rc) & WORDPRESS) and "magento" not in _platforms(rc):
            rc.note(check_id, "the store runs on Shopify, a hosted platform: it exposes no version and has no "
                              "xmlrpc or user-listing surface of its own, so those were not probed. Check any custom "
                              "apps and theme code separately.")  # fmt: skip
        return []
