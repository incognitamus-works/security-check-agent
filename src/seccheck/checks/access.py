"""C3 access-control checks (B11), between the run's own test accounts only.

Covered here:

* **C3.1 IDOR** - can test account A read an object that belongs to test
  account B (B's basket, B's address) by asking for B's id? And does a listing
  A can read include B's account record?
* **C3.2 Privilege escalation** - does an admin-only API (one whose path says
  so, answered for the admin account and refused when logged out) also answer
  for a normal user?
* **C3.4 Missing auth** - does an API return a test account's data to a
  request that isn't logged in at all?

How it stays safe (R8, P2):

* Every request is a GET. Paths whose words mean "this does something"
  (``change-password``, ``saveLoginIp``, ``continue-code/apply``) are never
  requested, even though they are GETs; the transport also refuses
  destructive-looking URLs without a permit.
* The only ids ever filled into a URL are ids the run's own test accounts were
  given: from their login response (Juice Shop's basket id) or from a listing
  one test account can see and the other can't. Nothing is enumerated or
  guessed, so no real customer's record is requested on purpose.
* Logins go through the gated foundation (``auth_session``). Each account's
  requests carry only that account's token and cookies (``isolated_jar``), and
  the run's cookie jar is put back afterwards.

All three checks read the same survey of responses, taken once per run and
again for verification. C3.5 (multi-step bypass) is in ``flow_steps``.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import SplitResult, parse_qsl, urlsplit

import httpx

from seccheck.checks._common import catch_all, fetch, origin
from seccheck.checks.auth_session import (
    Credential,
    Session,
    credentials,
    decode_jwt,
    identity_headers,
    isolated_jar,
    login_isolated,
)
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.checks.base import CheckModule, FindingDraft, NotApplicableError, RunContext, VerifyResult
from seccheck.language import english_name, english_words, fold, id_kind, plain_name, translate
from seccheck.models.findings import Finding, Severity
from seccheck.recon.sitemap import Endpoint
from seccheck.safety.harm import DESTRUCTIVE_WORDS, looks_destructive

# Caps, so one run's survey stays small whatever the site map holds.
MAX_COLLECTIONS = 30
MAX_OBJECT_PROBES = 20
MAX_PRIVATE_IDS = 2  # per collection and direction

# Path words that mean a GET does something (beyond DESTRUCTIVE_WORDS). Matched as whole words,
# after splitting camelCase, so "saveLoginIp" and "change-password" are both caught.
SIDE_EFFECT_WORDS = frozenset({
    "change", "save", "reset", "apply", "setup", "disable", "enable", "verify", "update", "set", "add",
    "create", "send", "repeat", "continue", "checkout", "logout", "signout", "login", "signin", "signup",
    "register", "upload", "import", "pay", "payment", "redeem", "coupon", "captcha", "chatbot", "socket",
    "confirm", "approve", "activate", "subscribe", "order", "track", "notify", "notification",
}) | DESTRUCTIVE_WORDS  # fmt: skip

ADMIN_WORDS = frozenset({
    "admin", "administration", "administrator", "management", "manage", "internal", "staff", "backoffice",
    "superuser", "moderator", "moderation",
})  # fmt: skip

# Login-response id keys -> the path word that names what they identify.
_ID_HINTS = {"bid": "basket", "cid": "cart", "uid": "user", "oid": "order"}
_PLACEHOLDERS = ("{id}", "{param}", "{uuid}")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WORD_RE = re.compile(r"[a-z]+")


def path_words(path: str) -> set[str]:
    """Its words, and the English for those in another language we know."""
    return set(_WORD_RE.findall(_CAMEL_RE.sub(" ", path).lower())) | english_words(path)


def _names(kind: str, segment: str) -> bool:
    """True if a path segment names this kind of object: basket -> /basket, /my-baskets, but not /basket-items."""
    found = _WORD_RE.findall(_CAMEL_RE.sub(" ", segment).lower())
    return any(w in (kind, kind + "s", kind + "es") for w in ("".join(found), *found[-1:]))


# Words with two meanings. "racun" is an account or an invoice, so the id of one could be somebody else's other.
_AMBIGUOUS = ("racun",)
_MY = frozenset({"my", "moj", "moja", "moje", "moji", "mein", "meine", "mi", "mis"})


def _same_kind(key: str, holder: str) -> bool:
    """Does this id key name what the path segment holds, in any language we know? ``korpaId`` and ``/basket``, ``/korpe``."""
    k = key.lower()
    kind = _ID_HINTS.get(k) or id_kind(key)
    if not kind or any(w in fold(f"{kind} {holder}").lower() for w in _AMBIGUOUS):
        return False
    if not translate(holder):
        return _names((translate(kind) or kind).lower(), holder)
    # Other languages put the main word first ("articulos-carrito" are items), so only a segment that names one thing will do.
    kinds = _WORD_RE.findall(translate(kind) or kind.lower())
    held = [w for w in _WORD_RE.findall(translate(holder)) if w not in _MY]
    return len(kinds) == len(held) == 1 and _names(kinds[0], held[0])


def _own_paths(template: str, ids: dict[str, str]) -> list[tuple[str, str]]:
    """(path, id): the template's last segment filled with those of an account's ids that fit it.

    The segment before the placeholder says what it holds. An id of any other kind (a basket's id as an
    invoice number) would be somebody else's object, so it is never used.
    """
    last = template.rsplit("/", 1)[-1]
    if last not in _PLACEHOLDERS or sum(template.count(p) for p in _PLACEHOLDERS) != 1:
        return []
    holder = template.split("/")[-2]
    out = []
    for key, val in ids.items():
        if _same_kind(key, holder):
            out.append((template[: -len(last)] + val, val))
    return out


def safe_to_get(path: str) -> bool:
    """A GET on this path is read-only as far as its words tell (and it isn't destructive-looking)."""
    return not (path_words(path) & SIDE_EFFECT_WORDS) and not looks_destructive(path)


def _json(resp: httpx.Response | None) -> Any:
    if resp is None or resp.status_code != 200:
        return None
    try:
        return resp.json()
    except ValueError:
        return None


def _has_data(body: Any) -> bool:
    if isinstance(body, dict) and set(body) <= {"status", "data", "message"} and "data" in body:
        body = body["data"]
    return body not in (None, {}, [], "")


def _same(a: Any, b: Any) -> bool:
    return a is not None and json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def _items(body: Any) -> list[dict[str, Any]]:
    if isinstance(body, dict):
        body = body.get("data", body)
    return [x for x in body if isinstance(x, dict)] if isinstance(body, list) else []


def _item_ids(body: Any) -> list[str]:
    return [str(x["id"]) for x in _items(body) if isinstance(x.get("id"), (int, str)) and not isinstance(x["id"], bool)]


def _names_account(resp: httpx.Response, acct: Account) -> bool:
    """Does the answer say it is about this account: its email address, or a record that carries its user id?"""
    if _mentions(resp, acct.email):
        return True
    body = _json(resp)
    records = _items(body) or [r for r in (body, body.get("data") if isinstance(body, dict) else None) if isinstance(r, dict)]
    return acct.user_id is not None and any(
        str(v) == acct.user_id for r in records for k, v in r.items() if (english_name(k) or plain_name(k)) in ("userid", "customerid"))


def _mentions(resp: httpx.Response | None, email: str | None) -> bool:
    return bool(email) and resp is not None and resp.status_code == 200 and email.lower() in resp.text.lower()


@dataclass
class Account:
    label: str  # "test account A", never the username (it goes in the report)
    session: Session
    email: str | None  # only if the username looks like an email; used to spot it in other responses
    user_id: str | None


@dataclass
class ObjectProbe:
    template: str  # e.g. /rest/basket/{param}
    url: str
    owner: Account
    other: Account
    as_owner: httpx.Response | None = None
    as_other: httpx.Response | None = None
    as_anon: httpx.Response | None = None


@dataclass
class Collection:
    path: str
    url: str
    responses: dict[str, httpx.Response | None] = field(default_factory=dict)  # "A", "B", "anon", "admin"


@dataclass
class Survey:
    a: Account
    b: Account
    admin: Account | None
    collections: list[Collection]
    probes: list[ObjectProbe]
    notes: list[str]


def _account(label: str, session: Session) -> Account:
    email = session.credential.username if "@" in session.credential.username else None
    uid = next((v for k, v in session.ids.items() if k.lower() in ("id", "userid") or english_name(k) == "userid"), None)
    if uid is None and session.token and (jwt := decode_jwt(session.token)):
        payload = jwt["payload"]
        for c in (payload, payload.get("data") if isinstance(payload.get("data"), dict) else {}):
            if isinstance(c.get("id"), (int, str)) and not isinstance(c.get("id"), bool):
                uid = str(c["id"])
                break
    return Account(label, session, email, uid)


class AccessControlModule(CheckModule):
    check_ids = ("C3.1", "C3.2", "C3.3", "C3.4", "C3.6")

    async def run(self, check_id: str, rc: RunContext) -> list[FindingDraft]:
        if check_id == "C3.3":
            return await self._mass_assignment(rc)
        if check_id == "C3.6":
            return await self._guessable_links(rc)
        survey = await self._survey(rc, check_id)
        for n in survey.notes:
            rc.note(check_id, n)
        if check_id == "C3.1":
            return self._idor(rc, survey)
        if check_id == "C3.2":
            if survey.admin is None:
                raise NotApplicableError("needs an admin test account with credentials set in the environment "
                                         "(and a working login for it)")  # fmt: skip
            return self._privilege(rc, survey)
        if check_id == "C3.4":
            return self._missing_auth(rc, survey)
        return []

    async def verify(self, check_id: str, finding: Finding, rc: RunContext) -> VerifyResult | None:
        if check_id in ("C3.3", "C3.6"):
            try:
                again = await self.run(check_id, rc)
            except NotApplicableError as e:
                return VerifyResult(False, note=f"could not check again: {e.reason}")
            if any(d.title == finding.title for d in again):
                return VerifyResult(True, note="checked again: still present")
            return VerifyResult(False, note="checked again: not seen the second time")
        # One fresh survey, shared by every C3 verification: a second, independent reproduction.
        try:
            survey = await self._survey(rc, check_id, key="c3:verify-survey")
        except NotApplicableError as e:
            return VerifyResult(False, note=f"could not check again: {e.reason}")
        derive = {"C3.1": self._idor, "C3.2": self._privilege, "C3.4": self._missing_auth}[check_id]
        if check_id == "C3.2" and survey.admin is None:
            return VerifyResult(False, note="checked again: the admin login did not work the second time")
        if any(d.title == finding.title for d in derive(rc, survey)):
            return VerifyResult(True, note="checked again: still present")
        return VerifyResult(False, note="checked again: not seen the second time")

    # -- the shared survey -------------------------------------------------------------------

    async def _survey(self, rc: RunContext, check_id: str, key: str = "c3:survey") -> Survey:
        cached = rc.scratch.get(key)
        if isinstance(cached, Survey):
            return cached
        users = credentials(rc, "user")
        if len(users) < 2:
            raise NotApplicableError("needs two user test accounts with credentials set in the environment, "
                                     "so one can try to read the other's data")  # fmt: skip
        admins = credentials(rc, "admin")
        with isolated_jar(rc):
            survey = await self._take_survey(rc, check_id, users[0], users[1], admins[0] if admins else None)
        rc.scratch[key] = survey
        return survey

    async def _take_survey(
        self, rc: RunContext, check_id: str, u1: Credential, u2: Credential, adm: Credential | None,
    ) -> Survey:
        notes: list[str] = []
        s1, s2 = await login_isolated(rc, u1, check_id), await login_isolated(rc, u2, check_id)
        if not (s1.authenticated and s2.authenticated):
            bad = s1 if not s1.authenticated else s2
            raise NotApplicableError(f"could not log in both user test accounts ({bad.detail or 'no session'}); "
                                     "access-control checks need two working logins")  # fmt: skip
        a, b = _account("test account A", s1), _account("test account B", s2)
        admin = None
        if adm is not None:
            sa = await login_isolated(rc, adm, check_id)
            if sa.authenticated:
                admin = _account("the admin test account", sa)
            else:
                notes.append(f"admin test account could not log in ({sa.detail or 'no session'}); C3.2 not assessed")

        base = origin(rc.scope.target)
        who: dict[str, Account | None] = {"A": a, "B": b, "anon": None}
        if admin:
            who["admin"] = admin

        async def get(url: str, acct: Account | None) -> httpx.Response | None:
            headers = {"Accept": "application/json", **identity_headers(rc, acct.session if acct else None)}
            return await fetch(rc, check_id, url, headers=headers)

        collections: list[Collection] = []
        for path in self._collection_paths(rc)[:MAX_COLLECTIONS]:
            col = Collection(path, base + path)
            for key, acct in who.items():
                col.responses[key] = await get(col.url, acct)
            collections.append(col)

        probes = self._object_probes(rc, a, b, collections)
        skipped = max(0, len(probes) - MAX_OBJECT_PROBES)
        probes = probes[:MAX_OBJECT_PROBES]
        for p in probes:
            p.as_owner = await get(p.url, p.owner)
            p.as_other = await get(p.url, p.other)
            p.as_anon = await get(p.url, None)
        if skipped:
            notes.append(f"{skipped} object probe(s) left out to stay under the cap of {MAX_OBJECT_PROBES}")
        notes.append(f"surveyed {len(collections)} API listing(s) and {len(probes)} object(s) owned by the test "
                     "accounts, as each account and logged out (GET only; ids only from the test accounts' own data)")  # fmt: skip
        return Survey(a, b, admin, collections, probes, notes)

    def _endpoints(self, rc: RunContext, endpoints: list[Endpoint] | None = None):
        """Those endpoints (default: the APIs) that are on the target itself and safe to GET."""
        host = rc.scope.target.split("://", 1)[-1].split("/", 1)[0]
        for e in rc.sitemap.api_endpoints() if endpoints is None else endpoints:
            if e.host and e.host != host:
                continue
            if e.method not in (None, "GET") or not safe_to_get(e.path):
                continue
            yield e

    def _collection_paths(self, rc: RunContext) -> list[str]:
        """GET-able API paths without placeholders. Method-unknown paths only under /api/ (REST collections)."""
        out = []
        for e in self._endpoints(rc):
            if "{" in e.path:
                continue
            if e.method is None and not e.path.startswith("/api/"):
                continue
            out.append(e.path)
        return list(dict.fromkeys(out))

    def _object_probes(self, rc: RunContext, a: Account, b: Account, cols: list[Collection]) -> list[ObjectProbe]:
        probes: list[ObjectProbe] = []
        seen: set[str] = set()
        base = origin(rc.scope.target)

        def add(template: str, path: str, owner: Account, other: Account) -> None:
            if path not in seen and safe_to_get(path):
                seen.add(path)
                probes.append(ObjectProbe(template, base + path, owner, other))

        # 1. Templated endpoints, filled with an id the owner's own login response gave it.
        for e in self._endpoints(rc):
            for owner, other in ((b, a), (a, b)):
                for path, _ in _own_paths(e.path, owner.session.ids):
                    add(e.path, path, owner, other)

        # 2. Items one account sees in a listing and the other doesn't: ask for them by id as the other.
        for col in cols:
            body_a, body_b = _json(col.responses.get("A")), _json(col.responses.get("B"))
            ids_a, ids_b = _item_ids(body_a), _item_ids(body_b)
            for owner, other, mine, theirs in ((b, a, ids_b, ids_a), (a, b, ids_a, ids_b)):
                private = [i for i in mine if i not in theirs][:MAX_PRIVATE_IDS]
                for i in private:
                    add(col.path + "/{id}", f"{col.path}/{i}", owner, other)
        return probes

    # -- C3.1 IDOR ---------------------------------------------------------------------------

    def _idor(self, rc: RunContext, s: Survey) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        done: set[str] = set()
        for p in s.probes:
            own, other, anon = _json(p.as_owner), _json(p.as_other), _json(p.as_anon)
            if not _has_data(own) or not _same(other, own) or _same(anon, own) or p.template in done:
                continue  # owner sees nothing, the other account is refused/sees something else, or it's public
            done.add(p.template)
            ev = tuple(e for e in (
                rc.evidence.record_http(p.as_other, check_id="C3.1", label=f"IDOR: {p.other.label} reading {p.owner.label}'s object"),
                rc.evidence.record_http(p.as_owner, check_id="C3.1", label=f"IDOR: {p.owner.label} reading its own object"),
            ) if e)  # fmt: skip
            out.append(FindingDraft(
                title=f"One test account can read another's object at {p.template}",
                severity=Severity.HIGH, url=p.url,
                description=f"Logged in as {p.other.label}, a request for {p.url} (an object that belongs to "
                            f"{p.owner.label}) returned the same data {p.owner.label} gets for it. The server does not "
                            "check that the object belongs to the account asking. A logged-out request did not get the "
                            "same data, so the object is not simply public.",
                business_impact="Any customer can read other customers' data by changing an id in the request, a data "
                                "breach that can be reported to regulators and costs customer trust.",
                recommendation=f"On {p.template}, look the object up together with the logged-in user (e.g. "
                               "WHERE id = ? AND user_id = ?) and answer 403/404 when it isn't theirs.",
                reproduction=(f"Log in as {p.owner.label} and GET {p.url}: note the data",
                              f"Log in as {p.other.label} and GET {p.url}: the same data comes back"),
                evidence_ids=ev, tags=("idor",),
            ))  # fmt: skip

        for col in s.collections:
            for reader, subject, key in ((s.a, s.b, "A"), (s.b, s.a, "B")):
                resp = col.responses.get(key)
                if not self._lists_account(resp, subject) or self._lists_account(col.responses.get("anon"), subject):
                    continue
                ev = rc.evidence.record_http(resp, check_id="C3.1", label=f"listing: {reader.label} sees {subject.label}")
                out.append(FindingDraft(
                    title=f"A test account can list other accounts' records at {col.path}",
                    severity=Severity.HIGH, url=col.url,
                    description=f"Logged in as {reader.label}, GET {col.url} returned a listing that includes "
                                f"{subject.label}'s account record. A normal account should only see its own. A "
                                "logged-out request did not get it, so this is behind the login but not limited to the "
                                "owner.",
                    business_impact="Every customer can download other customers' account details (emails and "
                                    "whatever else the records hold), a data breach at scale.",
                    recommendation=f"Limit {col.path} to the caller's own records, or to admins; return only the "
                                   "fields the page needs.",
                    reproduction=(f"Log in as {reader.label}", f"GET {col.url}", f"Find {subject.label}'s record in the result"),
                    evidence_ids=(ev,) if ev else (), tags=("idor", "pii_exposure"),
                ))  # fmt: skip
                break  # one finding per listing
        if not out:
            rc.note("C3.1", "neither user test account could read the other's objects or records in what was surveyed")
        return out

    def _lists_account(self, resp: httpx.Response | None, acct: Account) -> bool:
        """The listing holds ``acct``'s account record: an item whose email field is its email, or (in a
        user listing) whose id is its user id. A mere mention (an author name on a review) doesn't count."""
        items = _items(_json(resp))
        if acct.email and any(
            isinstance(v, str) and k.lower() == "email" and v.lower() == acct.email.lower()
            for it in items for k, v in it.items()
        ):  # fmt: skip
            return True
        if acct.user_id is None or resp is None or not any(w.startswith("user") for w in path_words(resp.request.url.path)):
            return False
        return acct.user_id in _item_ids(_json(resp))

    # -- C3.2 privilege escalation -----------------------------------------------------------

    def _privilege(self, rc: RunContext, s: Survey) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        admin_cols = [c for c in s.collections if path_words(c.path) & ADMIN_WORDS]
        for col in admin_cols:
            adm, anon = _json(col.responses.get("admin")), col.responses.get("anon")
            if not _has_data(adm) or (anon is not None and anon.status_code == 200):
                continue  # the admin sees nothing, or it's open to everyone (that's not escalation)
            for key, acct in (("A", s.a), ("B", s.b)):
                if not _same(_json(col.responses.get(key)), adm):
                    continue
                ev = tuple(e for e in (
                    rc.evidence.record_http(col.responses[key], check_id="C3.2", label=f"admin API as {acct.label}"),
                    rc.evidence.record_http(col.responses["admin"], check_id="C3.2", label="admin API as the admin account"),
                ) if e)  # fmt: skip
                out.append(FindingDraft(
                    title=f"A normal account gets the admin answer at {col.path}",
                    severity=Severity.HIGH, url=col.url,
                    description=f"{col.path} reads as an admin function and refuses logged-out requests, but logged "
                                f"in as {acct.label} (a normal user) it returned the same data as for the admin account.",
                    business_impact="Any customer account can reach administrator data or functions.",
                    recommendation=f"Check the caller's role on the server for {col.path}, not only in the user "
                                   "interface.",
                    reproduction=(f"GET {col.url} as the admin account", f"GET {col.url} as {acct.label}: same answer"),
                    evidence_ids=ev, tags=("privilege_escalation",),
                ))  # fmt: skip
                break
        if not admin_cols:
            rc.note("C3.2", "recon found no GET-able API whose path names an admin function; admin pages guarded only "
                            "in the browser are not tested yet")  # fmt: skip
        return out

    # -- C3.4 missing auth -------------------------------------------------------------------

    def _missing_auth(self, rc: RunContext, s: Survey) -> list[FindingDraft]:
        out: list[FindingDraft] = []
        for col in s.collections:
            anon = col.responses.get("anon")
            who = next((acct for acct in (s.a, s.b) if self._lists_account(anon, acct) or _mentions(anon, acct.email)), None)
            if who is None:
                continue
            ev = rc.evidence.record_http(anon, check_id="C3.4", label="logged-out request")
            out.append(self._missing_auth_draft(col.path, col.url, f"data that identifies {who.label} (its email address)", ev))
        for p in s.probes:
            own, anon = _json(p.as_owner), _json(p.as_anon)
            if _has_data(own) and _same(anon, own) and not any(d.url == p.url for d in out):
                ev = rc.evidence.record_http(p.as_anon, check_id="C3.4", label="logged-out request")
                out.append(self._missing_auth_draft(p.template, p.url, f"{p.owner.label}'s object", ev))
        if not out:
            rc.note("C3.4", "no surveyed API returned a test account's data to a logged-out request")
        return out

    @staticmethod
    def _missing_auth_draft(path: str, url: str, what: str, ev: str | None) -> FindingDraft:
        return FindingDraft(
            title=f"{path} returns test-account data without logging in",
            severity=Severity.HIGH, url=url,
            description=f"A request to {url} with no session at all returned {what}.",
            business_impact="Anyone on the internet can read customer data without an account, and automate it.",
            recommendation=f"Require a valid session on {path} and limit the answer to the caller's own data.",
            reproduction=(f"GET {url} with no cookies or Authorization header",),
            evidence_ids=(ev,) if ev else (), tags=("missing_auth", "pii_exposure"),
        )  # fmt: skip


    # -- C3.3 mass assignment (staging only) -------------------------------------------------

    _PRIV_FIELDS = {"role": "admin", "isAdmin": True, "isAdministrator": True, "admin": True,
                    "is_admin": True, "isStaff": True, "verified": True, "emailVerified": True}  # fmt: skip

    def _registration_url(self, rc: RunContext) -> str | None:
        base = origin(rc.scope.target)
        flow = rc.sitemap.flow("registration")
        for ep in flow.endpoints if flow else []:  # "METHOD /path"
            method, _, path = ep.partition(" ")
            if method.upper() == "POST" and "login" not in path.lower():
                return base + path
        for f in rc.sitemap.forms:
            if "registration" in f.kinds and f.action and f.method.upper() == "POST" and f.action.startswith(base):
                return f.action
        return None

    async def _mass_assignment(self, rc: RunContext) -> list[FindingDraft]:
        url = self._registration_url(rc)
        if url is None:
            raise NotApplicableError("recon found no registration endpoint to send extra fields to")
        if looks_destructive(url):
            raise NotApplicableError("the registration endpoint has a destructive-looking URL; not tested")
        domain = (getattr(rc.scope, "test_inbox", None) and rc.scope.test_inbox.domain) or "seccheck-test.invalid"
        with isolated_jar(rc):
            control = await self._register(rc, url, domain, extra=None)
            if control is None or not isinstance(control, dict):
                rc.partial("C3.3", "the registration endpoint did not return a readable account record, so extra fields "
                                "could not be compared; mass assignment not assessed")  # fmt: skip
                return []
            tampered = await self._register(rc, url, domain, extra=self._PRIV_FIELDS)
            if isinstance(tampered, int) and 400 <= tampered < 500:
                rc.note("C3.3", f"a sign-up with extra privileged fields was refused (HTTP {tampered}), a normal one was not")
                return []
            if not isinstance(tampered, dict):
                rc.partial("C3.3", "the tampered registration returned no record; not assessed")
                return []
        out: list[FindingDraft] = []
        for field, value in self._PRIV_FIELDS.items():
            got, base_got = self._record_field(tampered, field), self._record_field(control, field)
            if got is not None and self._matches(got, value) and not self._matches(base_got, value):
                out.append(FindingDraft(
                    title=f"Registration accepts a privileged field from the client ({field})",
                    severity=Severity.HIGH, url=url,
                    description=f"Sending an extra '{field}' field in the sign-up request set it on the new account "
                                f"(the account came back with {field}={got!r}), while a normal sign-up did not. The "
                                "server trusts fields the client sent instead of setting them itself (mass assignment).",
                    business_impact="A customer can register themselves as an administrator or as a verified/paid "
                                    "user, taking control or getting benefits they never paid for.",
                    recommendation=f"Never bind request fields straight to the model. Accept only an explicit allow-"
                                   f"list of fields on sign-up; set '{field}' and other privileges on the server.",
                    reproduction=(f"POST {url} with the normal fields plus \"{field}\": {value!r}",
                                  f"The created account has {field} set to that value"),
                    tags=("mass_assignment",),
                ))  # fmt: skip
                break  # one finding is enough; the others would say the same
        if not out:
            rc.note("C3.3", "extra privileged fields sent at sign-up were not reflected on the new account")
        return out

    async def _register(self, rc: RunContext, url: str, domain: str, extra: dict | None) -> object | None:
        pw = "Sc!" + secrets.token_urlsafe(12)
        email = f"sc-mass-{secrets.token_hex(5)}@{domain}"
        body = {"email": email, "username": email.split("@")[0], "password": pw, "passwordRepeat": pw,
                "repeatPassword": pw, "passwordConfirm": pw, "password_confirmation": pw,
                "securityQuestion": {"id": 2}, "securityAnswer": secrets.token_hex(6)}  # fmt: skip
        if extra:
            body.update(extra)
        label = "mass-assignment: tampered sign-up" if extra else "mass-assignment: control sign-up"
        intent = ActionIntent(
            check_id="C3.3", method="POST", url=url,
            what=("Register a throwaway account with extra privileged fields" if extra
                  else "Register a throwaway control account"),
            risk="Creates a throwaway account on staging; it cannot be auto-deleted, so it is left behind.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=False,
        )  # fmt: skip
        if not await rc.gate.authorize(intent):
            return None
        try:
            resp = await rc.http.request("POST", url, json=body, headers={"Content-Type": "application/json"},
                                         follow_redirects=True, extensions=tag("C3.3"))  # fmt: skip
        except (OutOfScopeError, httpx.HTTPError):
            return None
        rc.evidence.record_http(resp, check_id="C3.3", label=label)
        if resp.status_code >= 400 or "json" not in resp.headers.get("content-type", "").lower():
            return resp.status_code
        try:
            data = resp.json()
        except ValueError:
            return resp.status_code
        return data.get("data", data) if isinstance(data, dict) else data

    @staticmethod
    def _record_field(record: dict, field: str) -> object | None:
        low = {k.lower(): v for k, v in record.items()}
        return low.get(field.lower())

    @staticmethod
    def _matches(got: object, want: object) -> bool:
        if isinstance(want, bool):
            return got is True or (isinstance(got, str) and got.lower() in ("true", "1", "yes"))
        return isinstance(got, str) and got.lower() == str(want).lower()

    # -- C3.6 guessable private links --------------------------------------------------------

    _DOC_WORDS = frozenset({"invoice", "invoices", "receipt", "receipts", "order", "orders", "share", "shared",
                            "document", "documents", "export", "exports", "download", "downloads", "report",
                            "reports", "statement", "statements", "ftp", "attachment", "attachments"})  # fmt: skip

    async def _guessable_links(self, rc: RunContext) -> list[FindingDraft]:
        users = credentials(rc, "user")
        if not users:
            raise NotApplicableError("needs a user test account to find a document only it should see")
        with isolated_jar(rc):
            s = await login_isolated(rc, users[0], "C3.6")
            if not s.authenticated:
                rc.partial("C3.6", f"could not log in the test account ({s.detail or 'no session'}); not assessed")
                return []
            urls = self._document_urls(rc, s)
            if not urls:
                rc.note("C3.6", "found no document link (invoice, order, receipt, export) with an id known to be the "
                                "test account's own, so none was requested")  # fmt: skip
                return []
            out: list[FindingDraft] = []
            done: set[str] = set()
            acct = _account("the test account", s)
            unknown: list[str] = []
            for template, url, ident, own in urls:
                if template in done:
                    continue
                as_owner = await self._doc_get(rc, url, s)
                if as_owner is None or as_owner.status_code != 200 or not as_owner.content:
                    continue
                as_anon = await self._doc_get(rc, url, None)
                if as_anon is None or as_anon.status_code != 200 or as_anon.content != as_owner.content:
                    continue  # the link needs a login after all
                if not own and not _names_account(as_anon, acct):
                    if not (await catch_all(rc, "C3.6", origin(rc.scope.target))).matches(as_anon):
                        unknown.append(template)
                    continue  # open to everyone, but perhaps on purpose
                done.add(template)
                weak = self._guessable_id(ident)
                ev = rc.evidence.record_http(as_anon, check_id="C3.6", label=f"document reachable without login: {template}")
                out.append(FindingDraft(
                    title=f"Private document is reachable without login at {template}",
                    severity=Severity.HIGH if weak else Severity.MEDIUM, url=url,
                    description=f"A document the test account gets when it is logged in was returned to a request with "
                                f"no session at all. Its link uses the identifier {self._id_shape(ident)}"
                                + (f", which is {weak}, so other customers' documents can be found by changing it. "
                                   if weak else ". ")
                                + "Neighbouring ids were not requested, to avoid reading real customers' documents.",
                    business_impact="Anyone with the link, or who guesses the id, can read customers' invoices, "
                                    "orders or exports - personal and financial data - without an account.",
                    recommendation="Require a login and check ownership for per-user documents, and use long random "
                                   "identifiers (or signed, expiring links) instead of sequential ids.",
                    reproduction=(f"As the test account, open {url}", f"Request the same URL with no cookies or token",
                                  "The document still comes back"),
                    evidence_ids=(ev,) if ev else (),
                    tags=("guessable_link", "missing_auth") if weak else ("missing_auth",),
                ))  # fmt: skip
                if len(out) >= 3:
                    break
            if unknown := [t for t in dict.fromkeys(unknown) if t not in done]:
                rc.partial("C3.6", f"{', '.join(unknown[:5])}: found after login and open without one, but nothing in it says whose it is, "
                                   "so it may be public on purpose; check by hand")  # fmt: skip
            elif not out:
                rc.note("C3.6", "the per-user documents found all required a login")
            return out

    def _document_urls(self, rc: RunContext, s: Session) -> list[tuple[str, str, str, bool]]:
        """(template, url, identifier, is it known to be the account's own?) for documents the account may open. GET only."""
        base = origin(rc.scope.target)
        out: list[tuple[str, str, str, bool]] = []
        seen: set[str] = set()

        def add(template: str, path: str, ident: str, own: bool = True) -> None:
            if path not in seen and safe_to_get(path):
                seen.add(path)
                out.append((template, base + path, ident, own))

        for e in self._endpoints(rc, rc.sitemap.api_endpoints() + [x for x in rc.sitemap.endpoints if not x.api]):
            if not (path_words(e.path) & self._DOC_WORDS):
                continue
            for path, ident in _own_paths(e.path, s.ids):
                add(e.path, path, ident)
            # An address recon opened as this account and never saw as a visitor. It may still be somebody else's
            # (a page behind the login can link to anything), so what comes back has to name the account.
            if e.logged_in and {"html", "xhr"} & set(e.sources):
                for ex in e.examples:
                    p = urlsplit(ex)
                    if (ident := self._document_id(e.path, p)) and "[REDACTED" not in ex:
                        add(e.path, p.path + (f"?{p.query}" if p.query else ""), ident, False)
        return out[:10]

    def _document_id(self, template: str, address: SplitResult) -> str:
        """The part of a document's address that picks this one: ``?invoice=7``, ``/invoices/7``, ``/files/march.pdf``. "" if none."""
        for k, v in parse_qsl(address.query):
            if v and (k.lower() in ("no", "nr", "number", "file", "doc", "key") or k.lower().endswith("id") or id_kind(k)
                      or path_words(k) & self._DOC_WORDS):  # fmt: skip
                return v
        last = address.path.rsplit("/", 1)[-1]
        return last if template.rsplit("/", 1)[-1].startswith("{") or "." in last else ""

    async def _doc_get(self, rc: RunContext, url: str, s: Session | None) -> httpx.Response | None:
        headers = {"Accept": "*/*", **identity_headers(rc, s)}
        return await fetch(rc, "C3.6", url, headers=headers)

    @staticmethod
    def _id_shape(ident: str) -> str:
        if ident.isdigit():
            return f"a sequential number ({len(ident)} digits)"
        return f"a {len(ident)}-character token"

    @staticmethod
    def _guessable_id(ident: str) -> str | None:
        if ident.isdigit():
            return "a short sequential number" if len(ident) <= 7 else "a number (can be enumerated)"
        if re.fullmatch(r"[0-9a-f]+", ident, re.I) and len(ident) < 16:
            return "a short hex string"
        if len(ident) < 10 and not re.search(r"[-_]", ident):
            return "a short identifier"
        return None
