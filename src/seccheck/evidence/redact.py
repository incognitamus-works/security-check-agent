"""Redaction at capture (R12): scrub secrets and PII *before* evidence is written.

Everything the evidence store saves passes through a ``Redactor`` first; the
store has no way to save unredacted text. The redactor removes:

* cookies (``Cookie`` values, the value part of ``Set-Cookie``; names and
  attributes are kept because C7 checks cookie flags),
* auth headers (``Authorization`` keeps its scheme, e.g. ``Bearer [REDACTED...]``)
  and any header whose name looks secret,
* values of secret-looking fields in JSON, forms, multipart bodies, query
  strings, URL fragments, HTML ``<input>``/``<meta>`` tags and ``name = value``
  text (``.env`` files, JS),
* token formats recognised anywhere: JWTs, private keys, common API keys
  (AWS, Stripe, GitHub, Google, Slack), bearer/basic credentials,
* PII: email addresses, payment card numbers (Luhn-checked), phone numbers in
  international or US format,
* every *known secret*: test-account usernames and passwords from the
  environment, and each value the redactor has already removed once this run
  (a session cookie learned from ``Set-Cookie`` is also scrubbed when it later
  appears in a body or URL). Plain, URL-encoded, JSON-escaped and HTML-escaped
  forms are all matched.

A removed value becomes ``[REDACTED:<kind>#<tag>]``. The tag is an HMAC of the
value under a key that lives only in memory for this run, so the same value
gets the same tag (evidence can still show "the token in request 2 is the one
from response 1") but the tag can't be reversed or brute-forced from disk.

The bias is towards over-redaction: a false positive costs some readability, a
false negative puts a secret on disk.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import re
import secrets
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit, urlunsplit

from seccheck.language import translate

PLACEHOLDER_RE = re.compile(r"\[REDACTED:[a-z_]+#[0-9a-f]{8}\]")
_NOT_PLACEHOLDER = r"(?!\[REDACTED:)"

# A field/header/parameter name containing one of these is treated as secret.
_SENSITIVE_PARTS = (
    "token", "secret", "password", "passwd", "pwd", "apikey", "accesskey", "auth", "session",
    "cookie", "credential", "jwt", "otp", "nonce", "signature", "csrf", "xsrf", "privatekey",
    "ssn", "cvv", "cvc", "cardnumber", "iban", "mfa", "bearer",
)  # fmt: skip
# Short names that are secret only on their own (OAuth "code", "key", "sig", ...).
_SENSITIVE_EXACT = {"code", "key", "sig", "pass", "pin", "sid", "sessid", "phpsessid"}
# Header names that match the rules above but carry nothing secret and matter for checks.
_HEADER_KEEP = {"www-authenticate", "proxy-authenticate", "authentication-info", "content-security-policy"}
_URL_HEADERS = {"location", "content-location", "referer", "origin", "link", "refresh"}

MIN_KNOWN_SECRET = 4  # shorter values would wipe out ordinary text
MAX_REDACT_CHARS = 5_000_000  # larger text is not stored at all (see store.py)


def normalize_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def is_sensitive_name(name: str) -> bool:
    """Also for names in the other languages we know: ``lozinka``, ``Passwort``, ``contraseña``."""
    names = (normalize_name(name), normalize_name(translate(name)))
    return any(n in _SENSITIVE_EXACT or any(p in n for p in _SENSITIVE_PARTS) for n in names)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Anchored at the start of a word and length-capped, so long runs of word characters stay linear.
_NAME = r"(?<![\w.-])[\w.-]{0,40}?(?:passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|session|cookie|credential|csrf|xsrf|jwt|otp|lozink|лозинк|passwor[dt]|kennwort|contrase[nñ])[\w.-]{0,40}"
_ASSIGN_RE = re.compile(
    rf"""(?ix)
    (?P<q1>["']?)(?P<name>{_NAME})(?P=q1)      # the name, optionally quoted
    (?P<sep>\s*(?::|=|=>)\s*)
    (?P<q2>["']?)(?:(?:bearer|basic)\s+)?       # "Authorization: Bearer <val>" redacts the credential, not the scheme
    {_NOT_PLACEHOLDER}(?P<val>[^\s"'&,;<>{{\[(][^\s"'&,;<>]*)   # not an object/array opener
    """
)
_TAG_RE = re.compile(r"<(?:input|meta)\b[^>]*>", re.I)
_ATTR_RE = re.compile(r"""([\w:-]+)(\s*=\s*)("[^"]*"|'[^']*'|[^\s>"']+)""")
_MULTIPART_RE = re.compile(
    r'(Content-Disposition:[^\r\n]*\bname="(?P<name>[^"]*)"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)(?P<val>.*?)(?=\r?\n--)',
    re.I | re.S,
)

# (kind, pattern, group holding the secret; 0 = whole match)
_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), 0),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), 0),
    ("api_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}"), 0),
    ("api_key", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"), 0),
    ("api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), 0),
    ("api_key", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), 0),
    # "Bearer <token>" in free text; the value must look like a credential (a digit or base64 padding),
    # so prose such as "basic understanding" is left alone. Headers are handled separately.
    ("auth", re.compile(rf"(?i)\b(?:bearer|basic)\s+{_NOT_PLACEHOLDER}((?=[A-Za-z._~+/-]*[0-9=])[A-Za-z0-9._~+/=-]{{8,}})"), 1),
    ("email", re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"), 0),
    ("card", re.compile(r"(?<![\d-])[2-6]\d{3}(?:[ -]?\d){9,15}(?![\d-])"), 0),
    ("phone", re.compile(r"(?<![\w+])\+\d{1,3}[ .-]?\(?\d{1,4}\)?(?:[ .-]?\d{2,4}){2,4}(?![\w])"), 0),
    ("phone", re.compile(r"(?<![\w(])\(\d{3}\)\s?\d{3}-\d{4}(?!\d)"), 0),
]


class Redactor:
    """Scrubs text, headers, URLs and bodies. One per run; not shared across runs."""

    def __init__(self, known_secrets: Iterable[str] = (), *, key: bytes | None = None):
        self._key = key or secrets.token_bytes(32)
        self._known: set[str] = set()
        self._known_re: re.Pattern[str] | None = None
        self.counts: Counter[str] = Counter()
        for s in known_secrets:
            self.learn(s)

    @classmethod
    def for_scope(cls, scope: Any, env: Mapping[str, str]) -> Redactor:
        """Known secrets = every test-account username and password in the environment."""
        values = []
        for acct in getattr(scope, "test_accounts", []):
            values += [env.get(acct.username_env, ""), env.get(acct.password_env, "")]
        return cls(v for v in values if v)

    # -- known secrets -----------------------------------------------------

    def learn(self, value: str) -> None:
        """Treat ``value`` (and its encoded forms) as secret from now on."""
        value = value.strip()
        if len(value) < MIN_KNOWN_SECRET or PLACEHOLDER_RE.fullmatch(value):
            return
        forms = {value, quote(value, safe=""), quote_plus(value), json.dumps(value)[1:-1], html.escape(value)}
        new = forms - self._known
        if new:
            self._known |= new
            self._known_re = None

    @property
    def known_count(self) -> int:
        return len(self._known)

    def _known_pattern(self) -> re.Pattern[str] | None:
        if self._known_re is None and self._known:
            alts = sorted(self._known, key=len, reverse=True)  # longest first
            self._known_re = re.compile("|".join(re.escape(a) for a in alts))
        return self._known_re

    # -- placeholders --------------------------------------------------------

    def tag(self, value: str) -> str:
        return hmac.new(self._key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:8]

    def placeholder(self, kind: str, value: str, *, learn: bool = True) -> str:
        if PLACEHOLDER_RE.fullmatch(value):
            return value
        if learn:
            self.learn(value)
        self.counts[kind] += 1
        return f"[REDACTED:{kind}#{self.tag(value)}]"

    # -- text ---------------------------------------------------------------

    def text(self, s: str) -> str:
        """Scrub free text (bodies, header values, notes)."""
        if not s:
            return s
        s = self._sub(_PATTERNS[0][1], "private_key", 0, s)
        known = self._known_pattern()
        if known is not None:
            s = known.sub(lambda m: self.placeholder("secret", m.group(0), learn=False), s)
        s = _TAG_RE.sub(self._tag_sub, s)
        s = _ASSIGN_RE.sub(self._assign_sub, s)
        for kind, pat, group in _PATTERNS[1:]:
            s = self._sub(pat, kind, group, s)
        return s

    def _sub(self, pat: re.Pattern[str], kind: str, group: int, s: str) -> str:
        def repl(m: re.Match[str]) -> str:
            value = m.group(group)
            if kind == "card":
                digits = re.sub(r"\D", "", value)
                if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                    return m.group(0)
            ph = self.placeholder(kind, value)
            if group == 0:
                return ph
            start, end = m.span(group)
            off = m.start(0)
            whole = m.group(0)
            return whole[: start - off] + ph + whole[end - off :]

        return pat.sub(repl, s)

    def _assign_sub(self, m: re.Match[str]) -> str:
        val = m.group("val")
        return m.group(0)[: m.start("val") - m.start(0)] + self.placeholder("secret", val) + m.group(0)[m.end("val") - m.start(0) :]

    def _tag_sub(self, m: re.Match[str]) -> str:
        tag = m.group(0)
        attrs = {k.lower(): v.strip("\"'") for k, _, v in _ATTR_RE.findall(tag)}
        is_password = attrs.get("type", "").lower() == "password"
        named = attrs.get("name", "") or attrs.get("id", "") or attrs.get("property", "")
        if not (is_password or (named and is_sensitive_name(named))):
            return tag
        target = "content" if tag[1:5].lower() == "meta" else "value"

        def attr_repl(a: re.Match[str]) -> str:
            if a.group(1).lower() != target:
                return a.group(0)
            raw = a.group(3)
            quote_ch = raw[0] if raw[:1] in "\"'" else ""
            inner = raw.strip("\"'")
            if not inner:
                return a.group(0)
            return f"{a.group(1)}{a.group(2)}{quote_ch}{self.placeholder('secret', html.unescape(inner))}{quote_ch}"

        return _ATTR_RE.sub(attr_repl, tag)

    # -- structured -----------------------------------------------------------

    def json_value(self, value: Any, *, key: str | None = None) -> Any:
        if isinstance(value, dict):
            return {k: self.json_value(v, key=k) for k, v in value.items()}
        if isinstance(value, list):
            return [self.json_value(v, key=key) for v in value]
        if key is not None and is_sensitive_name(key) and value is not None and not isinstance(value, bool):
            return self.placeholder("secret", str(value))
        if isinstance(value, str):
            return self.text(value)
        return value

    def pairs(self, pairs: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
        """Form fields / query parameters: secret-looking names lose their value, the rest is scrubbed as text."""
        out = []
        for k, v in pairs:
            if is_sensitive_name(k) and v:
                out.append((self.text(k), self.placeholder("secret", v)))
            else:
                out.append((self.text(k), self.text(v)))
        return out

    def _encode_pairs(self, pairs: list[tuple[str, str]]) -> str:
        safe = "[]:#/@"  # keep placeholders readable
        return "&".join(f"{quote(k, safe=safe)}={quote(v, safe=safe)}" for k, v in pairs)

    def form(self, body: str) -> str:
        return self._encode_pairs(self.pairs(parse_qsl(body, keep_blank_values=True)))

    def multipart(self, body: str) -> str:
        def repl(m: re.Match[str]) -> str:
            if is_sensitive_name(m.group("name")) and m.group("val"):
                return m.group(1) + self.placeholder("secret", m.group("val"))
            return m.group(0)

        return self.text(_MULTIPART_RE.sub(repl, body))

    def url(self, url: str) -> str:
        """Userinfo, secret-looking query/fragment parameters, then any token pattern in the rest."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return self.text(url)
        netloc = parts.netloc
        if "@" in netloc:
            userinfo, _, hostport = netloc.rpartition("@")
            netloc = f"{self.placeholder('userinfo', userinfo)}@{hostport}"
        query = self._encode_pairs(self.pairs(parse_qsl(parts.query, keep_blank_values=True))) if parts.query else ""
        frag = parts.fragment
        if frag and "=" in frag:
            frag = self._encode_pairs(self.pairs(parse_qsl(frag, keep_blank_values=True)))
        rebuilt = urlunsplit((parts.scheme, netloc, self.text(parts.path), query, self.text(frag)))
        return rebuilt

    def headers(self, headers: Iterable[tuple[str, str]]) -> list[list[str]]:
        out: list[list[str]] = []
        for name, value in headers:
            low = name.lower()
            if low == "cookie":
                value = "; ".join(self._cookie_pair(p) for p in value.split(";") if p.strip())
            elif low == "set-cookie":
                first, sep, attrs = value.partition(";")
                value = self._cookie_pair(first) + sep + attrs
            elif low in ("authorization", "proxy-authorization"):
                scheme, sp, cred = value.strip().partition(" ")
                value = f"{scheme} {self.placeholder('auth', cred.strip())}" if sp else self.placeholder("auth", value)
            elif low not in _HEADER_KEEP and is_sensitive_name(low):
                value = self.placeholder("secret", value) if value else value
            elif low in _URL_HEADERS:
                value = self.url(value) if "://" in value or value.startswith("/") else self.text(value)
            else:
                value = self.text(value)
            out.append([name, value])
        return out

    def _cookie_pair(self, pair: str) -> str:
        name, eq, val = pair.strip().partition("=")
        if not eq:
            return self.placeholder("cookie", name) if name else name
        return f"{name}={self.placeholder('cookie', val) if val else ''}"


def find_leaks(text: str, redactor: Redactor) -> list[str]:
    """Kinds of secret a fresh redaction pass still finds in already-saved text (empty = clean)."""
    before = Counter(redactor.counts)
    redactor.text(text)
    after = redactor.counts
    return sorted(k for k in after if after[k] > before.get(k, 0))
