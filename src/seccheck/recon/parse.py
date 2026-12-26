"""Parsing for recon: links, forms and scripts from HTML; endpoints and routes from JavaScript.

Pure functions, no network. The crawler feeds them HTML it fetched (or the
rendered DOM from the browser) and the JS bundles it downloaded.

Form field *values* are never kept, only names and types: a default value can
be a CSRF token or a pre-filled email.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

# -- HTML -------------------------------------------------------------------------

_INPUT_TAGS = {"input", "textarea", "select", "button"}
_SKIP_INPUT_TYPES = {"submit", "button", "reset", "image"}


@dataclass
class ParsedField:
    name: str
    type: str
    required: bool = False
    hint: str = ""  # placeholder / aria-label / id, for classifying fields with no name (SPA inputs)


@dataclass
class ParsedForm:
    action: str | None  # absolute URL, or None for inputs outside any <form> (SPA)
    method: str
    fields: list[ParsedField] = field(default_factory=list)
    enctype: str = ""
    accept: list[str] = field(default_factory=list)  # file inputs' accept=
    explicit_method: bool = False  # method= is written out; without it, a script usually sends the form
    button: str = ""  # what its first submit button says


@dataclass
class ParsedPage:
    title: str = ""
    links: list[str] = field(default_factory=list)  # absolute URLs, fragments kept (SPA hash routes)
    scripts: list[str] = field(default_factory=list)  # absolute src URLs
    inline_scripts: list[str] = field(default_factory=list)
    forms: list[ParsedForm] = field(default_factory=list)
    meta_generator: str = ""
    lang: str = ""  # what <html lang> declares
    text: str = ""  # the start of what a visitor reads, to tell the language; never saved
    attributes_seen: set[str] = field(default_factory=set)  # framework markers, e.g. ng-version, data-reactroot


_MAX_TEXT = 20_000
_NOT_READ = {"style", "noscript", "template", "code", "pre"}

_MARKER_ATTRS = ("ng-version", "data-reactroot", "data-v-app", "data-turbo", "data-wp", "wp-")


class _Parser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base = base_url
        self.page = ParsedPage()
        self._form: ParsedForm | None = None
        self._loose = ParsedForm(action=None, method="GET")
        self._in_title = False
        self._in_script = False
        self._script_buf: list[str] = []
        self._unread = 0  # inside this many elements a visitor doesn't read
        self._text: list[str] = []
        self._text_len = 0
        self._button: list[str] | None = None  # the text of the submit button we are inside

    def _abs(self, url: str) -> str | None:
        url = url.strip()
        if not url or url.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "blob:")):
            return None
        try:
            return urljoin(self.base, url)
        except ValueError:
            return None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        for k in a:
            if k.startswith(_MARKER_ATTRS):
                self.page.attributes_seen.add(k)
        if tag in _NOT_READ:
            self._unread += 1
        if tag == "html":
            self.page.lang = self.page.lang or a.get("lang", "") or a.get("xml:lang", "")
        elif tag == "title":
            self._in_title = True
        elif tag in ("a", "area") and "href" in a:
            if u := self._abs(a["href"]):
                self.page.links.append(u)
        elif tag in ("iframe", "frame") and a.get("src"):
            if u := self._abs(a["src"]):
                self.page.links.append(u)
        elif tag == "script":
            if a.get("src"):
                if u := self._abs(a["src"]):
                    self.page.scripts.append(u)
            else:
                self._in_script = True
                self._script_buf = []
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.page.meta_generator = a.get("content", "")
        elif tag == "form":
            action = self._abs(a.get("action", "")) or self.base
            self._form = ParsedForm(action=action, method=(a.get("method") or "GET").upper(), enctype=a.get("enctype", ""),
                                    explicit_method=bool(a.get("method")))  # fmt: skip
        elif tag in _INPUT_TAGS:
            ftype = (a.get("type") or ("text" if tag == "input" else tag)).lower()
            if tag == "button" or ftype in _SKIP_INPUT_TYPES:
                if self._form and not self._form.button and ftype in ("submit", "button" if tag == "button" and not a.get("type") else "image"):
                    label = " ".join(filter(None, (a.get("name"), a.get("value"), a.get("aria-label"), a.get("title"), a.get("alt"))))
                    if tag == "button":
                        self._button = [label]
                    else:
                        self._form.button = label
                return
            name = a.get("name") or a.get("formcontrolname") or ""
            hint = " ".join(filter(None, (a.get("placeholder"), a.get("aria-label"), a.get("id"), a.get("autocomplete"))))
            target = self._form or self._loose
            target.fields.append(ParsedField(name=name, type=ftype, required="required" in a, hint=hint[:120]))
            if ftype == "file" and a.get("accept"):
                target.accept += [x.strip() for x in a["accept"].split(",") if x.strip()]

    def handle_endtag(self, tag: str) -> None:
        if tag in _NOT_READ and self._unread:
            self._unread -= 1
        if self._button is not None and tag in ("button", "form"):
            if self._form:
                self._form.button = " ".join(" ".join(self._button).split())
            self._button = None
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._script_buf).strip()
            if text:
                self.page.inline_scripts.append(text)
        elif tag == "form" and self._form is not None:
            self.page.forms.append(self._form)
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._button is not None:
            self._button.append(data)
        if self._in_title:
            self.page.title += data
        elif self._in_script:
            self._script_buf.append(data)
        elif not self._unread and self._text_len < _MAX_TEXT:
            self._text.append(data)
            self._text_len += len(data)

    def close(self) -> None:
        super().close()
        if self._form is not None:  # unclosed <form>
            self.page.forms.append(self._form)
        if self._loose.fields:
            self.page.forms.append(self._loose)
        self.page.text = " ".join(" ".join(self._text).split())
        self.page.title = " ".join(self.page.title.split())[:200]


def parse_html(html: str, base_url: str) -> ParsedPage:
    p = _Parser(base_url)
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001 - html.parser is lenient; anything left is garbage input
        pass
    return p.page


# Query parameters that commonly name where to send the visitor next.
REDIRECT_PARAMS = frozenset({
    "redirect", "redirect_uri", "redirect_url", "redirecturl", "redirectto", "url", "next", "return", "returnto",
    "return_to", "returnurl", "return_url", "to", "goto", "dest", "destination", "continue", "target", "rurl", "forward",
})  # fmt: skip


def names_redirect(url: str) -> bool:
    """True if the URL has a query parameter that looks like a redirect target."""
    return any(k.lower() in REDIRECT_PARAMS for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))


# -- robots.txt / sitemap.xml --------------------------------------------------------


def parse_robots(text: str) -> tuple[list[str], list[str]]:
    """(disallowed paths, sitemap URLs)."""
    disallow, sitemaps = [], []
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.split("#")[0].strip()
        if key == "disallow" and value:
            disallow.append(value)
        elif key == "sitemap" and value:
            sitemaps.append(value)
    return disallow, sitemaps


_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def parse_sitemap(text: str) -> list[str]:
    return _LOC_RE.findall(text)


# -- JavaScript -------------------------------------------------------------------------

# Paths that are API-like on their own, wherever they appear as a string.
API_PREFIX_RE = re.compile(
    r"^/(?:api|rest|graphql|gql|v\d+|auth|oauth2?|wp-json|ajax|ws|socket\.io|services?|rpc|json|backend)(?:[/?.]|$)", re.I
)
_STR_RE = re.compile(r"""(["'])(/[\w\-./~%?=&:@+,;]*)\1""")
_TPL_RE = re.compile(r"`([^`\\]*(?:\\.[^`\\]*)*)`")
# Names that hold the server root, so "<root> + '/x'" or `${root}/x` is the path /x.
_ROOT = r"[\w.$]*(?:hostServer|baseUrl|baseURL|apiUrl|apiURL|API_URL|apiBase|origin)"
_CALL_RE = re.compile(
    rf"""(?:\.|\b)(get|post|put|patch|delete|head)\(\s*(?:{_ROOT}\s*\+\s*)?"""
    rf"""(["'`])(?:\$\{{{_ROOT}\}})?(/[^"'`\s]{{1,200}})\2""",
    re.I,
)
_FETCH_RE = re.compile(rf"""\bfetch\(\s*(?:{_ROOT}\s*\+\s*)?(["'`])(?:\$\{{{_ROOT}\}})?(/[^"'`\s]{{1,200}})\1""")
# A path kept in a variable or class field: host = <root> + "/api/Orders", later used as this.host + "/9".
_BASE_RE = re.compile(
    rf"""(?<![\w$])([\w$]+)\s*=\s*(?:{_ROOT}\s*\+\s*(["'`])(/[^"'`\s$]{{1,200}})\2|`\$\{{{_ROOT}\}}(/[^`\s$]{{1,200}})`)"""
)
_JOINED_CALL_RE = re.compile(
    r"""\.(get|post|put|patch|delete|head)\(\s*"""
    r"""(?:this\.([\w$]+)\s*(?:\+\s*(["'`])(/[^"'`\s]{0,200})\3(\s*\+)?|(?=[,)]))"""
    r"""|`\$\{this\.([\w$]+)\}(/[^`\s]{0,200})?`)"""
)
_CLASS_RE = re.compile(r"\bclass\b[^{};]{0,80}\{")
_BODY_RE = re.compile(r"\s*,\s*\{([^{}]{1,400})\}")
_BODY_KEY_RE = re.compile(r"""(?:^|,)\s*["']?([A-Za-z_]\w{0,60})["']?\s*:""")
_ROOT_TPL_RE = re.compile(rf"^\$\{{\s*{_ROOT}\s*\}}(?=/)")
_ROUTE_RE = re.compile(r"""\bpath\s*:\s*["']([\w\-/:.*]*)["']""")
_ASSET_RE = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|css|woff2?|ttf|eot|otf|map|mp4|webm|mp3)(?:\?|$)", re.I)
_TPL_EXPR_RE = re.compile(r"\$\{[^}]*\}")


@dataclass(frozen=True)
class JsEndpoint:
    path: str  # may contain {param}; may carry a ?query
    method: str | None  # from .get(/.post(..., else None
    body: tuple[str, ...] = ()  # field names of an object literal sent with it
    values: tuple[tuple[str, str], ...] = ()  # those whose value the script itself fixes: (name, value)


def _clean_path(raw: str) -> str | None:
    p = _TPL_EXPR_RE.sub("{param}", raw)
    if not p.startswith("/") or p.startswith("//") or len(p) < 2 or len(p) > 200:
        return None
    if _ASSET_RE.search(p) or not re.search(r"[A-Za-z]", p):
        return None
    path, q, query = p.partition("?")
    if len(path) > 1:
        path = path.rstrip("/")  # "/rest/x/apply/" + id  ->  /rest/x/apply
    return path + q + query


def _joined_calls(js: str) -> list[tuple[str, str, int]]:
    """HTTP calls on a path kept in a class field: (path, method, where the call's first argument ends)."""
    bases = [(m.start(), m.group(1), m.group(3) or m.group(4)) for m in _BASE_RE.finditer(js)]
    if not bases:
        return []
    starts = [m.start() for m in _CLASS_RE.finditer(js)]
    known: dict[tuple[int, str], str] = {}  # (which class, field name) -> path
    for pos, name, path in bases:
        known[(bisect_right(starts, pos), name)] = path.rstrip("/")
    out = []
    for m in _JOINED_CALL_RE.finditer(js):
        cls = bisect_right(starts, m.start())
        base = known.get((cls, m.group(2) or m.group(6))) if cls else None
        if base is None:
            continue
        rest = m.group(4) or m.group(7) or ""
        if m.group(5) and rest.endswith("/"):
            rest += "{param}"  # this.host + "/" + id
        out.append((base + rest, m.group(1).upper(), m.end()))
    return out


_BODY_PAIR_RE = re.compile(r"""(?:^|,)\s*["']?([A-Za-z_]\w{0,60})["']?\s*:\s*([^,{}()]{1,80}?)\s*(?=,|$)""")
_WORD_LITERAL_RE = re.compile(r"""^(["'`])([A-Za-z][\w-]{0,30})\1$""")
_MEMBER_RE = re.compile(r"^(?:this\.)?([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?$")
_FUNCTION_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*(?:=\s*(?:async\s*)?)?\(([\w$,\s]{1,120})\)\s*(?:=>\s*)?\{")


class _Values:
    """Finds the plain word a script puts in a request field, if the script itself fixes it.

    ``{action: e}`` inside ``ask(e, text) {...}``, called as ``x.ask(this.mode, ...)`` with ``mode = this.modes.first``
    and ``modes = {first: "query"}`` gives "query". Only single words are taken, and nothing is run.
    """

    def __init__(self, js: str):
        self.js = js
        self.classes = [m.start() for m in _CLASS_RE.finditer(js)]

    def _class_text(self, pos: int) -> str:
        i = bisect_right(self.classes, pos)
        start = self.classes[i - 1] if i else 0
        return self.js[start: self.classes[i] if i < len(self.classes) else len(self.js)]

    def find(self, expr: str, pos: int, depth: int = 4) -> str | None:
        """The word that ``expr``, written at ``pos``, stands for."""
        if m := _WORD_LITERAL_RE.match(expr.strip()):
            return m.group(2)
        if depth <= 0 or not (m := _MEMBER_RE.match(expr.strip())):
            return None
        name, key = re.escape(m.group(1)), m.group(2)
        if key is None and not expr.strip().startswith("this.") and (called := self._argument(m.group(1), pos)):
            return next((v for e, p in called if (v := self.find(e, p, depth - 1))), None)
        if len(m.group(1)) < 3:
            return None  # a minified local: the same letter means something else a line further
        text = self._class_text(pos)
        if key is not None:
            table = re.search(rf"(?<![\w$.]){name}\s*[=:]\s*\{{([^{{}}]{{1,600}})\}}", text)
            pair = table and re.search(rf"""(?:^|,)\s*["']?{re.escape(key)}["']?\s*:\s*([^,]+)""", table.group(1))
            return self.find(pair.group(1), pos, depth - 1) if pair else None
        # Its first value: "x = ...", not a later "this.x = ...".
        first = re.search(rf"(?<![\w$.]){name}\s*=(?![=>])\s*([^,;(){{}}]{{1,80}})", text)
        return self.find(first.group(1), pos, depth - 1) if first else None

    def _inside(self, body: int, pos: int) -> bool:
        """Is ``pos`` still in the function whose body starts at ``body``, or has that one ended?"""
        depth = 1
        for c in self.js[body:pos]:
            depth += (c == "{") - (c == "}")
            if depth == 0:
                return False
        return True

    def _argument(self, param: str, pos: int) -> list[tuple[str, int]]:
        """What is passed for ``param`` wherever the function around ``pos`` is called: (expression, where)."""
        start = max(0, pos - 400)
        around = [m for m in _FUNCTION_RE.finditer(self.js, start, pos) if param in [p.strip() for p in m.group(2).split(",")]
                  and self._inside(m.end(), pos)]
        if not around:
            return []
        name, params = around[-1].group(1), [p.strip() for p in around[-1].group(2).split(",")]
        if len(name) < 3 or name in ("function", "constructor", "catch", "while", "switch"):
            return []  # minified names mean something else in every module
        n, out = params.index(param), []
        for m in re.finditer(rf"\.{re.escape(name)}\(([^()]{{1,200}})\)", self.js):
            args = m.group(1).split(",")
            if len(args) > n:
                out.append((args[n], m.start()))
        return out[:5]


def js_endpoints(js: str) -> list[JsEndpoint]:
    """Endpoints named in a JS bundle.

    Kept: any string literal or template literal that starts with an API-like
    prefix (``/api/``, ``/rest/``, ``/graphql``, ``/v1/`` ...), and any path
    passed straight to an HTTP call (``http.post(hostServer + "/x")``,
    ``fetch("/x")``), which also gives the method. A path joined onto a
    class field (``this.host + "/x"``) is resolved if the same class sets that
    field to a known path; joined onto anything else it is dropped.
    """
    found: dict[tuple[str, str | None], JsEndpoint] = {}
    values = _Values(js)

    def add(raw: str, method: str | None, end: int | None = None) -> None:
        p = _clean_path(raw)
        if not p:
            return
        body = found[(p, method)].body if (p, method) in found else ()
        fixed = dict(found[(p, method)].values) if (p, method) in found else {}
        if end is not None and method in ("POST", "PUT", "PATCH") and (b := _BODY_RE.match(js, end)):
            body = tuple(dict.fromkeys((*body, *_BODY_KEY_RE.findall(b.group(1)))))
            for name, expr in _BODY_PAIR_RE.findall(b.group(1)):
                if name not in fixed and (value := values.find(expr, end)):
                    fixed[name] = value
        found[(p, method)] = JsEndpoint(p, method, body, tuple(fixed.items()))

    for m in _CALL_RE.finditer(js):
        add(m.group(3), m.group(1).upper(), m.end())
    for raw, method, end in _joined_calls(js):
        add(raw, method, end)
    for m in _FETCH_RE.finditer(js):
        add(m.group(2), None)
    for m in _STR_RE.finditer(js):
        if API_PREFIX_RE.match(m.group(2)):
            add(m.group(2), None)
    for m in _TPL_RE.finditer(js):
        body = m.group(1)
        if len(body) > 300:
            continue
        # `${this.hostServer}/rest/basket/${id}`: drop a leading server-root expression
        stripped = _ROOT_TPL_RE.sub("", body)
        if stripped.startswith("/") and API_PREFIX_RE.match(_TPL_EXPR_RE.sub("x", stripped)):
            add(stripped, None)
    # An endpoint seen with a method makes the method-less copy redundant.
    with_method = {p for (p, meth) in found if meth}
    return [e for (p, meth), e in found.items() if meth or p not in with_method]


def is_oauth_start(url: str) -> bool:
    """An OAuth/OpenID authorization request: it names a client and says what it wants back."""
    names = {k.lower() for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
    return "client_id" in names and bool(names & {"redirect_uri", "response_type"})


_JS_OAUTH_RE = re.compile(r"""["'`](https?://[^"'`\s<>]{8,600}?client_id=[^"'`\s<>]{0,600})""")


def js_oauth_links(js: str) -> list[str]:
    """Authorization addresses written out in a script. The script may add more parameters to them."""
    return [u for u in dict.fromkeys(_JS_OAUTH_RE.findall(js)) if is_oauth_start(u)]


def js_routes(js: str) -> list[str]:
    """Client-side routes (Angular/Vue/React-router ``path: "..."`` entries), without wildcards."""
    out = []
    for r in _ROUTE_RE.findall(js):
        r = r.strip("/")
        if r and "*" not in r and "." not in r and r not in out:  # "." : library paths such as /engine.io
            out.append(r)
    return out


def uses_hash_routing(js: str) -> bool:
    return bool(re.search(r"useHash\s*:\s*(?:!0|true)", js)) or "createWebHashHistory" in js or "HashRouter" in js


_WS_RE = re.compile(r"""\bnew\s+WebSocket\(|socket\.io|["']wss?://""")


def js_mentions_websocket(js: str) -> bool:
    return bool(_WS_RE.search(js))


_JWT_HINT_RE = re.compile(r"\bjwt[_-]?decode\b|\bjwtDecode\b|\bInvalidTokenError\b|\bJsonWebToken", re.I)


def js_mentions_jwt(js: str) -> bool:
    return bool(_JWT_HINT_RE.search(js))


def same_document(a: str, b: str) -> bool:
    """True if two URLs differ only in their fragment."""
    pa, pb = urlsplit(a), urlsplit(b)
    return pa._replace(fragment="") == pb._replace(fragment="")
