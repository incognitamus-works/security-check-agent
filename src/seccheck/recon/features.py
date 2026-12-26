"""From what recon saw to what the site has: form kinds, features (``SiteFacts``), flows, tech stack.

Everything here is keyword and shape matching over paths, client-side routes,
form fields and response headers. Each feature keeps the reasons it was found
("route #/basket", "POST /rest/user/login"), so a report can say why a check
ran or didn't.

Matching works on *words*: paths are split on ``/ - _ .`` and camelCase, so
``/api/BasketItems`` gives ``api basket items`` and ``basket`` matches, while
``/blogroll`` does not match ``log``.

The words here are English. ``words`` adds the English for the words it knows in
other languages (``seccheck.language``), so ``/korpa`` matches ``basket`` too.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit

from seccheck.checks.applicability import Feature
from seccheck.language import translate, with_english
from seccheck.recon.sitemap import CookieInfo, Flow, Form, SiteMap, Tech, split_url

F = Feature

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def words(text: str) -> str:
    """'/api/BasketItems?x=1' -> ' api basket items x 1 ' (padded, for whole-word matching).

    Foreign words are followed by the whole text in English: '/moja/korpa' -> ' moja korpa | moja basket '.
    """
    found = [w for w in _SPLIT_RE.split(_CAMEL_RE.sub(" ", text).lower()) if w]
    if english := translate(text):
        found += ["|", *(w for w in _SPLIT_RE.split(english) if w)]
    return " " + " ".join(found) + " "


def _kw(*phrases: str) -> re.Pattern[str]:
    # each phrase is space-separated words that must appear in sequence
    return re.compile("|".join(r" " + re.escape(p) + r" " for p in phrases))


# Feature keywords, matched against paths, routes and form actions.
FEATURE_WORDS: dict[Feature, re.Pattern[str]] = {
    F.LOGIN: _kw("login", "log in", "signin", "sign in", "logon", "authenticate"),
    F.REGISTRATION: _kw("register", "registration", "signup", "sign up", "create account", "join"),
    F.PASSWORD_RESET: _kw("forgot password", "forgot", "reset password", "password reset", "recover", "security question", "lost password"),
    F.OTP: _kw("2fa", "two factor", "totp", "otp", "mfa", "verify code"),
    F.OAUTH: _kw("oauth", "oauth2", "authorize", "sso", "openid", "saml",
                 *(f"{how} {who}" for how in ("auth", "login", "signin", "connect")
                   for who in ("google", "facebook", "apple", "github", "microsoft", "linkedin", "twitter"))),
    F.MULTI_STEP_FLOW: _kw("onboarding", "wizard", "kyc", "step", "approval", "approvals"),
    F.SHARE_LINKS: _kw("share", "invoice", "invoices", "receipt", "receipts", "document", "documents", "download"),
    F.CHECKOUT: _kw("basket", "cart", "checkout", "order", "orders", "payment", "payments", "delivery method", "order summary"),
    F.COUPONS: _kw("coupon", "coupons", "promo", "promocode", "discount", "voucher"),
    F.GIFT_CARDS: _kw("gift card", "giftcard", "gift cards", "voucher", "vouchers"),
    F.LOYALTY: _kw("wallet", "loyalty", "points", "store credit", "credit", "deluxe membership", "rewards", "bonus"),
    F.REFUNDS: _kw("refund", "refunds", "cancel", "cancellation", "return", "returns"),
    F.TRIALS_REFERRALS: _kw("trial", "referral", "referrals", "refer", "invite code"),
    F.SUBSCRIPTIONS: _kw("subscription", "subscriptions", "subscribe", "billing", "membership"),
    F.URL_FETCH: _kw("webhook", "webhooks", "image url", "fetch url", "callback url", "import url", "avatar url"),
    F.FILE_UPLOAD: _kw("upload", "uploads", "file upload", "attachment", "attachments", "import"),
    F.XML_INPUT: _kw("xml", "soap", "wsdl"),
    F.OUTGOING_MESSAGES: _kw("contact", "invite", "newsletter", "send code", "notify", "share", "forgot password", "forgot"),
    F.EXPORTS: _kw("export", "exports", "csv", "pdf", "report", "reports", "data export", "download"),
    F.SEARCH: _kw("search", "filter"),
    F.USER_CONTENT: _kw("review", "reviews", "comment", "comments", "feedback", "feedbacks", "forum", "complaint", "complaints", "complain", "memories", "photo wall", "profile", "posts"),
    F.ACCOUNT_DELETION: _kw("delete account", "deactivate", "data export", "erase", "gdpr", "close account"),
    F.GRAPHQL: _kw("graphql", "gql"),
    F.WEBSOCKETS: _kw("socket io", "websocket", "ws"),
    F.CHATBOT: _kw("chatbot", "chat", "assistant", "bot"),
}

# Flow kinds for the site map, matched the same way.
FLOW_WORDS: dict[str, re.Pattern[str]] = {
    "login": _kw("login", "log in", "signin", "sign in", "logon", "whoami"),
    "registration": _kw("register", "registration", "signup", "sign up", "create account"),
    "password_reset": _kw("forgot password", "forgot", "reset password", "password reset", "security question", "change password"),
    "otp": _kw("2fa", "two factor", "totp", "otp", "mfa"),
    "oauth": _kw("oauth", "oauth2", "authorize", "sso", "openid", "saml"),
    "basket": _kw("basket", "basket items", "cart", "cart items"),
    "checkout": _kw("checkout", "order summary", "delivery method", "order completion", "address select", "orders"),
    "payment": _kw("payment", "payments", "cards", "wallet", "saved payment methods"),
    "coupon": _kw("coupon", "coupons", "promo", "voucher", "discount"),
}

_RESET_WORDS = _kw("forgot", "forgot password", "reset password", "password reset", "recover", "lost password")
_CHANGE_WORDS = _kw("change password", "password change")
_SEARCH_FIELD = re.compile(r"\b(q|query|search|s|keyword|keywords|term)\b", re.I)
_URL_FIELD = re.compile(r"url|webhook|link|website|homepage", re.I)
_EMAIL_FIELD = re.compile(r"e-?mail", re.I)
_CONFIRM_FIELD = re.compile(r"repeat|confirm|again|verify|password2|re-?enter", re.I)
_TEXT_TYPES = {"text", "email", "search", "url", "tel", "number", "textarea", "password", "select"}


def _field_text(f) -> str:  # noqa: ANN001
    return with_english(f"{f.name} {f.hint}")


def form_kinds(form: Form) -> list[str]:
    """Classify a form by its fields and action."""
    kinds: list[str] = []
    fields = form.fields
    pw = [f for f in fields if f.type == "password"]
    text = words(f"{form.action or ''} {form.page} " + " ".join(f"{f.name} {f.hint}" for f in fields))
    hints = {h for f in fields for h in f.hint.lower().split()}  # autocomplete="current-password" and such: the same in every language
    has_email = any(f.type == "email" or _EMAIL_FIELD.search(_field_text(f)) for f in fields)
    where = words(f"{form.page} {form.action or ''}")  # the page/route says more than field labels
    if len(pw) >= 2 or (pw and any(_CONFIRM_FIELD.search(_field_text(f)) for f in pw)):
        if FLOW_WORDS["registration"].search(where):
            kinds.append("registration")
        elif _RESET_WORDS.search(where) or (has_email and _RESET_WORDS.search(text)):
            kinds.append("password_reset")
        elif _CHANGE_WORDS.search(where) or {"current-password", "new-password"} <= hints:
            kinds.append("password_change")
        else:
            kinds.append("registration")
    elif pw:
        kinds.append("registration" if FLOW_WORDS["registration"].search(text) else "login")
    elif has_email and FLOW_WORDS["password_reset"].search(text):
        kinds.append("password_reset")
    if any(f.type == "search" or _SEARCH_FIELD.search(_field_text(f)) for f in fields):
        kinds.append("search")
    if any(f.type == "file" for f in fields):
        kinds.append("upload")
    if any(f.type == "url" or (f.type == "text" and _URL_FIELD.search(with_english(f.name))) for f in fields):
        kinds.append("url_input")
    if any(f.type == "textarea" for f in fields):
        kinds.append("free_text")
    if any(re.search(r"otp|totp|2fa|token|code", _field_text(f), re.I) for f in fields if f.type in ("text", "number", "tel")) and not pw:
        if FLOW_WORDS["otp"].search(text) or "one-time-code" in hints:
            kinds.append("otp")
    if any(re.search(r"coupon|promo|voucher", _field_text(f), re.I) for f in fields):
        kinds.append("coupon")
    return kinds


_FORM_KIND_FEATURE = {
    "login": F.LOGIN,
    "registration": F.REGISTRATION,
    "password_reset": F.PASSWORD_RESET,
    "password_change": F.LOGIN,
    "search": F.SEARCH,
    "upload": F.FILE_UPLOAD,
    "url_input": F.URL_FETCH,
    "otp": F.OTP,
    "coupon": F.COUPONS,
    "free_text": F.USER_CONTENT,
}


def _route_name(url: str) -> str:
    frag = urlsplit(url).fragment
    return frag if frag.startswith("/") else (urlsplit(url).path or "/")


def classify(sm: SiteMap, *, js_websocket: bool = False, js_jwt: bool = False, jwt_cookies: Iterable[str] = ()) -> None:
    """Fill ``sm.features``, ``sm.flows`` and each form's ``kinds`` from what was collected."""
    found: dict[Feature, list[str]] = {}

    def add(f: Feature, reason: str) -> None:
        reasons = found.setdefault(f, [])
        if reason not in reasons and len(reasons) < 8:
            reasons.append(reason)

    subjects: list[tuple[str, str]] = []  # (words, reason)
    for e in sm.endpoints:
        if "robots" in e.sources and len(e.sources) == 1:
            continue  # a Disallow line says a path exists, not that the site has the feature
        subjects.append((words(e.path), e.label()))
    for r in sm.routes:
        subjects.append((words(_route_name(r)), f"route {_route_name(r)}"))
    for p in sm.pages:
        subjects.append((words(_route_name(p.url)), f"page {_route_name(p.url)}"))

    for w, reason in subjects:
        for feat, pat in FEATURE_WORDS.items():
            if pat.search(w):
                add(feat, reason)

    for form in sm.forms:
        form.kinds = form_kinds(form)
        where = f"form on {_route_name(form.page)}"
        if any(f.type in _TEXT_TYPES for f in form.fields):
            add(F.FORMS, where)
        if any("cc-number" in f.hint.lower().split() for f in form.fields):
            add(F.CHECKOUT, f"card number field in {where}")
        for k in form.kinds:
            if k in _FORM_KIND_FEATURE:
                add(_FORM_KIND_FEATURE[k], f"{k} {where}")
        if "xml" in form.enctype.lower():
            add(F.XML_INPUT, f"{where} posts XML")

    for e in sm.endpoints:
        if e.api:
            add(F.API, e.label())
        if any("xml" in ct for ct in e.content_types):
            add(F.XML_INPUT, f"{e.label()} returns XML")
        if "websocket" in e.sources:
            add(F.WEBSOCKETS, e.label())
    for link in sm.oauth_links:
        add(F.OAUTH, f"sign-in with another service: {link.url.split('?')[0]} ({link.source})")
    if js_websocket:
        add(F.WEBSOCKETS, "JS bundle opens a WebSocket")
    if js_jwt:
        add(F.JWT, "JS bundle decodes JWTs")
    for name in jwt_cookies:
        add(F.JWT, f"cookie {name} holds a JWT")
    if any(e.method in ("POST", "PUT", "PATCH") for e in sm.endpoints if e.api) or any(
        f.method == "POST" for f in sm.forms
    ):
        add(F.FORMS, "endpoints that accept input")

    sm.features = {f.name: found[f] for f in Feature if f in found}
    sm.flows = build_flows(sm)


def build_flows(sm: SiteMap) -> list[Flow]:
    flows: list[Flow] = []
    for kind, pat in FLOW_WORDS.items():
        fl = Flow(kind=kind)
        fl.routes = [r for r in sm.routes if pat.search(words(_route_name(r)))]
        fl.pages = [p.url for p in sm.pages if pat.search(words(_route_name(p.url))) and p.url not in fl.routes]
        eps = {e.label() for e in sm.endpoints if pat.search(words(e.path))}
        for f in sm.forms:  # a login form posting to /session belongs to the login flow
            if kind in f.kinds and f.action:
                eps.add(f"{f.method} {split_url(f.action)[1]}")
        fl.endpoints = sorted(eps)
        fl.forms = [
            f"{_route_name(f.page)} -> {f.method} {f.action or '(script)'}"
            for f in sm.forms
            if kind in f.kinds or pat.search(words(f"{f.page} {f.action or ''}"))
        ]
        if fl.routes or fl.pages or fl.endpoints or fl.forms:
            flows.append(fl)
    return flows


# -- tech stack ---------------------------------------------------------------------------

_TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via", "x-drupal-cache")
_COOKIE_TECH = {
    "phpsessid": "PHP",
    "jsessionid": "Java servlet container",
    "asp.net_sessionid": "ASP.NET",
    "connect.sid": "Express (Node.js)",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "_shopify_y": "Shopify",
    "frontend": "Magento",
    "mage-cache-storage": "Magento",
    "wordpress_logged_in": "WordPress",
    "woocommerce_cart_hash": "WooCommerce",
}
_PLATFORM_MARKERS: dict[str, re.Pattern[str]] = {
    "wordpress": re.compile(r"wp-content|wp-includes|wp-json|wordpress", re.I),
    "woocommerce": re.compile(r"woocommerce|wc-ajax", re.I),
    "shopify": re.compile(r"cdn\.shopify\.com|shopify\.theme|myshopify\.com", re.I),
    "magento": re.compile(r"\bmagento\b|\bMage\.(?:Cookies|apply)|/static/version\d+/", re.I),
}
_LIB_MARKERS: list[tuple[str, re.Pattern[str]]] = [
    ("Angular", re.compile(r"ng-version|@angular/core", re.I)),
    ("React", re.compile(r"data-reactroot|react-dom|__REACT_DEVTOOLS", re.I)),
    ("Vue.js", re.compile(r"data-v-app|__VUE__|vue\.runtime", re.I)),
    ("jQuery", re.compile(r"jquery(?:\.min)?\.js|jQuery\.fn", re.I)),
    ("Next.js", re.compile(r"/_next/|__NEXT_DATA__")),
    ("Nuxt", re.compile(r"/_nuxt/|__NUXT__")),
]


def tech_from_headers(headers: Mapping[str, str], add: callable) -> None:  # type: ignore[valid-type]
    for h in _TECH_HEADERS:
        if v := headers.get(h):
            add(v.split("/")[0].strip() or v, f"{h}: {v}")


def tech_from_cookies(cookies: Iterable[CookieInfo], add: callable) -> None:  # type: ignore[valid-type]
    for c in cookies:
        name = c.name.lower()
        for prefix, tech in _COOKIE_TECH.items():
            if name.startswith(prefix):
                add(tech, f"cookie {c.name}")


def tech_from_text(text: str, add: callable, where: str) -> set[str]:  # type: ignore[valid-type]
    """Framework and platform markers in HTML or JS; returns platforms found."""
    platforms = set()
    for name, pat in _LIB_MARKERS:
        if pat.search(text):
            add(name, f"marker in {where}")
    for plat, pat in _PLATFORM_MARKERS.items():
        if pat.search(text):
            platforms.add(plat)
            add(plat.capitalize() if plat != "woocommerce" else "WooCommerce", f"marker in {where}")
    return platforms


def merge_tech(existing: list[Tech], name: str, evidence: str) -> None:
    if not any(t.name.lower() == name.lower() for t in existing):
        existing.append(Tech(name=name, evidence=evidence[:200]))
