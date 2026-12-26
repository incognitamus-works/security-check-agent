"""What a browser would send along with a form's visible fields (B14).

Many servers only process a form if the pressed button's name (``Submit=Submit``)
or a hidden field comes with it. The site map keeps no field values, so a check
loads the form's page again and reads them here. The values are only sent back
to the same site; they never go in the site map or a finding.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from seccheck.checks._common import fetch
from seccheck.checks.login_form import _FormReader
from seccheck.language import english_words
from seccheck.safety.harm import DESTRUCTIVE_WORDS

# Button or hidden-field wording that means submitting the form does something, even if it is a GET form.
_ACTION_WORDS = DESTRUCTIVE_WORDS | {
    "add", "apply", "approve", "book", "buy", "change", "checkout", "clear", "confirm", "create", "disable", "enable",
    "install", "login", "logout", "order", "pay", "post", "publish", "register", "reset", "save", "send", "set",
    "sign", "signup", "subscribe", "transfer", "update", "upload", "vote",
}  # fmt: skip


def _path(url: str) -> str:
    return urlsplit(url).path.rstrip("/")


def _words(text: str) -> set[str]:
    """Lower-case words, also split at camelCase and underscores, and the English for foreign ones."""
    return set(re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", text).lower())) | english_words(text)


def names_action(text: str) -> bool:
    """Does an address or a button's label say that it changes something?"""
    return bool(_words(text) & _ACTION_WORDS)


async def form_extras(
    rc: Any, check_id: str, form: Any, *, headers: dict[str, str] | None = None
) -> tuple[dict[str, str], bool]:
    """(hidden fields, defaults and first submit button of ``form``, does its button name an action?).

    ``form`` is a site-map form. If its page or the form can't be found again: ``({}, False)``.
    """
    r = await fetch(rc, check_id, form.page, headers=headers)
    if r is None or r.status_code >= 400:
        return {}, False
    reader = _FormReader()
    reader.feed(r.text)
    reader.close()
    wanted = {f.name for f in form.fields if f.name and f.type not in ("file", "textarea")}
    for attrs, fields in reader.forms:
        action = urljoin(str(r.url), attrs.get("action", "").strip() or str(r.url))
        method = (attrs.get("method", "").strip() or "get").upper()
        if method != form.method.upper() or _path(action) != _path(form.action or form.page):
            continue
        if not wanted <= {f.name for f in fields}:
            continue
        extras: dict[str, str] = {}
        acts, pressed = False, False
        for f in fields:
            if f.type == "submit":
                if pressed:
                    continue  # a browser sends only the button that was pressed; take the first
                pressed = True
            if f.type in ("submit", "hidden") and _words(f"{f.name} {f.value}") & _ACTION_WORDS:
                acts = True
            if f.name:
                extras[f.name] = f.value
        return extras, acts
    return {}, False
