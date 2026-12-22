"""Classic HTML login forms, for the checks' own HTTP login (B13a).

``auth_session`` sends a JSON login unless recon saw a real login form: one with
``method="post"`` and a password field, present in the HTML the server sends. Then
it logs in the way a browser would, with the helpers here:

* The page is loaded again for every attempt, because its hidden fields usually
  hold a one-time CSRF token.
* Everything the browser would send is sent back: hidden fields, ticked boxes,
  the submit button's own name. Only the username and password are ours.
* Whether it worked is read from the page it lands on, not from a cookie: many
  sites give every visitor a session cookie. If it isn't clear, it didn't work.

A form that would put the password in the URL (``method="get"``) is never used.
Unlike recon's parser, this one reads field *values*. They are only sent back to
the site and never go in the site map or a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

_USER_TYPES = {"text", "email", "tel"}
_NOT_SENT = {"button", "reset", "image", "file"}


@dataclass
class _Field:
    name: str
    type: str
    value: str = ""


@dataclass
class LoginForm:
    page: str  # the URL the form was loaded from, after redirects
    action: str
    fields: list[_Field] = field(default_factory=list)
    user_field: str = ""
    password_field: str = ""

    def body(self, username: str, password: str) -> str:
        """The urlencoded body a browser would send."""
        mine = {self.user_field: username, self.password_field: password}
        pairs, submit_sent = [], False
        for f in self.fields:
            if f.type == "submit":
                if submit_sent:
                    continue  # a browser sends only the button that was pressed; take the first
                submit_sent = True
            if f.name:
                pairs.append((f.name, mine.get(f.name, f.value)))
        return urlencode(pairs)

    def headers(self) -> dict[str, str]:
        """What a browser adds to a form post. Some frameworks check these against CSRF."""
        p = urlsplit(self.page)
        return {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": f"{p.scheme}://{p.netloc}",
            "Referer": self.page,
        }


class _FormReader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[tuple[dict[str, str], list[_Field]]] = []
        self._fields: list[_Field] | None = None
        self._select: _Field | None = None
        self._option_seen = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._fields = []
            self.forms.append((a, self._fields))
        elif self._fields is None or "disabled" in a:
            return
        elif tag == "input":
            kind = a.get("type", "").lower() or "text"
            if kind in _NOT_SENT or (kind in ("checkbox", "radio") and "checked" not in a):
                return
            default = "on" if kind in ("checkbox", "radio") else ""
            self._fields.append(_Field(a.get("name", ""), kind, a.get("value", default)))
        elif tag == "button" and (a.get("type", "").lower() or "submit") == "submit":
            self._fields.append(_Field(a.get("name", ""), "submit", a.get("value", "")))
        elif tag == "select":
            self._select = _Field(a.get("name", ""), "select")
            self._option_seen = False
            self._fields.append(self._select)
        elif tag == "option" and self._select is not None:
            if "selected" in a or not self._option_seen:  # the first option, unless another is selected
                self._select.value = a.get("value", "")
            self._option_seen = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._fields = None
        elif tag == "select":
            self._select = None


def find_login_form(html: str, url: str) -> LoginForm | None:
    """The first POST form with exactly one password field and a username field before it.

    Two password fields mean a registration or change-password form.
    """
    reader = _FormReader()
    reader.feed(html)
    reader.close()
    for attrs, fields in reader.forms:
        passwords = [i for i, f in enumerate(fields) if f.type == "password"]
        if attrs.get("method", "").strip().lower() != "post" or len(passwords) != 1:
            continue
        before = [f for f in fields[: passwords[0]] if f.type in _USER_TYPES and f.name]
        if not before or not fields[passwords[0]].name:
            continue
        action = urljoin(url, attrs.get("action", "").strip() or url)
        return LoginForm(url, action, fields, before[-1].name, fields[passwords[0]].name)
    return None


def form_page(sitemap: Any) -> str | None:
    """URL of a page where recon saw a login form a plain HTTP client can post, or None."""
    for f in sitemap.forms:
        if "login" not in f.kinds or f.action is None or f.method.upper() != "POST" or "[REDACTED" in f.page:
            continue
        if sum(fld.type == "password" for fld in f.fields) == 1:
            return f.page
    return None
