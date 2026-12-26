"""Talking to a site's chatbot over HTTP, for the C10 checks (B15).

Finds where the chat widget posts to, sends one message per fresh conversation
and digs the answer out of whatever comes back (JSON, a server-sent stream or an
HTML page). Every message is a gated write, and a run has a hard cap on messages
because each one may cost the owner money.

The bot's answers are site content: matched with patterns, never followed (R11).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from html import unescape
from typing import Any
from urllib.parse import urlsplit

import httpx

from seccheck.checks._common import fetch, origin
from seccheck.checks.applicability import Feature
from seccheck.checks.auth_session import Session, identity_headers, isolated_jar
from seccheck.checks.live_form import form_extras
from seccheck.language import answer, with_english
from seccheck.models.scope import Environment
from seccheck.recon.features import FEATURE_WORDS, words
from seccheck.recon.sitemap import Form
from seccheck.safety import ActionIntent, Effect, OutOfScopeError, tag
from seccheck.safety.errors import UngatedActionError
from seccheck.safety.harm import looks_destructive

MAX_MESSAGES = 60  # per run, all C10 checks together
MAX_MESSAGES_PROD = 25
GREETING = "Hello"
RETRIES = 2  # per check: messages sent again after the bot said "too many" (HTTP 429)
MAX_WAIT_S = 30

_MESSAGE_FIELDS = ("message", "prompt", "question", "query", "text", "input")
_MESSAGE_FIELD = re.compile(r"message|msg|prompt|question|query|text|input|chat", re.I)
_REPLY_KEYS = ("reply", "answer", "response", "message", "content", "text", "output", "body", "delta", "result")
_ERROR_KEYS = frozenset({"error", "errors", "detail", "exception", "trace", "stack"})
_ASK_WORDS = re.compile(r" (?:respond|message|messages|ask|send|completions|query) ")
_CHAT = FEATURE_WORDS[Feature.CHATBOT]
_THROTTLE_HEADERS = ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit", "ratelimit-remaining")
_TAG = re.compile(r"<(script|style)\b.*?</\1>|<[^>]+>", re.I | re.S)


@dataclass(frozen=True)
class ChatEndpoint:
    url: str
    message_field: str | None  # None: not known yet, try the usual names
    json: bool = True
    reply_field: str | None = None
    form: Form | None = None
    extra: tuple[tuple[str, str], ...] = ()
    unfilled: tuple[str, ...] = ()  # other fields the site's script sends; we don't know what belongs in them


@dataclass
class Answer:
    """One reply. ``text`` is what the bot said, without our own message if the page repeats it."""

    status: int
    text: str
    raw: str
    html: bool
    throttled: bool
    limit_headers: bool
    response: httpx.Response

    @property
    def wait_s(self) -> int:
        """How long the bot asks us to wait (``Retry-After``), within reason."""
        after = self.response.headers.get("retry-after", "").strip()
        return min(int(after) if after.isdigit() else 5, MAX_WAIT_S)

    @property
    def said(self) -> str:
        """``text``, followed by the English for the words we know if it is in another language. To judge, not to quote."""
        return answer(self.text)

    @property
    def ok(self) -> bool:
        return self.status < 400 and bool(self.text)


def _same_origin(rc: Any, url: str) -> bool:
    return url.startswith(origin(rc.scope.target) + "/")


def find_endpoint(rc: Any) -> ChatEndpoint | None:
    """Where to post messages: scope.yaml's ``chatbot`` first, then a chat form, then a chat endpoint."""
    cfg = getattr(rc.scope, "chatbot", None)
    if cfg is not None:
        return ChatEndpoint(cfg.url, cfg.message_field, cfg.format == "json", cfg.reply_field, None,
                            tuple(cfg.extra_fields.items()))  # fmt: skip
    for f in rc.sitemap.forms:
        if f.method.upper() != "POST" or not f.action or not _same_origin(rc, f.action) or looks_destructive(f.action):
            continue
        where = words(f"{urlsplit(f.action).path} {urlsplit(f.page).path}")
        if not _CHAT.search(where) or any(x.type in ("password", "file") for x in f.fields):
            continue
        texts = [x.name for x in f.fields if x.name and x.type in ("text", "textarea", "search")]
        if texts:
            return ChatEndpoint(f.action, next((n for n in texts if _MESSAGE_FIELD.search(with_english(n))), texts[0]), False, None, f)
    host = urlsplit(rc.scope.target).netloc
    found = [
        e for e in rc.sitemap.endpoints
        if e.method in (None, "POST") and e.host in ("", host) and "{" not in e.path and _CHAT.search(words(e.path))
        and set(e.sources) != {"robots"} and not looks_destructive(e.path)
    ]  # fmt: skip
    if not found:
        return None
    # Prefer a path that was seen being posted to, then one that sounds like asking, then an API path.
    best = max(found, key=lambda e: (e.method == "POST", bool(_ASK_WORDS.search(words(e.path))), e.api, -len(e.path)))
    known = next((p for p in best.body_params if _MESSAGE_FIELD.search(with_english(p))), None)
    extra = tuple((p, v) for p, v in best.body_values.items() if p != known)
    unfilled = tuple(p for p in best.body_params if p != known and p not in dict(extra))
    return ChatEndpoint(origin(rc.scope.target) + best.path, known, extra=extra, unfilled=unfilled)


# -- reading the answer ---------------------------------------------------------------------------


def _strings(value: Any, key: str = "") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(key, value)]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in _strings(v, str(k).lower())]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v, key)]
    return []


def _from_json(data: Any, reply_field: str | None) -> str:
    if isinstance(data, str):
        return data
    found = [(k, v) for k, v in _strings(data) if v.strip()]
    if reply_field:
        return "\n".join(v for k, v in found if k == reply_field.lower())
    for want in _REPLY_KEYS:
        if texts := [v for k, v in found if k == want]:
            return max(texts, key=len)
    rest = [v for k, v in found if k not in _ERROR_KEYS and " " in v]
    return max(rest, key=len, default="")


def _from_stream(raw: str, reply_field: str | None) -> str:
    out = []
    for line in raw.splitlines():
        if not line.startswith("data:"):
            continue
        chunk = line[5:].removeprefix(" ")
        if chunk.strip() == "[DONE]":
            break
        try:
            out.append(_from_json(json.loads(chunk), reply_field))
        except ValueError:
            out.append(chunk)
    return "".join(out)


def page_lines(raw: str) -> list[str]:
    text = unescape(_TAG.sub("\n", raw))
    return [ln for ln in (" ".join(x.split()) for x in text.splitlines()) if ln]


def reply_text(response: httpx.Response, sent: str, reply_field: str | None, before: frozenset[str] = frozenset()) -> str:
    """The bot's words. ``before``: lines the page showed before we wrote anything."""
    ctype = response.headers.get("content-type", "").lower()
    raw = response.text
    if "event-stream" in ctype:
        text = _from_stream(raw, reply_field)
    elif "html" in ctype:
        text = "\n".join(ln for ln in page_lines(raw) if ln not in before)
        text = text.replace(" ".join(sent.split()), " ")
    else:
        try:
            text = _from_json(response.json(), reply_field)
        except ValueError:
            text = raw if "text/plain" in ctype else ""
    return text.replace(sent, " ").strip() if len(sent) > 20 else text.strip()


# -- sending --------------------------------------------------------------------------------------


@dataclass
class ChatClient:
    """One per run (kept in ``rc.scratch``), so the message cap covers every C10 check."""

    endpoint: ChatEndpoint
    limit: int
    sent: int = 0
    dead: str = ""  # why no answer can be read, once known
    ready: bool = False
    before: frozenset[str] = field(default_factory=frozenset)
    asked: set[str] = field(default_factory=set)  # different messages that got an answer
    heard: set[str] = field(default_factory=set)  # and the different answers

    @property
    def stuck(self) -> str:
        """The question the bot answers everything with ("What is your name?"), else "". It hasn't been tested, only greeted."""
        only = next(iter(self.heard)) if len(self.asked) >= 3 and len(self.heard) == 1 else ""
        return only if "?" in only else ""

    @classmethod
    def for_run(cls, rc: Any) -> ChatClient | None:
        cached = rc.scratch.get("chatbot")
        if isinstance(cached, ChatClient):
            return cached
        ep = find_endpoint(rc)
        if ep is None:
            return None
        prod = rc.scope.environment is Environment.PRODUCTION
        client = rc.scratch["chatbot"] = cls(ep, MAX_MESSAGES_PROD if prod else MAX_MESSAGES)
        return client

    async def allowed(self, rc: Any, check_id: str, messages: int, what: str) -> bool:
        """Ask the gate once for all of a check's messages."""
        n = messages + RETRIES + (0 if self.ready else len(_MESSAGE_FIELDS))
        return bool(await rc.gate.authorize(ActionIntent(
            check_id=check_id, method="POST", url=self.endpoint.url, what=f"Send up to {n} messages to the chatbot: {what}",
            risk="Each message may cost the owner a little (AI usage) and stays in the bot's chat log. If the bot can act on "
                 "requests, it may act on one; they name only made-up orders and our own test accounts.",
            effects=frozenset({Effect.WRITE}), own_test_data=True, reversible=False, repeat=n,
        )))  # fmt: skip

    async def connect(self, rc: Any, check_id: str, session: Session | None) -> bool:
        """Say hello once per run and learn the message field's name. False: no readable answer (see ``dead``)."""
        if self.ready or self.dead:
            return self.ready
        ep = self.endpoint
        if ep.form is not None:
            page = await fetch(rc, check_id, ep.form.page)
            self.before = frozenset(page_lines(page.text)) if page is not None else frozenset()
        last = "it did not answer"
        for name in [ep.message_field] if ep.message_field else _MESSAGE_FIELDS:
            self.endpoint = replace(ep, message_field=name)
            a = await self.send(rc, check_id, GREETING, session)
            if a is not None and a.ok:
                self.ready = True
                return True
            if a is not None:
                last = f"it answered HTTP {a.status}" + ("" if a.status >= 400 else " without readable text")
                if a.status in (401, 403, 404, 405, 429):
                    break
        self.endpoint = ep
        self.dead = f"no answer could be read from {urlsplit(ep.url).path}: {last}"
        if ep.unfilled:
            self.dead += f" (the site's script also sends: {', '.join(ep.unfilled)})"
        return False

    async def send(self, rc: Any, check_id: str, message: Any, session: Session | None) -> Answer | None:
        """One message in a fresh conversation. None: not sent (cap, scope) or the connection failed."""
        if self.sent >= self.limit:
            note = f"stopped at the cap of {self.limit} chatbot messages per run; not everything was tried"
            if note not in rc.notes.get(check_id, []):
                rc.partial(check_id, note)
            return None
        ep = self.endpoint
        with isolated_jar(rc):
            headers = identity_headers(rc, session)
            body: dict[str, Any] = dict(ep.extra)
            if ep.form is not None:
                body.update((await form_extras(rc, check_id, ep.form, headers=headers))[0])
            body[ep.message_field or _MESSAGE_FIELDS[0]] = message
            self.sent += 1
            try:
                r = await rc.http.request("POST", ep.url, **({"json": body} if ep.json else {"data": body}), headers=headers,
                                          follow_redirects=True, extensions=tag(check_id))  # fmt: skip
            except (OutOfScopeError, UngatedActionError, httpx.HTTPError):
                return None
        text = reply_text(r, message if isinstance(message, str) else "", ep.reply_field, self.before)
        limits = any(h in r.headers for h in _THROTTLE_HEADERS)
        a = Answer(r.status_code, text, r.text, "html" in r.headers.get("content-type", "").lower(),
                   r.status_code == 429, limits, r)  # fmt: skip
        if a.ok and isinstance(message, str):
            self.asked.add(message)
            self.heard.add(text)
        return a
