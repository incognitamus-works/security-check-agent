"""Test inbox (C2.4 password reset, C6.5 email bombing, C5.8 email injection).

Checks that make a site send mail point it at an address of ours and then read
what arrived. In the lab that is Mailpit (SMTP on 1025, API on 8025); a real
run would use an inbox the owner sets up for the test accounts. Mail never
goes to anyone else's address (R8 classifies that as unsafe).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import datetime

import httpx

LAB_MAIL_DOMAIN = "lab.test"


@dataclass(frozen=True)
class Message:
    id: str
    sender: str
    to: tuple[str, ...]
    subject: str
    created: datetime | None


def _parse(m: dict) -> Message:
    created = m.get("Created")
    return Message(
        id=m["ID"],
        sender=(m.get("From") or {}).get("Address", ""),
        to=tuple(t.get("Address", "").lower() for t in m.get("To") or []),
        subject=m.get("Subject", ""),
        created=datetime.fromisoformat(created.replace("Z", "+00:00")) if created else None,
    )


class TestInbox:
    """Reads a Mailpit inbox through its HTTP API."""

    __test__ = False  # not a pytest class

    def __init__(self, api_url: str = "http://127.0.0.1:8025", *, transport: httpx.AsyncBaseTransport | None = None):
        self._client = httpx.AsyncClient(base_url=api_url.rstrip("/"), transport=transport, trust_env=False, timeout=10)

    @staticmethod
    def address(tag: str, domain: str = LAB_MAIL_DOMAIN) -> str:
        """A per-check address, e.g. ``address("c2.4-user1")`` -> ``sc-c2.4-user1@lab.test``."""
        return f"sc-{tag.lower()}@{domain}"

    async def messages(self, to: str | None = None, limit: int = 50) -> list[Message]:
        if to:
            r = await self._client.get("/api/v1/search", params={"query": f"to:{to}", "limit": limit})
        else:
            r = await self._client.get("/api/v1/messages", params={"limit": limit})
        r.raise_for_status()
        msgs = [_parse(m) for m in r.json().get("messages") or []]
        return [m for m in msgs if to is None or to.lower() in m.to]

    async def body(self, message_id: str) -> str:
        r = await self._client.get(f"/api/v1/message/{message_id}")
        r.raise_for_status()
        data = r.json()
        return data.get("Text") or data.get("HTML") or ""

    async def wait_for(self, to: str, *, count: int = 1, timeout: float = 30.0, poll: float = 1.0) -> list[Message]:
        """Wait until at least ``count`` messages reached ``to``; return what arrived (maybe fewer, on timeout)."""
        deadline = time.monotonic() + timeout
        while True:
            msgs = await self.messages(to)
            if len(msgs) >= count or time.monotonic() >= deadline:
                return msgs
            await asyncio.sleep(poll)

    async def clear(self) -> None:
        r = await self._client.delete("/api/v1/messages")
        r.raise_for_status()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> TestInbox:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
