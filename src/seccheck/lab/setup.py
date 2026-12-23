"""Lab setup: wait for the targets, create test accounts, write their credentials to lab/.env.lab.

Each target gets the accounts the access-control checks need: two normal users
and one admin (PLAN.md C3).

* **Juice Shop**: two users are registered through its API, with random
  passwords. The admin is Juice Shop's built-in one.
* **DVWA**: the database is created through ``setup.php``; DVWA ships with
  fixed users, so two of them plus ``admin`` are used.

* **Lab chatbot**: its two built-in users.

Credentials go only into ``lab/.env.lab`` (git-ignored), never into scope files
or output. A re-run reuses the passwords already in that file.

This talks only to the lab's own containers on 127.0.0.1; it refuses any other
address. It is lab administration, not a test run, so it uses a plain client.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

JUICE_URL = "http://127.0.0.1:3000"
DVWA_URL = "http://127.0.0.1:4280"
CALLBACK_URL = "http://127.0.0.1:8099"
MAILPIT_URL = "http://127.0.0.1:8025"
CHATBOT_URL = "http://127.0.0.1:4290"

JUICE_ADMIN = ("admin@juice-sh.op", "admin123")  # built into Juice Shop
DVWA_ACCOUNTS = {  # built into DVWA
    "SC_DVWA_USER1": ("gordonb", "abc123"),
    "SC_DVWA_USER2": ("pablo", "letmein"),
    "SC_DVWA_ADMIN": ("admin", "password"),
}
_USER_TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]")

Transport = httpx.AsyncBaseTransport | None


class LabError(Exception):
    pass


def require_loopback(url: str) -> None:
    host = urlsplit(url).hostname or ""
    try:
        ok = ipaddress.ip_address(host).is_loopback
    except ValueError:
        ok = host == "localhost"
    if not ok:
        raise LabError(f"lab setup only talks to 127.0.0.1, not {url}")


def _client(base: str, transport: Transport) -> httpx.AsyncClient:
    require_loopback(base)
    return httpx.AsyncClient(base_url=base, transport=transport, trust_env=False, timeout=15, follow_redirects=False)


# -- env file -----------------------------------------------------------------


def load_env_file(path: str | Path) -> dict[str, str]:
    """Read KEY=VALUE lines (``#`` comments, optional quotes). Missing file -> empty."""
    out: dict[str, str] = {}
    p = Path(path)
    if not p.exists():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def write_env_file(path: str | Path, values: Mapping[str, str]) -> None:
    lines = [
        "# SecurityCheck lab test accounts. Written by `seccheck lab setup`. Lab only; never commit.",
        *(f"{k}={v}" for k, v in values.items()),
    ]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


# -- readiness ----------------------------------------------------------------


async def wait_until_up(
    url: str, *, timeout: float = 180.0, transport: Transport = None, sleep: Callable = asyncio.sleep
) -> None:
    deadline = time.monotonic() + timeout
    async with _client(url, transport) as c:
        while True:
            try:
                r = await c.get("/")
                if r.status_code < 500:
                    return
            except httpx.TransportError:
                pass
            if time.monotonic() >= deadline:
                raise LabError(f"{url} did not come up within {timeout:g}s")
            await sleep(2)


async def is_up(url: str, transport: Transport = None) -> bool:
    try:
        async with _client(url, transport) as c:
            return (await c.get("/", timeout=3)).status_code < 500
    except httpx.TransportError:
        return False


# -- Juice Shop ---------------------------------------------------------------


async def juice_login(c: httpx.AsyncClient, email: str, password: str) -> bool:
    r = await c.post("/rest/user/login", json={"email": email, "password": password})
    return r.status_code == 200 and bool(r.json().get("authentication", {}).get("token"))


async def setup_juice_shop(existing: Mapping[str, str], base: str = JUICE_URL, transport: Transport = None) -> dict[str, str]:
    out: dict[str, str] = {}
    async with _client(base, transport) as c:
        for n in (1, 2):
            email = existing.get(f"SC_JS_USER{n}") or f"sc-user{n}@lab.test"
            password = existing.get(f"SC_JS_PASS{n}") or "Sc!" + secrets.token_urlsafe(12)
            if not await juice_login(c, email, password):
                r = await c.post("/api/Users", json={
                    "email": email, "password": password, "passwordRepeat": password,
                    "securityQuestion": {"id": 2}, "securityAnswer": secrets.token_hex(8),
                })  # fmt: skip
                if r.status_code not in (200, 201) or not await juice_login(c, email, password):
                    raise LabError(
                        f"Juice Shop: could not create or log in as {email} (HTTP {r.status_code}). "
                        "If the account exists with another password, reset the lab: seccheck lab down --volumes"
                    )
            out[f"SC_JS_USER{n}"], out[f"SC_JS_PASS{n}"] = email, password
        if not await juice_login(c, *JUICE_ADMIN):
            raise LabError("Juice Shop: built-in admin login failed")
        out["SC_JS_ADMIN"], out["SC_JS_ADMINPASS"] = JUICE_ADMIN
    return out


# -- DVWA ---------------------------------------------------------------------


def user_token(html: str) -> str:
    m = _USER_TOKEN_RE.search(html)
    if not m:
        raise LabError("DVWA: no user_token (CSRF token) on the page")
    return m.group(1)


async def dvwa_login(c: httpx.AsyncClient, username: str, password: str) -> bool:
    page = await c.get("/login.php")
    r = await c.post("/login.php", data={
        "username": username, "password": password, "Login": "Login", "user_token": user_token(page.text),
    })  # fmt: skip
    ok = r.status_code in (301, 302) and "index.php" in r.headers.get("location", "")
    await c.get("/logout.php")
    return ok


async def setup_dvwa(base: str = DVWA_URL, transport: Transport = None) -> dict[str, str]:
    async with _client(base, transport) as c:
        user, pw = DVWA_ACCOUNTS["SC_DVWA_ADMIN"]
        if not await dvwa_login(c, user, pw):  # first start: create the database
            page = await c.get("/setup.php")
            await c.post("/setup.php", data={"create_db": "Create / Reset Database", "user_token": user_token(page.text)})
            if not await dvwa_login(c, user, pw):
                raise LabError("DVWA: database setup ran but admin login still fails")
        out: dict[str, str] = {}
        for var, (u, p) in DVWA_ACCOUNTS.items():
            if not await dvwa_login(c, u, p):
                raise LabError(f"DVWA: built-in account {u} cannot log in")
            pass_var = var.replace("USER", "PASS") if "USER" in var else var + "PASS"
            out[var], out[pass_var] = u, p
    return out


def setup_chatbot() -> dict[str, str]:
    from seccheck.lab.chatbot import USERS

    out: dict[str, str] = {}
    for n, (user, password) in enumerate(USERS.items(), 1):
        out[f"SC_BOT_USER{n}"], out[f"SC_BOT_PASS{n}"] = user, password
    return out


@dataclass
class LabStatus:
    name: str
    url: str
    up: bool


SERVICES = {"Juice Shop": JUICE_URL, "DVWA": DVWA_URL, "callback server": CALLBACK_URL + "/health", "Mailpit": MAILPIT_URL,
            "lab chatbot": CHATBOT_URL + "/health"}  # fmt: skip


async def status(transport: Transport = None) -> list[LabStatus]:
    async def one(name: str, url: str) -> LabStatus:
        return LabStatus(name, url, await is_up(url, transport))

    return list(await asyncio.gather(*(one(n, u) for n, u in SERVICES.items())))


async def setup_all(env_path: str | Path, transport: Transport = None, timeout: float = 180.0) -> dict[str, str]:
    existing = load_env_file(env_path)
    await asyncio.gather(wait_until_up(JUICE_URL, timeout=timeout, transport=transport),
                         wait_until_up(DVWA_URL, timeout=timeout, transport=transport))  # fmt: skip
    values = {**existing, **await setup_juice_shop(existing, transport=transport), **await setup_dvwa(transport=transport),
              **setup_chatbot()}  # fmt: skip
    write_env_file(env_path, values)
    return values
