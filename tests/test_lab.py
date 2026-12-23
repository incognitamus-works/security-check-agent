"""Test lab (B4): callback server, test inbox client, account setup, lab scope files, compose file.

Tests marked ``lab`` need the running lab (``seccheck lab up``) and are skipped otherwise.
"""

from __future__ import annotations

import asyncio
import json
from datetime import date
from pathlib import Path

import httpx
import pytest
import yaml

from seccheck.lab import setup as lab
from seccheck.lab.callback import CallbackServer, new_token
from seccheck.lab.inbox import TestInbox
from seccheck.models.scope import load_scope, scope_problems

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab"


def run(coro):
    return asyncio.run(coro)


# -- callback server ----------------------------------------------------------


def test_callback_records_hits_per_token():
    with CallbackServer() as cb:
        t1, t2 = new_token(), new_token()
        httpx.get(cb.url_for(t1) + "/img.png?x=1", headers={"User-Agent": "target-fetcher"})
        httpx.post(cb.url_for(t1), content=b"A" * 10_000)
        httpx.get(f"{cb.base_url}/anything?ref={t2}")  # token in the query also counts
        httpx.get(f"{cb.base_url}/no-token-here")

        hits = cb.hits(t1)
        assert [h["method"] for h in hits] == ["GET", "POST"]
        assert hits[0]["headers"]["user-agent"] == "target-fetcher" and hits[0]["query"] == "x=1"
        assert len(hits[1]["body"]) == 4096  # capped
        assert len(cb.hits(t2)) == 1

        api = httpx.get(f"{cb.base_url}/api/hits/{t1}").json()
        assert api["token"] == t1 and len(api["hits"]) == 2
        assert httpx.get(f"{cb.base_url}/api/hits/{new_token()}").json()["hits"] == []
        assert httpx.get(f"{cb.base_url}/health").json() == {"ok": True}


def test_tokens_are_unguessable():
    tokens = {new_token() for _ in range(1000)}
    assert len(tokens) == 1000 and all(len(t) >= 24 for t in tokens)


# -- test inbox ---------------------------------------------------------------


def _mailpit(messages):
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/search":
            q = request.url.params["query"].removeprefix("to:")
            return httpx.Response(200, json={"messages": [m for m in messages if any(t["Address"] == q for t in m["To"])]})
        if request.url.path == "/api/v1/messages" and request.method == "GET":
            return httpx.Response(200, json={"messages": messages})
        if request.url.path.startswith("/api/v1/message/"):
            return httpx.Response(200, json={"Text": "reset link: http://x/reset?t=1"})
        if request.method == "DELETE":
            messages.clear()
            return httpx.Response(200)
        return httpx.Response(404)

    return httpx.MockTransport(handle)


def _msg(i, to):
    return {"ID": str(i), "From": {"Address": "shop@lab.test"}, "To": [{"Address": to}], "Subject": "Reset", "Created": "2026-12-17T10:00:00Z"}


def test_inbox_reads_messages_for_an_address():
    msgs = [_msg(1, "sc-a@lab.test"), _msg(2, "sc-b@lab.test")]

    async def go():
        async with TestInbox(transport=_mailpit(msgs)) as inbox:
            got = await inbox.wait_for("sc-a@lab.test", timeout=0)
            body = await inbox.body(got[0].id)
            await inbox.clear()
            return got, body, await inbox.messages()

    got, body, after = run(go())
    assert [m.id for m in got] == ["1"] and got[0].sender == "shop@lab.test" and got[0].created.year == 2026
    assert "reset link" in body
    assert after == []
    assert TestInbox.address("C2.4-User1") == "sc-c2.4-user1@lab.test"


# -- setup ----------------------------------------------------------------------


def test_setup_refuses_non_loopback_targets():
    with pytest.raises(lab.LabError):
        lab.require_loopback("http://shop.example.com")
    lab.require_loopback("http://127.0.0.1:3000")
    lab.require_loopback("http://localhost:3000")


def test_env_file_round_trip(tmp_path):
    p = tmp_path / ".env.lab"
    lab.write_env_file(p, {"A": "1", "B": "x=y"})
    p.write_text(p.read_text() + "# comment\nC='quoted'\n\n")
    assert lab.load_env_file(p) == {"A": "1", "B": "x=y", "C": "quoted"}
    assert lab.load_env_file(tmp_path / "missing") == {}


class FakeJuiceShop:
    def __init__(self):
        self.users = {"admin@juice-sh.op": "admin123"}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        if request.url.path == "/rest/user/login":
            if self.users.get(body["email"]) == body["password"]:
                return httpx.Response(200, json={"authentication": {"token": "jwt"}})
            return httpx.Response(401)
        if request.url.path == "/api/Users":
            if body["email"] in self.users:
                return httpx.Response(400, json={"message": "email must be unique"})
            assert body["password"] == body["passwordRepeat"]
            self.users[body["email"]] = body["password"]
            return httpx.Response(201, json={"status": "success"})
        return httpx.Response(404)


def test_juice_shop_setup_creates_users_and_is_rerunnable():
    shop = FakeJuiceShop()
    t = httpx.MockTransport(shop)
    first = run(lab.setup_juice_shop({}, transport=t))
    assert first["SC_JS_USER1"] == "sc-user1@lab.test" and first["SC_JS_ADMIN"] == "admin@juice-sh.op"
    assert first["SC_JS_PASS1"] != first["SC_JS_PASS2"]
    again = run(lab.setup_juice_shop(first, transport=t))  # reuses existing passwords
    assert again == first
    with pytest.raises(lab.LabError, match="could not create"):
        run(lab.setup_juice_shop({**first, "SC_JS_PASS1": "wrong"}, transport=t))


class FakeDvwa:
    def __init__(self):
        self.db = False
        self.users = {u: p for u, p in lab.DVWA_ACCOUNTS.values()}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        page = "<input type='hidden' name='user_token' value='abc123def' />"
        if request.method == "GET":
            return httpx.Response(200, text=page)
        form = dict(httpx.QueryParams(request.content.decode()))
        assert form["user_token"] == "abc123def"
        if request.url.path == "/setup.php":
            self.db = True
            return httpx.Response(200, text=page)
        ok = self.db and self.users.get(form["username"]) == form["password"]
        return httpx.Response(302, headers={"Location": "index.php" if ok else "login.php"})


def test_dvwa_setup_creates_database_then_checks_accounts():
    dvwa = FakeDvwa()
    out = run(lab.setup_dvwa(transport=httpx.MockTransport(dvwa)))
    assert dvwa.db
    assert out == {
        "SC_DVWA_USER1": "gordonb", "SC_DVWA_PASS1": "abc123",
        "SC_DVWA_USER2": "pablo", "SC_DVWA_PASS2": "letmein",
        "SC_DVWA_ADMIN": "admin", "SC_DVWA_ADMINPASS": "password",
    }  # fmt: skip


def test_user_token_parse():
    assert lab.user_token('<input name="user_token" value="0af1" >') == "0af1"
    with pytest.raises(lab.LabError):
        lab.user_token("<html></html>")


# -- lab scope and compose files ------------------------------------------------


@pytest.mark.parametrize("name", ["scope.juiceshop.yaml", "scope.dvwa.yaml", "scope.chatbot.yaml"])
def test_lab_scopes_are_valid_with_lab_credentials(name):
    scope = load_scope(LAB / name)
    env = {v: "x" for a in scope.test_accounts for v in (a.username_env, a.password_env)}
    p = scope_problems(scope, today=date(2026, 12, 17), env=env)
    assert p.errors == [] and p.warnings == []
    assert [a.role for a in scope.test_accounts][:2] == ["user", "user"]
    assert name == "scope.chatbot.yaml" or (scope.callback and scope.test_inbox)


def test_compose_publishes_on_loopback_only():
    compose = yaml.safe_load((LAB / "docker-compose.yml").read_text())
    published = [p for svc in compose["services"].values() for p in svc.get("ports", [])]
    assert published and all(p.startswith("127.0.0.1:") for p in published)
    assert not any(svc.get("network_mode") == "host" for svc in compose["services"].values())


# -- against the running lab ------------------------------------------------------


def _lab_up() -> bool:
    return all(s.up for s in run(lab.status()))


lab_only = pytest.mark.skipif(not _lab_up(), reason="lab not running (seccheck lab up)")


@pytest.mark.lab
@lab_only
@pytest.mark.parametrize("name, path", [("scope.juiceshop.yaml", "/rest/products/search?q=apple"), ("scope.dvwa.yaml", "/login.php")])
def test_scoped_client_reaches_lab_target(ctx_factory, name, path):
    from seccheck.safety import make_http_client, tag

    scope = load_scope(LAB / name)
    ctx = ctx_factory(scope)

    async def go():
        async with make_http_client(ctx) as c:
            return await c.get(scope.target + path, extensions=tag("C1.1"))

    assert run(go()).status_code == 200
    assert ctx.audit.events(ctx.run_id, "response")[0]["status"] == 200


@pytest.mark.lab
@lab_only
def test_lab_accounts_log_in():
    env = lab.load_env_file(LAB / ".env.lab")
    if not env:
        pytest.skip("no lab/.env.lab (seccheck lab setup)")

    async def go():
        async with httpx.AsyncClient(base_url=lab.JUICE_URL) as c:
            js = [await lab.juice_login(c, env[f"SC_JS_USER{n}"], env[f"SC_JS_PASS{n}"]) for n in (1, 2)]
        async with httpx.AsyncClient(base_url=lab.DVWA_URL) as c:
            dv = await lab.dvwa_login(c, env["SC_DVWA_USER1"], env["SC_DVWA_PASS1"])
        return js, dv

    assert run(go()) == ([True, True], True)


@pytest.mark.lab
@lab_only
def test_lab_callback_container_records_hits():
    token = new_token()
    httpx.get(f"{lab.CALLBACK_URL}/cb/{token}")
    assert len(httpx.get(f"{lab.CALLBACK_URL}/api/hits/{token}").json()["hits"]) == 1
