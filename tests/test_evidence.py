"""Evidence store (A5) and redaction at capture (R12), build step B5.

The "done when" for B5 is that saved evidence contains no tokens, cookies or
PII. Most tests below therefore end by reading the *raw* database file and
checking the secret bytes aren't in it, and by running ``verify_evidence``.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

import httpx
import pytest

from seccheck.evidence import EvidenceStore, Redactor, find_leaks, verify_evidence
from seccheck.evidence.redact import PLACEHOLDER_RE
from seccheck.safety import make_http_client, tag

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
PASSWORD = "S3cret-Passw0rd!"
USER_EMAIL = "alice.tester@shop.test"
SESSION = "a81f9c2d0e6b4f17"
CARD = "4111 1111 1111 1111"  # Visa test number, passes Luhn
STRIPE = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"


def run(coro):
    return asyncio.run(coro)


def raw_bytes(store: EvidenceStore) -> bytes:
    return b"".join(p.read_bytes() for p in store.path.parent.glob(store.path.name + "*"))


@pytest.fixture
def redactor() -> Redactor:
    return Redactor([PASSWORD, USER_EMAIL], key=b"k" * 32)


@pytest.fixture
def store(tmp_path) -> EvidenceStore:
    s = EvidenceStore(tmp_path / "run" / "evidence.sqlite", "r1", Redactor([PASSWORD, USER_EMAIL]))
    yield s
    s.close()


# -- redactor: headers ------------------------------------------------------------


def test_cookie_headers_keep_names_and_attributes(redactor):
    out = dict(
        (k, v)
        for k, v in redactor.headers([
            ("Cookie", f"sid={SESSION}; theme=dark"),
            ("Set-Cookie", f"token={JWT}; Path=/; HttpOnly; Secure; SameSite=Lax"),
        ])  # fmt: skip
    )
    assert SESSION not in out["Cookie"] and out["Cookie"].startswith("sid=[REDACTED:cookie#")
    assert "theme=[REDACTED:cookie#" in out["Cookie"]  # every cookie value goes, not just the obvious ones
    assert JWT not in out["Set-Cookie"]
    assert out["Set-Cookie"].startswith("token=[REDACTED:cookie#")
    assert out["Set-Cookie"].endswith("; Path=/; HttpOnly; Secure; SameSite=Lax")  # C7 needs the flags


def test_auth_and_secret_headers(redactor):
    out = dict(
        redactor.headers([
            ("Authorization", f"Bearer {JWT}"),
            ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
            ("X-API-Key", "abc123def456"),
            ("X-CSRF-Token", "zzz999"),
            ("WWW-Authenticate", 'Bearer realm="api"'),
            ("Location", f"https://shop.test/cb?access_token={JWT}&next=/home"),
            ("Content-Type", "application/json"),
        ])  # fmt: skip
    )
    assert out["Authorization"].startswith("Bearer [REDACTED:auth#") and JWT not in out["Authorization"]
    assert out["Proxy-Authorization"].startswith("Basic [REDACTED:auth#")
    assert out["X-API-Key"].startswith("[REDACTED:") and out["X-CSRF-Token"].startswith("[REDACTED:")
    assert out["WWW-Authenticate"] == 'Bearer realm="api"'  # a challenge, not a secret
    assert JWT not in out["Location"] and "next=/home" in out["Location"]
    assert out["Content-Type"] == "application/json"


# -- redactor: URLs, bodies, text ---------------------------------------------------


def test_url_redaction(redactor):
    u = redactor.url(f"https://bob:hunter22@shop.test/u/{USER_EMAIL}/t/{JWT}?q=shoes&apiKey=XYZ987&code=abc#access_token=tok123456")
    for s in ("hunter22", USER_EMAIL, JWT, "XYZ987", "abc", "tok123456"):
        assert s not in u
    assert u.startswith("https://[REDACTED:userinfo#") and "q=shoes" in u


def test_json_body(redactor):
    body = {
        "authentication": {"token": JWT, "bid": 4, "umail": "someone@else.test"},
        "user": {"email": USER_EMAIL, "phone": "+1 415 555 0132", "card": CARD, "name": "Alice"},
        "items": [{"id": 1, "price": 12.5, "password": PASSWORD}],
        "createdAt": 1734451234567,
        "isAdmin": False,
    }
    out = redactor.json_value(body)
    text = json.dumps(out)
    for s in (JWT, "someone@else.test", USER_EMAIL, "555 0132", "1111 1111", PASSWORD):
        assert s not in text
    assert out["items"][0]["price"] == 12.5 and out["createdAt"] == 1734451234567  # not a card: starts with 1
    assert out["isAdmin"] is False and out["user"]["name"] == "Alice"


def test_form_and_multipart(redactor):
    form = redactor.form(f"email={USER_EMAIL}&password={PASSWORD}&user_token=f00ba4&remember=1")
    assert PASSWORD not in form and "f00ba4" not in form and "remember=1" in form
    mp = (
        "--b\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n"
        "--b\r\nContent-Disposition: form-data; name=\"pin\"\r\n\r\n4821\r\n--b--\r\n"
    )
    red = redactor.multipart(mp)
    assert "4821" not in red and "alice" in red


def test_html_inputs_and_meta(redactor):
    page = (
        '<form><input type="hidden" name="user_token" value="9f8e7d6c5b4a">'
        "<input name=pw type=password value='hunter22'>"
        '<input name="q" value="shoes"></form>'
        '<meta name="csrf-token" content="Zx9Yw8Vu7">'
    )
    out = redactor.text(page)
    for s in ("9f8e7d6c5b4a", "hunter22", "Zx9Yw8Vu7"):
        assert s not in out
    assert 'value="shoes"' in out and 'type="hidden" name="user_token" value="[REDACTED:' in out


def test_text_formats(redactor):
    dotenv = (
        "DB_PASSWORD=pa55word\nSTRIPE_KEY=" + STRIPE + "\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n"
        "const cfg = {apiKey: 'AIzaSyD-1234567890abcdefghijklmnopqrstu'};\n"
        "curl -H 'Authorization: Bearer abc.def.123456'\n"
    )
    out = redactor.text(dotenv)
    for s in ("pa55word", STRIPE, "AKIAIOSFODNN7EXAMPLE", "MIIEow", "AIzaSyD-1234567890", "abc.def.123456"):
        assert s not in out
    assert "DB_PASSWORD=[REDACTED:" in out


def test_prose_is_left_alone(redactor):
    prose = "A basic understanding of the token expiration flow. Order 12345 costs 19.99 EUR, ships 2026-12-18."
    assert redactor.text(prose) == prose


def test_known_secrets_in_any_encoding(redactor):
    for form in (PASSWORD, "S3cret-Passw0rd%21", "S3cret-Passw0rd!"):
        assert "Passw0rd" not in redactor.text(f"login with {form} now")
    r = Redactor(["it's&<hidden>"])
    assert "hidden" not in r.text("<p>it&#x27;s&amp;&lt;hidden&gt;</p>")  # HTML-escaped form


def test_values_learned_from_cookies_are_scrubbed_later(redactor):
    redactor.headers([("Set-Cookie", "PHPSESSID=q7k2m9x4w1; path=/")])
    assert "q7k2m9x4w1" not in redactor.text("debug: your session id is q7k2m9x4w1")


def test_large_text_redacts_in_linear_time(redactor):
    import time

    blob = ("x" * 5000 + " password_reset_token_value_here " + "a1" * 3000 + f" {USER_EMAIL}\n") * 100  # ~1.2 MB
    t0 = time.perf_counter()
    out = redactor.text(blob)
    assert time.perf_counter() - t0 < 5 and USER_EMAIL not in out


def test_tags_are_stable_per_run_and_not_reversible():
    a, b = Redactor(key=b"a" * 32), Redactor(key=b"b" * 32)
    t1 = a.placeholder("secret", "value-one")
    assert a.placeholder("secret", "value-one") == t1 != a.placeholder("secret", "value-two")
    assert b.placeholder("secret", "value-one") != t1  # another run, another key
    assert PLACEHOLDER_RE.fullmatch(t1)


def test_redaction_is_idempotent_and_leaves_no_leaks(redactor):
    text = f"token={JWT} mail {USER_EMAIL} card {CARD} key {STRIPE}"
    once = redactor.text(text)
    assert redactor.text(once) == once
    assert find_leaks(once, Redactor()) == []
    assert find_leaks(text, Redactor()) != []


# -- store: httpx ------------------------------------------------------------------


def _target(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/rest/user/whoami":
        return httpx.Response(
            200,
            headers=[("Set-Cookie", f"token={JWT}; Path=/"), ("Content-Type", "application/json; charset=utf-8")],
            json={"user": {"id": 1, "email": USER_EMAIL}, "card": CARD},
        )
    if request.url.path == "/logo.png":
        return httpx.Response(200, headers={"Content-Type": "image/png"}, content=b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    if request.url.path == "/big":
        return httpx.Response(200, headers={"Content-Type": "text/plain"}, content=(("x" * 1000) + JWT) * 200)
    if request.url.path == "/old":
        return httpx.Response(302, headers={"Location": f"/rest/user/whoami?session={SESSION}"})
    return httpx.Response(404)


def test_record_http_redacts_and_links_audit(ctx_factory, tmp_path):
    ctx = ctx_factory()
    store = EvidenceStore(ctx.run_dir / "evidence.sqlite", ctx.run_id, Redactor([PASSWORD, USER_EMAIL]))

    async def go():
        async with make_http_client(ctx, inner=httpx.MockTransport(_target)) as c:
            r = await c.get(
                "https://shop.test/old",
                headers={"Authorization": f"Bearer {JWT}", "Cookie": f"sid={SESSION}"},
                extensions=tag("C3.1"),
            )
            return store.record_http(r, check_id="C3.1", label=f"whoami as {USER_EMAIL}")

    eid = run(go())
    rec = store.get(eid)
    assert rec.kind == "http" and rec.check_id == "C3.1" and USER_EMAIL not in rec.label
    assert rec.data["response"]["status"] == 200 and len(rec.data["redirects"]) == 1
    req_ids = [e["id"] for e in ctx.audit.events(ctx.run_id, "request")]
    assert rec.audit_ref == req_ids[-1]  # the final hop's audit row
    body = json.loads(rec.data["response"]["body"]["text"])
    assert body["user"]["id"] == 1 and body["user"]["email"].startswith("[REDACTED:")
    assert rec.data["redactions"]["cookie"] >= 1 and rec.data["redactions"]["auth"] >= 1

    raw = raw_bytes(store)
    for s in (JWT, SESSION, USER_EMAIL, "4111"):
        assert s.encode() not in raw, s
    store.close()
    assert verify_evidence(store.path, [PASSWORD, USER_EMAIL, JWT, SESSION]) == []


def test_binary_large_and_unread_bodies(store):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(_target), base_url="https://shop.test") as c:
            img = await c.get("/logo.png")
            big = await c.get("/big")
            return store.record_http(img, check_id="C1.1"), store.record_http(big, check_id="C1.1")

    img_id, big_id = run(go())
    unread = httpx.Response(200, stream=httpx.ByteStream(JWT.encode()), request=httpx.Request("GET", "https://shop.test/"))
    unread_id = store.record_http(unread, check_id="C1.1")

    img = store.get(img_id).data["response"]["body"]
    assert "text" not in img and img["sha256"] and img["bytes"] == 72
    big = store.get(big_id).data["response"]["body"]
    assert big["truncated"] and len(big["text"]) <= store.max_body_chars and JWT not in big["text"]
    assert store.get(unread_id).data["response"]["body"] == {"omitted": "response body was not read"}
    assert JWT.encode() not in raw_bytes(store)


def test_store_is_append_only(store):
    eid = store.record_note("banner: SSH-2.0-OpenSSH_9.6", check_id="C1.8")
    with pytest.raises(sqlite3.IntegrityError):
        store._db.execute("UPDATE evidence SET data = '{}'")
    with pytest.raises(sqlite3.IntegrityError):
        store._db.execute("DELETE FROM evidence")
    assert store.get(eid).data["text"] == "banner: SSH-2.0-OpenSSH_9.6"


def test_notes_and_timings(store):
    n = store.record_note(f"admin is {USER_EMAIL}, pw {PASSWORD}", check_id="C2.1", password="x" * 8, port=22)
    t = store.record_timing({"known user": [210, 205, 220], "unknown user": [12, 15, 11]}, check_id="C2.2", note="2 ms apart")
    note = store.get(n).data
    assert USER_EMAIL not in note["text"] and PASSWORD not in note["text"]
    assert note["fields"]["port"] == 22 and note["fields"]["password"].startswith("[REDACTED:")
    stats = store.get(t).data["stats"]
    assert stats["known user"]["median"] == 210 and stats["unknown user"]["min"] == 11
    assert [r.id for r in store.all("C2.2")] == [t]


def test_record_flow_from_proxy(store):
    from mitmproxy.test import tflow, tutils

    f = tflow.tflow(
        req=tutils.treq(
            host="shop.test", path=f"/api/me?token={SESSION}",
            headers=((b"cookie", f"sid={SESSION}".encode()),), content=json.dumps({"password": PASSWORD}).encode(),
        ),
        resp=tutils.tresp(headers=((b"content-type", b"application/json"),), content=json.dumps({"email": USER_EMAIL}).encode()),
    )  # fmt: skip
    f.request.headers["content-type"] = "application/json"
    f.metadata["seccheck_req_id"] = 41
    rec = store.get(store.record_flow(f, check_id="C3.1"))
    assert rec.audit_ref == 41 and rec.data["response"]["status"] == 200
    raw = raw_bytes(store)
    for s in (SESSION, PASSWORD, USER_EMAIL):
        assert s.encode() not in raw


def test_verify_catches_a_leak(tmp_path):
    s = EvidenceStore(tmp_path / "e.sqlite", "r1", Redactor())
    s.record_note("clean", check_id="C1.1")
    # Simulate a bug that bypassed redaction: write raw data straight into the table.
    s._db.execute(
        "INSERT INTO evidence (run_id, ts, kind, data) VALUES ('r1', 'now', 'note', ?)",
        (json.dumps({"text": f"Authorization: Bearer {JWT}", "mail": "x@y.test"}),),
    )
    s._db.execute("INSERT INTO evidence (run_id, ts, kind, data) VALUES ('r1', 'now', 'note', ?)", (json.dumps({"t": PASSWORD}),))
    s.close()
    problems = verify_evidence(tmp_path / "e.sqlite", [PASSWORD])
    assert "E2: unredacted email" in problems and "E2: unredacted secret" in problems  # the bearer token
    assert "E3: unredacted secret" in problems and any("raw file" in p for p in problems)


def test_for_run_knows_test_account_credentials(ctx_factory):
    from tests.conftest import make_scope

    ctx = ctx_factory(make_scope(test_accounts=[{"role": "user", "username_env": "U1", "password_env": "P1"}]))
    store = EvidenceStore.for_run(ctx, {"U1": "carol", "P1": "Tr0ub4dor&3"})
    eid = store.record_note("logged in as carol with Tr0ub4dor&3", check_id="C2.1")
    assert store.get(eid).data["text"].count("[REDACTED:secret#") == 2
    assert store.path == ctx.run_dir / "evidence.sqlite"
    store.close()


# -- screenshots -------------------------------------------------------------------


@pytest.mark.browser
def test_screenshot_masks_secrets(store):
    from playwright.async_api import async_playwright

    page_html = f"""<html><body>
      <h1>My account</h1>
      <p id="mail">Signed in as {USER_EMAIL}</p>
      <p id="plain">Welcome back</p>
      <input id="pw" type="password" value="{PASSWORD}">
      <input id="tok" value="{JWT}">
    </body></html>"""

    async def go():
        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            page = await browser.new_page()
            await page.set_content(page_html)
            eid = await store.record_screenshot(page, check_id="C3.1", label="account page")
            leftover = await page.evaluate("document.querySelectorAll('[data-seccheck-i],[data-seccheck-mask]').length")
            await browser.close()
            return eid, leftover

    eid, leftover = run(go())
    rec = store.get(eid)
    assert leftover == 0  # the page is left as it was
    assert rec.kind == "screenshot" and rec.file and rec.file.read_bytes().startswith(b"\x89PNG")
    # the email paragraph, the token input and the password input (its value is a known secret); not "Welcome back"
    assert rec.data["masked_elements"] == 3


# -- against the running lab ---------------------------------------------------------


def _lab_env() -> dict[str, str]:
    from seccheck.lab import setup as lab

    try:
        if not all(s.up for s in run(lab.status())):
            return {}
    except Exception:  # noqa: BLE001
        return {}
    return lab.load_env_file(Path(__file__).resolve().parents[1] / "lab" / ".env.lab")


@pytest.mark.lab
def test_juice_shop_login_evidence_has_no_secrets(tmp_path):
    from seccheck.lab import setup as lab

    env = _lab_env()
    if not env:
        pytest.skip("lab not running or no lab/.env.lab (seccheck lab up)")
    user, pw = env["SC_JS_USER1"], env["SC_JS_PASS1"]
    store = EvidenceStore(tmp_path / "evidence.sqlite", "lab", Redactor([user, pw]))

    async def go():
        async with httpx.AsyncClient(base_url=lab.JUICE_URL) as c:
            r = await c.post("/rest/user/login", json={"email": user, "password": pw})
            token = r.json()["authentication"]["token"]
            c.cookies.set("token", token)
            me = await c.get("/rest/user/whoami", headers={"Authorization": f"Bearer {token}"})
            return token, store.record_http(r, check_id="C2.1"), store.record_http(me, check_id="C2.1")

    token, *_ = run(go())
    store.close()
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("evidence.sqlite*"))
    for s in (user, pw, token):
        assert s.encode() not in raw
    assert verify_evidence(tmp_path / "evidence.sqlite", [user, pw, token]) == []


def test_cli_verify(tmp_path):
    from typer.testing import CliRunner

    from seccheck.cli import app

    s = EvidenceStore(tmp_path / "evidence.sqlite", "r1", Redactor([PASSWORD]))
    s.record_note(f"pw {PASSWORD}", check_id="C2.1")
    s.close()
    ok = CliRunner().invoke(app, ["evidence", "verify", str(tmp_path)])
    assert ok.exit_code == 0 and "CLEAN" in ok.output
    db = sqlite3.connect(tmp_path / "evidence.sqlite")
    db.execute("INSERT INTO evidence (run_id, ts, kind, data) VALUES ('r1', 'now', 'note', ?)", (json.dumps({"t": USER_EMAIL}),))
    db.commit()
    db.close()
    bad = CliRunner().invoke(app, ["evidence", "verify", str(tmp_path)])
    assert bad.exit_code == 1 and "E2: unredacted email" in bad.output
