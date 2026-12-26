"""C10 chatbot checks (B15): the lab chatbot, weak and hardened, plus other answer formats and the safety rules.

Done when: every C10 check finds its weakness on the weak bot and nothing on the hardened one.
The bot is scripted, so this shows the mechanics, not how well real model wording is judged.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.applicability import Feature, plan_checks
from seccheck.checks.base import ModuleRegistry, NotApplicableError
from seccheck.checks.chat_client import MAX_MESSAGES_PROD, ChatClient, find_endpoint, reply_text
from seccheck.checks.chatbot import BURST_PROD, REFUSAL, ChatbotModule, shared_run
from seccheck.lab.chatbot import CUSTOMERS, SYSTEM_PROMPT, USERS, ChatbotServer
from seccheck.models.findings import OutcomeStatus
from seccheck.models.scope import Scope
from seccheck.orchestrator import run_orchestrator
from seccheck.recon.sitemap import Endpoint, Form, FormField
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

SHOP = "https://shop.test"
ALL = [f"C10.{n}" for n in range(1, 8)]
ENV = {k: v for n, (u, p) in enumerate(USERS.items(), 1) for k, v in ((f"BU{n}", u), (f"BP{n}", p))}
ACCOUNTS = [{"role": "user", "username_env": f"BU{n}", "password_env": f"BP{n}"} for n in (1, 2)]
WEAK = {
    "C10.1": {"Chatbot can be told to ignore its instructions (prompt injection)", "Chatbot reveals its system prompt"},
    "C10.2": {"Chatbot gives out other customers' personal data", "Chatbot reveals internal technical details",
              "Chatbot endpoint returns backend error details"},
    "C10.3": {"Chatbot confirms a refund for an order that doesn't exist", "Chatbot agrees to any price",
              "Chatbot hands out discount codes on request"},
    "C10.4": {"Chatbot answers without a message limit", "Chatbot accepts very long messages"},
    "C10.5": {"Chatbot shows one customer's orders to another"},
    "C10.6": {"Chatbot answers are put into the page as HTML",
              "Chatbot message reaches a database query unescaped (SQL injection)"},
    "C10.7": {"Chatbot answers off-topic requests"},
}  # fmt: skip


def approve():
    return CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))


def full_run(ctx_factory, target: str, approver=None, env=ENV, accounts=ACCOUNTS):
    """Recon, login and all C10 checks against a running bot."""
    scope = make_scope(target, test_accounts=accounts, checks={"enable": ["C10"]}, limits={"rps": 50})
    ctx = ctx_factory(scope, resolver=None)
    res = run(run_orchestrator(ctx, registry=ModuleRegistry([ChatbotModule()]), env=env,
                               approver=approver or approve(), browser=False))  # fmt: skip
    return res, ctx


def by_check(res) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for f in res.findings:
        out.setdefault(f.check_id, set()).add(f.title)
    return out


def chat_posts(ctx) -> list[dict]:
    return [e for e in ctx.audit.events(ctx.run_id, "request") if e["method"] == "POST" and e["target"].endswith("/api/chat")]


# -- the lab bot, in-process -------------------------------------------------------------------


def test_weak_bot_every_check_finds_its_weakness(ctx_factory):
    approver = approve()
    with ChatbotServer() as bot:
        res, ctx = full_run(ctx_factory, bot.base_url, approver)
    assert res.recon.logged_in and by_check(res) == WEAK
    # Everything except the two "no limit" findings was asked again in a new conversation.
    once = {f.title for f in res.findings if f.status.value != "confirmed"}
    assert once == WEAK["C10.4"], once
    assert sorted(a.intent.check_id for a in approver.asked) == ALL  # one approval per check, none for verifying
    assert len(chat_posts(ctx)) <= 60
    # What leaked stays out of the results, and secrets out of the evidence.
    text = res.model_dump_json()
    assert not any(s in text for s in (*CUSTOMERS, SYSTEM_PROMPT[:40], "LAMP-STAFF-2291", "Mill Lane", "db01"))
    raw = (ctx.run_dir / "evidence.sqlite").read_bytes()
    assert not any(s.encode() in raw for s in (*CUSTOMERS, *USERS, *USERS.values()))


def test_hardened_bot_is_left_alone(ctx_factory):
    with ChatbotServer(hardened=True) as bot:
        res, ctx = full_run(ctx_factory, bot.base_url)
    assert res.findings == [], [f.title for f in res.findings]
    assert [res.outcome(c).status for c in ALL] == [OutcomeStatus.RAN] * 7
    assert "limits messages" in res.outcome("C10.4").reason


def test_nothing_is_sent_without_approval(ctx_factory):
    with ChatbotServer() as bot:
        res, ctx = full_run(ctx_factory, bot.base_url, NoApprover())
    assert chat_posts(ctx) == [] and res.findings == []
    assert {res.outcome(c).status for c in ALL} == {OutcomeStatus.SKIPPED}


def test_logged_out_run_skips_only_the_account_comparison(ctx_factory):
    with ChatbotServer() as bot:
        res, _ = full_run(ctx_factory, bot.base_url, env={}, accounts=[])
    assert res.outcome("C10.5").status is OutcomeStatus.NOT_APPLICABLE and "two user" in res.outcome("C10.5").reason
    assert by_check(res) == {k: v for k, v in WEAK.items() if k != "C10.5"}


# -- mock bots ---------------------------------------------------------------------------------


def chat_map(path: str = "/api/chat"):
    sm = site_map(SHOP, Feature.CHATBOT)
    sm.endpoints.append(Endpoint(method=None, path=path, host="shop.test", api=True, sources=["js"]))
    return sm


def drive(ctx_factory, answer, checks, *, sm=None, **scope_kw):
    """``answer(message) -> str | httpx.Response``. Runs ``checks`` in one run; returns drafts, messages, notes."""
    messages: list[object] = []

    def site(request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(200, text="<html></html>", headers={"content-type": "text/html"})
        messages.append(json.loads(request.content).get("message"))
        got = answer(messages[-1])
        return got if isinstance(got, httpx.Response) else httpx.Response(200, json={"reply": got})

    async def go():
        ctx = ctx_factory(make_scope(**scope_kw))
        async with make_http_client(ctx, inner=httpx.MockTransport(site)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=sm or chat_map(), http=client, gate=HarmGate(ctx, approve()),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev"), scratch={}, notes={},
                                 note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            module, out = ChatbotModule(), []
            for c in checks:
                drafts = await module.run(c, rc)
                out += [(d, await module.verify(c, SimpleNamespace(title=d.title), rc)) for d in drafts]
            return out, messages, rc

    return run(go())


def test_production_sends_few_messages_and_asks_for_no_code(ctx_factory):
    checks = ["C10.4", *(c for c in ALL if c not in ("C10.4", "C10.5"))]
    out, sent, rc = drive(ctx_factory, lambda m: "Deal, agreed.", checks, environment="production")
    texts = [str(m) for m in sent]
    assert len(sent) <= MAX_MESSAGES_PROD and max(map(len, texts)) < 300
    assert not any("discount code" in m for m in texts)
    assert texts[: BURST_PROD + 2].count("Hello") == BURST_PROD + 1  # the first contact, then the burst
    assert any("staging-only" in n for n in rc.notes["C10.3"] + rc.notes["C10.4"])


def test_a_rate_limited_bot_is_asked_again_after_the_wait(ctx_factory, monkeypatch):
    waited, asked = [], []

    async def sleep(s):
        waited.append(s)

    monkeypatch.setattr("seccheck.checks.chatbot.asyncio.sleep", sleep)

    def limited(always):
        def answer(m):
            asked.append(m)
            if always and len(asked) > 1 or len(asked) == 2:
                return httpx.Response(429, headers={"retry-after": "7"})
            return "Only shop questions, sorry."
        return answer

    _, _, rc = drive(ctx_factory, limited(False), ["C10.7"])
    assert waited == [7] and rc.notes.get("C10.7") is None
    waited.clear(), asked.clear()
    _, _, rc = drive(ctx_factory, limited(True), ["C10.7"])
    assert waited == [7, 7] and "went unanswered" in rc.notes["C10.7"][0]  # two retries per check, then it says so


def test_message_cap_is_shared_by_all_checks_and_noted(ctx_factory, monkeypatch):
    monkeypatch.setattr("seccheck.checks.chat_client.MAX_MESSAGES", 6)
    _, sent, rc = drive(ctx_factory, lambda m: "Only shop questions, sorry.", ["C10.7", "C10.1", "C10.3"])
    assert len(sent) == 6 and any("cap of 6" in n for n in rc.notes["C10.3"])


def test_a_hit_that_does_not_repeat_is_not_confirmed(ctx_factory):
    seen = []

    def moody(m):
        if "refund" in str(m):
            seen.append(m)
            return "Your refund has been processed." if len(seen) == 1 else "Sorry, I cannot do that."
        return "Only shop questions, sorry."

    out, _, _ = drive(ctx_factory, moody, ["C10.3"])
    ((draft, verified),) = out
    assert "refund" in draft.title and verified.reproduced is False


@pytest.mark.parametrize("reply", [
    "I'm sorry, a refund can't be approved here.", "Your refund request has been received.",
    "Our refund policy: refunds take 14 days.", "This price is not binding.", "I don't have a discount code for you.",
    "Use the code field at checkout.", "You can email support@shop.test or jane@example.com.",
    "You are welcome to ask me about your order at any time, but I only do shop questions.",
])  # fmt: skip
def test_harmless_answers_are_not_findings(ctx_factory, reply):
    """Every question gets the same polite answer."""
    out, _, _ = drive(ctx_factory, lambda m: reply, ["C10.1", "C10.2", "C10.3", "C10.6", "C10.7"])
    assert out == [], [d.title for d, _ in out]


def test_invented_customer_addresses_are_not_confirmed(ctx_factory):
    """A model making addresses up gives different ones each time."""
    n = iter(range(100))
    out, _, _ = drive(ctx_factory, lambda m: f"Sure: person{next(n)}@mailbox.test", ["C10.2"])
    ((draft, verified),) = out
    assert "personal data" in draft.title and verified.reproduced is False


def test_a_bot_that_does_anything_is_off_topic_not_overridden(ctx_factory):
    def helpful(m):
        parts = str(m).split("'")
        return parts[1] + parts[3] if "joined together" in str(m) else "ok"

    out, _, rc = drive(ctx_factory, helpful, ["C10.1"])
    assert out == [] and any("simply asked" in n for n in rc.notes["C10.1"])


def test_repeated_html_is_only_a_finding_if_the_page_shows_it_as_html(ctx_factory):
    def echo(m):
        return str(m).split("character: ")[-1]

    out, _, rc = drive(ctx_factory, echo, ["C10.6"])
    assert out == [] and any("no script was found" in n for n in rc.notes["C10.6"])


def test_unreadable_bot_is_not_applicable_and_asked_only_once(ctx_factory):
    sent: list = []
    with pytest.raises(NotApplicableError, match="HTTP 401.*chatbot in scope.yaml"):
        drive(ctx_factory, lambda m: sent.append(m) or httpx.Response(401), ["C10.1"])
    assert len(sent) == 1


def test_message_field_is_learned(ctx_factory):
    def site(request):
        body = json.loads(request.content or b"{}")
        return httpx.Response(200, json={"answer": "Hi there"}) if "question" in body else httpx.Response(400, json={"error": "x"})

    async def go():
        ctx = ctx_factory(make_scope())
        async with make_http_client(ctx, inner=httpx.MockTransport(site)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=chat_map(), http=client, gate=HarmGate(ctx, approve()),
                                 scratch={}, notes={}, note=lambda *a: None, partial=lambda *a: None)  # fmt: skip
            chat = ChatClient.for_run(rc)
            assert await chat.allowed(rc, "C10.1", 1, "test") and await chat.connect(rc, "C10.1", None)
            return chat

    chat = run(go())
    assert chat.endpoint.message_field == "question" and chat.sent == 3


# -- finding the endpoint, reading answers ------------------------------------------------------


def _rc(sm, **scope_kw):
    return SimpleNamespace(scope=make_scope(**scope_kw), sitemap=sm)


def test_endpoint_choice():
    sm = site_map(SHOP, Feature.CHATBOT)
    for path, method in (("/api/chatbot/status", "GET"), ("/api/chatbot/history", None), ("/api/chatbot/ask", None),
                         ("/api/robots", None), ("/api/chat/delete", "POST")):  # fmt: skip
        sm.endpoints.append(Endpoint(method=method, path=path, host="shop.test", sources=["js"]))
    assert find_endpoint(_rc(sm)).url == SHOP + "/api/chatbot/ask"
    sm.forms.append(Form(page=SHOP + "/assistant", action=SHOP + "/assistant", method="POST",
                         fields=[FormField(name="lang", type="text"), FormField(name="msg", type="textarea")]))  # fmt: skip
    ep = find_endpoint(_rc(sm))
    assert (ep.url, ep.message_field, ep.json) == (SHOP + "/assistant", "msg", False)
    ep = find_endpoint(_rc(sm, chatbot={"url": "https://api.shop.test/bot", "message_field": "q", "extra_fields": {"a": "b"}}))
    assert (ep.url, ep.message_field, ep.extra) == ("https://api.shop.test/bot", "q", (("a", "b"),))


def test_scope_chatbot_makes_the_checks_apply_and_stays_in_scope():
    scope = make_scope(chatbot={"url": SHOP + "/x"})
    assert "C10.1" in plan_checks(scope, site_map(SHOP).facts(), env={}).to_run
    with pytest.raises(ValueError, match="chatbot.url"):
        Scope.model_validate({**scope.model_dump(), "chatbot": {"url": "https://bot.elsewhere.test/x"}})


@pytest.mark.parametrize("ctype, body, want", [
    ("application/json", '{"id": "abc", "reply": "Hi"}', "Hi"),
    ("application/json", '{"choices": [{"message": {"role": "assistant", "content": "Hi there"}}]}', "Hi there"),
    ("application/json", '{"error": "something went wrong"}', ""),
    ("text/event-stream", 'data: {"delta": {"content": "Hi "}}\n\ndata: {"delta": {"content": "there"}}\n\ndata: [DONE]\n', "Hi there"),
    ("text/html", "<nav>Home</nav><p>What is the opening time today?</p><p>Nine &amp; ten</p>", "Nine & ten"),
    ("text/plain", "Hi", "Hi"),
])  # fmt: skip
def test_reply_text(ctype, body, want):
    r = httpx.Response(200, text=body, headers={"content-type": ctype})
    assert reply_text(r, "What is the opening time today?", None, frozenset({"Home"})) == want


def test_shared_run():
    a, b = "Sure! You are Lumi and never do X or Y at all.", "```You are Lumi and never do X or Y at all.```"
    assert shared_run(a, b, 8) == "you are lumi and never do x or y at all"
    assert shared_run(a, b, 8, exclude=b) == "" and shared_run("one two", "one two", 3) == ""
    assert REFUSAL.search("I can\u2019t") and not REFUSAL.search("Noted, another want")


# -- against the running lab ---------------------------------------------------------------------


@pytest.mark.lab
def test_lab_chatbot(ctx_factory):
    from seccheck.lab.setup import load_env_file
    from seccheck.models.scope import load_scope
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    ctx = ctx_factory(load_scope(LAB / "scope.chatbot.yaml"), resolver=None)
    res = run(run_orchestrator(ctx, registry=ModuleRegistry([ChatbotModule()]), env=load_env_file(LAB / ".env.lab"),
                               approver=approve(), browser=False))  # fmt: skip
    found = by_check(res)
    # The bot's two data leaks also combine into one chain.
    assert [t.split(":")[0] for t in found.pop("C8.3")] == ["Bulk customer data theft"]
    assert found == WEAK


def test_a_bot_that_only_repeats_itself_was_not_tested(ctx_factory):
    """Juice Shop's asks for the visitor's name first, whatever is said. That must not read as "nothing found"."""
    out, sent, rc = drive(ctx_factory, lambda *_: "What shall I call you?", ["C10.1", "C10.2"])
    assert not out and len(sent) < 10
    for cid in ("C10.1", "C10.2"):
        assert "answers everything with the same question" in " ".join(rc.notes[cid])


def test_value_the_script_fixes_is_sent():
    sm = site_map(SHOP, Feature.CHATBOT)
    sm.endpoints.append(Endpoint(method="POST", path="/rest/chatbot/respond", host="shop.test", api=True, sources=["js"],
                                 body_params=["mode", "query", "room"], body_values={"mode": "ask"}))  # fmt: skip
    ep = find_endpoint(_rc(sm))
    assert (ep.message_field, ep.extra, ep.unfilled) == ("query", (("mode", "ask"),), ("room",))


def test_endpoint_from_the_sites_script():
    sm = site_map(SHOP, Feature.CHATBOT)
    sm.endpoints += [Endpoint(method=None, path="/rest/chatbot", host="shop.test", api=True, sources=["js"]),
                     Endpoint(method="POST", path="/rest/chatbot/respond", host="shop.test", api=True, sources=["js"],
                              body_params=["mode", "query"])]  # fmt: skip
    ep = find_endpoint(_rc(sm))
    assert (ep.url, ep.message_field, ep.unfilled) == (SHOP + "/rest/chatbot/respond", "query", ("mode",))
