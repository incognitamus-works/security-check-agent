"""C5.6 file upload, C5.8 email injection, C5.9 CSV/formula injection (B14), against mock sites.

Each check is run against a weak site (must find it) and a hardened one (must stay quiet), with
safety assertions: writes go through the gate, the upload carries no runnable code, injected mail
only ever goes to our own test addresses, and the CSV formula is inert arithmetic. No lab target
sends mail or exports, so these are mock-only, as noted in PLAN.md.
"""

from __future__ import annotations

import re
from types import SimpleNamespace

import httpx
import pytest

from seccheck.checks.applicability import Feature
from seccheck.checks.base import NotApplicableError
from seccheck.checks.input_abuse import InputAbuseModule
from seccheck.recon.sitemap import Endpoint, Form, FormField, Page, SiteMap
from seccheck.safety import ApprovalAnswer, CallbackApprover, HarmGate, NoApprover
from seccheck.safety.net import make_http_client
from tests.conftest import make_scope
from tests.test_orchestrator import run, site_map

APPROVE = CallbackApprover(lambda r: ApprovalAnswer(True, "tester"))
INBOX = {"api_url": "http://inbox.test", "domain": "lab.test"}


def drive(ctx_factory, site, sm, check, *, approver=APPROVE, scope_kw=None, scratch=None):
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return site(request)

    async def go():
        ctx = ctx_factory(make_scope(**(scope_kw or {})))
        async with make_http_client(ctx, inner=httpx.MockTransport(wrapped)) as client:
            rc = SimpleNamespace(scope=ctx.scope, env={}, sitemap=sm, http=client, gate=HarmGate(ctx, approver),
                                 evidence=SimpleNamespace(record_http=lambda *a, **k: "ev",
                                                          record_note=lambda *a, **k: "evn"),
                                 scratch=dict(scratch or {}), notes={},
                                 note=lambda cid, t: rc.notes.setdefault(cid, []).append(t),
                                 partial=lambda cid, t: rc.notes.setdefault(cid, []).append(t))  # fmt: skip
            return await InputAbuseModule().run(check, rc), ctx, rc, seen

    return run(go())


# -- C5.6 file upload -------------------------------------------------------------------------


def upload_site(*, mode: str):
    """mode: 'served' (stored and served active), 'accept' (stored, no URL back), 'reject'."""
    store: dict[str, tuple[str, str]] = {}  # name -> (content_type, marker)

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/upload" and request.method == "POST":
            text = request.content.decode("latin1", "replace")
            name = (re.search(r'filename="([^"]+)"', text) or [None, ""])[1]
            part_ct = (re.search(r"Content-Type:\s*([^\r\n]+)", text) or [None, "application/octet-stream"])[1].strip()
            marker = (re.search(r"sc[0-9a-f]{10}", text) or [""])[0]
            if mode == "reject":
                return httpx.Response(400, json={"error": "type not allowed"})
            store[name] = (part_ct, marker)
            body = {"status": "ok"}
            if mode == "served":
                body["url"] = f"/files/{name}"
            return httpx.Response(200, json=body)
        if path.startswith("/files/"):
            name = path.rsplit("/", 1)[-1]
            if name not in store:
                return httpx.Response(404)
            ct, marker = store[name]
            return httpx.Response(200, text=f"<!--{marker}-->{marker}", headers={"content-type": ct})
        return httpx.Response(404)

    return handle


def upload_map() -> SiteMap:
    sm = site_map("https://shop.test", Feature.FILE_UPLOAD)
    sm.forms.append(Form(page="https://shop.test/up", action="https://shop.test/upload", method="POST",
                         enctype="multipart/form-data", fields=[FormField(name="uploaded", type="file")],
                         kinds=["upload"]))  # fmt: skip
    return sm


def test_c5_6_flags_served_active_upload(ctx_factory):
    out, _, _, _ = drive(ctx_factory, upload_site(mode="served"), upload_map(), "C5.6")
    assert len(out) == 1 and "served as active content" in out[0].title
    assert out[0].severity.value == "high" and {"file_upload", "xss"} <= set(out[0].tags)


def test_c5_6_sends_the_button_and_reads_a_plain_text_path(ctx_factory):
    """DVWA-style: ignores an upload without its button, and answers "../files/x.html uploaded!" in plain text."""
    store: dict[str, str] = {}

    def site(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/up":
            return httpx.Response(200, text="""<form action="/upload" method="post"><input type="hidden" name="MAX"
                value="9"><input type="file" name="uploaded"><input type="submit" name="Upload" value="Upload"></form>""")
        if request.url.path == "/upload":
            text = request.content.decode("latin1")
            if 'name="Upload"' not in text or 'name="MAX"' not in text:
                return httpx.Response(200, text="nothing sent")
            name = re.search(r'filename="([^"]+)"', text)[1]
            store["/files/" + name] = re.search(r"sc[0-9a-f]{10}", text)[0]
            return httpx.Response(200, text=f"<pre>../files/{name} uploaded!</pre>")
        found = store.get(request.url.path)
        return httpx.Response(200, text=found, headers={"content-type": "text/html"}) if found else httpx.Response(404)

    out, _, _, _ = drive(ctx_factory, site, upload_map(), "C5.6")
    assert len(out) == 1 and "served as active content" in out[0].title


def test_c5_6_flags_accepted_dangerous_type(ctx_factory):
    out, _, rc, _ = drive(ctx_factory, upload_site(mode="accept"), upload_map(), "C5.6")
    assert len(out) == 1 and "accepts script-capable file types" in out[0].title
    assert out[0].severity.value == "medium"


def test_c5_6_quiet_when_rejected(ctx_factory):
    out, _, rc, _ = drive(ctx_factory, upload_site(mode="reject"), upload_map(), "C5.6")
    assert out == [] and "rejected" in rc.notes["C5.6"][0]


def test_c5_6_skipped_without_approval(ctx_factory):
    out, _, _, seen = drive(ctx_factory, upload_site(mode="served"), upload_map(), "C5.6", approver=NoApprover())
    assert out == [] and not any(r.url.path == "/upload" for r in seen)


def test_c5_6_uploads_no_runnable_code(ctx_factory):
    _, _, _, seen = drive(ctx_factory, upload_site(mode="served"), upload_map(), "C5.6")
    bodies = [r.content.decode("latin1", "replace") for r in seen if r.url.path == "/upload"]
    assert bodies and not any(p in b for b in bodies for p in ("<?php echo", "system(", "eval(", "<script"))


def test_c5_6_not_applicable_without_upload_form(ctx_factory):
    with pytest.raises(NotApplicableError, match="upload"):
        drive(ctx_factory, upload_site(mode="served"), site_map("https://shop.test", Feature.API), "C5.6")


# -- C5.8 email injection ---------------------------------------------------------------------


def _msg(mid, to, body):
    return {"id": mid, "to": [to.lower()], "body": body}


def make_inbox(mailbox):
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path

        def shaped(m):
            return {"ID": m["id"], "From": {"Address": "shop@lab.test"},
                    "To": [{"Address": a} for a in m["to"]], "Subject": "S", "Created": "2026-12-22T10:00:00Z"}  # fmt: skip

        if path == "/api/v1/search":
            q = request.url.params["query"].removeprefix("to:").lower()
            return httpx.Response(200, json={"messages": [shaped(m) for m in mailbox if q in m["to"]]})
        if path == "/api/v1/messages":
            return httpx.Response(200, json={"messages": [shaped(m) for m in mailbox]})
        if path.startswith("/api/v1/message/"):
            mid = path.rsplit("/", 1)[-1]
            m = next((x for x in mailbox if x["id"] == mid), None)
            return httpx.Response(200, json={"Text": m["body"] if m else ""})
        if request.method == "DELETE":
            mailbox.clear()
            return httpx.Response(200)
        return httpx.Response(404)

    from seccheck.lab.inbox import TestInbox

    return TestInbox(api_url="http://inbox.test", transport=httpx.MockTransport(handle))


def mail_site(mailbox, *, header_injection: bool, passthrough: bool):
    n = [0]

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/contact" and request.method == "POST":
            form = dict(httpx.QueryParams(request.content.decode()))
            recipients = [form.get("to", "")]
            subject = form.get("subject", "")
            if header_injection and "\nbcc:" in subject.lower():
                recipients.append(subject.lower().split("\nbcc:", 1)[1].strip())
            body = form.get("message", "")
            if not passthrough:
                body = re.sub(r"https?://\S+", "[link removed]", body)
            for r in recipients:
                if r:
                    n[0] += 1
                    mailbox.append(_msg(str(n[0]), r, body))
            return httpx.Response(200, json={"status": "sent"})
        return httpx.Response(404)

    return handle


def contact_map() -> SiteMap:
    sm = site_map("https://shop.test", Feature.OUTGOING_MESSAGES)
    sm.forms.append(Form(page="https://shop.test/contact", action="https://shop.test/contact", method="POST",
                         fields=[FormField(name="to", type="email"), FormField(name="subject", type="text"),
                                 FormField(name="message", type="textarea")], kinds=["contact", "free_text"]))  # fmt: skip
    return sm


def test_c5_8_flags_header_injection(ctx_factory):
    mailbox: list = []
    site = mail_site(mailbox, header_injection=True, passthrough=True)
    out, _, _, _ = drive(ctx_factory, site, contact_map(), "C5.8",
                         scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    titles = [d.title for d in out]
    assert any("header injection" in t for t in titles), titles
    assert any("header_injection" in d.tags for d in out)


def test_c5_8_flags_content_injection_only(ctx_factory):
    mailbox: list = []
    site = mail_site(mailbox, header_injection=False, passthrough=True)
    out, _, _, _ = drive(ctx_factory, site, contact_map(), "C5.8",
                         scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    assert [d.title for d in out] == ["Outgoing email carries attacker-controlled content unfiltered"]


def test_c5_8_quiet_when_hardened(ctx_factory):
    mailbox: list = []
    site = mail_site(mailbox, header_injection=False, passthrough=False)
    out, _, rc, _ = drive(ctx_factory, site, contact_map(), "C5.8",
                          scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    assert out == [] and "C5.8" in rc.notes


def test_c5_8_mail_only_to_our_own_addresses(ctx_factory):
    mailbox: list = []
    site = mail_site(mailbox, header_injection=True, passthrough=True)
    drive(ctx_factory, site, contact_map(), "C5.8",
          scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    recipients = [a for m in mailbox for a in m["to"]]
    assert recipients and all(a.endswith("@lab.test") and a.startswith("sc-") for a in recipients), recipients


def test_c5_8_skipped_without_approval(ctx_factory):
    mailbox: list = []
    site = mail_site(mailbox, header_injection=True, passthrough=True)
    out, _, _, seen = drive(ctx_factory, site, contact_map(), "C5.8", approver=NoApprover(),
                            scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    assert out == [] and mailbox == [] and not any(r.url.path == "/contact" for r in seen)


def test_c5_8_not_applicable_without_inbox(ctx_factory):
    with pytest.raises(NotApplicableError, match="test_inbox"):
        drive(ctx_factory, mail_site([], header_injection=True, passthrough=True), contact_map(), "C5.8")


# -- C5.9 CSV / formula injection -------------------------------------------------------------


def export_site(*, escape: bool):
    stored = {"name": ""}

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/profile" and request.method == "POST":
            stored["name"] = dict(httpx.QueryParams(request.content.decode())).get("name", "")
            return httpx.Response(200, json={"status": "saved"})
        if request.url.path == "/export.csv":
            value = stored["name"]
            if escape and value[:1] in ("=", "+", "-", "@"):
                value = "'" + value
            return httpx.Response(200, text=f"field,value\nname,{value}\n",
                                  headers={"content-type": "text/csv"})  # fmt: skip
        return httpx.Response(404)

    return handle


def export_map() -> SiteMap:
    sm = site_map("https://shop.test", Feature.EXPORTS)
    sm.forms.append(Form(page="https://shop.test/p", action="https://shop.test/profile", method="POST",
                         fields=[FormField(name="name", type="text")]))  # fmt: skip
    sm.endpoints.append(Endpoint(method="GET", path="/export.csv", host="shop.test", api=True))
    return sm


def test_c5_9_flags_unescaped_formula(ctx_factory):
    out, _, _, _ = drive(ctx_factory, export_site(escape=False), export_map(), "C5.9")
    assert len(out) == 1 and "CSV/formula injection" in out[0].title
    assert {"csv_injection", "formula_injection"} <= set(out[0].tags)


def test_c5_9_quiet_when_escaped(ctx_factory):
    out, _, rc, _ = drive(ctx_factory, export_site(escape=True), export_map(), "C5.9")
    assert out == [] and "neutralised" in rc.notes["C5.9"][0]


def test_c5_9_payload_is_inert_arithmetic(ctx_factory):
    _, _, _, seen = drive(ctx_factory, export_site(escape=False), export_map(), "C5.9")
    posted = [dict(httpx.QueryParams(r.content.decode())).get("name", "")
              for r in seen if r.url.path == "/profile"]  # fmt: skip
    assert posted and all(v.startswith("=") for v in posted)
    assert not any(w in v.lower() for v in posted for w in ("hyperlink", "http", "exec", "system"))


def test_c5_9_not_applicable_without_export(ctx_factory):
    sm = site_map("https://shop.test", Feature.FORMS)
    sm.forms.append(Form(page="https://shop.test/p", action="https://shop.test/profile", method="POST",
                         fields=[FormField(name="name", type="text")]))  # fmt: skip
    with pytest.raises(NotApplicableError, match="export"):
        drive(ctx_factory, export_site(escape=False), sm, "C5.9")


# -- safety -----------------------------------------------------------------------------------


def test_all_writes_go_through_the_gate(ctx_factory):
    _, ctx, _, seen = drive(ctx_factory, upload_site(mode="served"), upload_map(), "C5.6")
    gated = [e for e in ctx.audit.events(ctx.run_id, kind="gate") if e.get("check_id") == "C5.6"]
    assert any(r.method == "POST" for r in seen) and gated


# -- C6.5 email / SMS bombing -----------------------------------------------------------------


def bombing_site(mailbox, *, throttle_after=None):
    """POST /contact sends to the given recipient; starts returning 429 after ``throttle_after`` sends."""
    n = [0]

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/contact" and request.method == "POST":
            if throttle_after is not None and n[0] >= throttle_after:
                return httpx.Response(429, text="slow down")
            form = dict(httpx.QueryParams(request.content.decode()))
            to = form.get("to", "")
            if to:
                n[0] += 1
                mailbox.append(_msg(str(n[0]), to, form.get("message", "")))
            return httpx.Response(200, json={"status": "sent"})
        return httpx.Response(404)

    return handle


def test_c6_5_flags_missing_send_rate_limit(ctx_factory):
    mailbox: list = []
    out, _, _, seen = drive(ctx_factory, bombing_site(mailbox), contact_map(), "C6.5",
                            scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    assert len(out) == 1 and out[0].title.startswith("No rate limit on an outgoing-message feature")
    assert "email_bombing" in out[0].tags and out[0].severity.value == "medium"
    posts = [r for r in seen if r.url.path == "/contact"]
    assert len(posts) == 3, "staging sends SEND_PROBES_STAGING times"
    recipients = [a for m in mailbox for a in m["to"]]
    assert recipients and all(a.endswith("@lab.test") and a.startswith("sc-") for a in recipients), recipients


def test_c6_5_quiet_when_throttled(ctx_factory):
    mailbox: list = []
    out, _, rc, _ = drive(ctx_factory, bombing_site(mailbox, throttle_after=1), contact_map(), "C6.5",
                          scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    assert out == [] and "C6.5" in rc.notes


def test_c6_5_production_caps_sends_at_two(ctx_factory):
    mailbox: list = []
    _, _, _, seen = drive(ctx_factory, bombing_site(mailbox), contact_map(), "C6.5",
                          scope_kw={"test_inbox": INBOX, "environment": "production"},
                          scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    assert len([r for r in seen if r.url.path == "/contact"]) == 2


def test_c6_5_not_applicable_without_inbox(ctx_factory):
    with pytest.raises(NotApplicableError, match="test_inbox"):
        drive(ctx_factory, bombing_site([]), contact_map(), "C6.5")


def test_c6_5_skipped_without_approval(ctx_factory):
    mailbox: list = []
    out, _, _, seen = drive(ctx_factory, bombing_site(mailbox), contact_map(), "C6.5", approver=NoApprover(),
                            scope_kw={"test_inbox": INBOX}, scratch={"inbox": make_inbox(mailbox)})  # fmt: skip
    assert out == [] and mailbox == [] and not any(r.url.path == "/contact" for r in seen)


# -- C8.7 content abuse -----------------------------------------------------------------------


def content_map() -> SiteMap:
    sm = site_map("https://shop.test", Feature.USER_CONTENT)
    sm.pages.append(Page(url="https://shop.test/product/1", status=200, title="P"))
    sm.forms.append(Form(page="https://shop.test/product/1", action="https://shop.test/review", method="POST",
                         fields=[FormField(name="comment", type="textarea")], kinds=["review"]))  # fmt: skip
    return sm


def review_site(*, moderated: bool):
    store: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/review" and request.method == "POST":
            form = dict(httpx.QueryParams(request.content.decode()))
            store.append(form.get("comment", ""))
            msg = "Thanks, your review is pending moderation" if moderated else "Thanks for your review"
            return httpx.Response(200, text=msg)
        if request.url.path == "/product/1":
            shown = "" if moderated else "".join(store)
            return httpx.Response(200, text=f"<html><body>{shown}</body></html>",
                                  headers={"content-type": "text/html"})  # fmt: skip
        return httpx.Response(404)

    return handle, store


def test_c8_7_flags_unmoderated_content(ctx_factory):
    site, store = review_site(moderated=False)
    out, _, _, seen = drive(ctx_factory, site, content_map(), "C8.7")
    assert len(out) == 1 and out[0].title == "User content is published without moderation or verification"
    assert "content_abuse" in out[0].tags
    assert store and "<script" not in store[0].lower(), "only benign marker text is posted"
    assert sum(1 for r in seen if r.url.path == "/review") == 1, "content is posted once"


def test_c8_7_quiet_when_moderated(ctx_factory):
    site, _ = review_site(moderated=True)
    out, _, rc, _ = drive(ctx_factory, site, content_map(), "C8.7")
    assert out == [] and any("moderation" in n for n in rc.notes.get("C8.7", []))


def test_c8_7_not_applicable_without_content_form(ctx_factory):
    with pytest.raises(NotApplicableError, match="user-content"):
        drive(ctx_factory, review_site(moderated=False)[0], contact_map(), "C8.7")


def test_c8_7_skipped_without_approval(ctx_factory):
    site, store = review_site(moderated=False)
    out, _, _, seen = drive(ctx_factory, site, content_map(), "C8.7", approver=NoApprover())
    assert out == [] and store == [] and not any(r.url.path == "/review" for r in seen)
