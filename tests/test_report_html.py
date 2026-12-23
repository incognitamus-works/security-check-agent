"""report.html and the severity score (B16)."""

from __future__ import annotations

import re
import sqlite3
from html.parser import HTMLParser

import pytest

from seccheck.evidence.redact import Redactor
from seccheck.models.findings import Severity, VerificationStatus
from seccheck.report import build_report, render_html, write_report
from seccheck.report.build import HTML_BODY_CHARS, evidence_bodies
from seccheck.report.score import BANDS, score
from tests.test_report import JWT, make_run
from tests.test_retest import _f

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 20


class Tags(HTMLParser):
    def __init__(self, html: str):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_page_is_self_contained_and_site_text_stays_text(ctx_factory):
    run_dir, _ = make_run(ctx_factory)
    write_report(run_dir)
    html = (run_dir / "report.html").read_text(encoding="utf-8")
    tags = Tags(html).tags
    assert not {t for t, _ in tags} & {"script", "iframe", "form", "link", "object", "embed", "base"}
    assert not [a for _, a in tags for k in a if k.startswith("on")]
    assert all(a["href"].startswith("#") for t, a in tags if t == "a")  # nothing leads out
    assert not [a for t, a in tags if t == "img"]
    csp = next(a["content"] for t, a in tags if a.get("http-equiv") == "Content-Security-Policy")
    assert csp.startswith("default-src 'none'") and "script" not in csp
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html and JWT not in html
    ids = [a["id"] for _, a in tags if "id" in a]
    assert len(ids) == len(set(ids)) and {a["href"][1:] for t, a in tags if t == "a"} <= set(ids)
    for part in ("Exposed .git folder", "Did not reproduce", "Check coverage", "Hash chain: intact", "repositoryformatversion"):
        assert part in html


def _add(run_dir, kind, data, sha=None, label="x"):
    db = sqlite3.connect(run_dir / "evidence.sqlite")
    n = db.execute("INSERT INTO evidence (run_id, ts, kind, label, data, sha256) VALUES ('t0','t',?,?,?,?)",
                   (kind, label, data, sha)).lastrowid  # fmt: skip
    db.commit()
    db.close()
    return f"E{n}"


def test_evidence_bodies(ctx_factory):
    import hashlib
    import json

    run_dir, _ = make_run(ctx_factory)
    msg = {"request": {"method": "GET", "url": "https://shop.test/<b>", "headers": [["X-Key", JWT]]},
           "response": {"status": 200, "reason": "OK", "http_version": "HTTP/1.1", "headers": [],
                        "body": {"text": "A" * (HTML_BODY_CHARS + 5) + "hunter22"}}}  # fmt: skip
    http = _add(run_dir, "http", json.dumps(msg))
    shot, changed = (_add(run_dir, "screenshot", "{}", h) for h in (hashlib.sha256(PNG).hexdigest(), "0" * 64))
    (run_dir / "evidence").mkdir(exist_ok=True)
    for e in (shot, changed):
        (run_dir / "evidence" / f"{e}.png").write_bytes(PNG)
    broken = _add(run_dir, "note", "not json")
    got = evidence_bodies(run_dir, [http, shot, changed, broken, "E999", "Ex"], Redactor(["hunter22"]))
    assert list(got) == [http, shot, changed]
    text = str(got[http].parts)
    assert JWT not in text and "hunter22" not in text and "[cut here: 13 more characters]" in text
    assert got[shot].png == PNG and got[changed].png is None and "changed after the run" in got[changed].problem
    html = render_html(build_report(run_dir), got)
    assert html.count("data:image/png;base64,") == 1 and "https://shop.test/&lt;b&gt;" in html


def test_tampered_audit_is_shown(ctx_factory):
    from tests.test_report import _tamper

    run_dir, _ = make_run(ctx_factory)
    _tamper(run_dir / "audit.sqlite", "UPDATE events SET target = 'https://elsewhere.test/' WHERE kind = 'check_start'")
    assert "failed its integrity check" in render_html(build_report(run_dir))


# -- score ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("sev", list(Severity))
def test_score_never_leaves_its_severity(sev):
    worst = _f("F1", "C5.1", "t").model_copy(update={"severity": sev, "tags": ["sqli"], "chained_from": ["F2"]})
    least = _f("F1", "C8.1", "t", status=VerificationStatus.UNVERIFIED).model_copy(update={"severity": sev, "check_id": "C10.5"})
    low, high = BANDS[sev]
    assert score(worst).value == high and score(least).value == low


def test_score_orders_within_a_severity_and_says_why():
    header, sqli = _f("F1", "C7.1", "t"), _f("F2", "C5.1", "t").model_copy(update={"tags": ["sqli"]})
    assert score(sqli).value > score(header).value
    assert score(sqli).reasons == ["hits control of the site", "needs no account", "confirmed"]
    assert score(header, {"F1"}).value > score(header).value and "attack chain" in score(header, {"F1"}).reasons[-1]


def test_report_is_sorted_by_score(ctx_factory):
    run_dir, _ = make_run(ctx_factory)
    rep = build_report(run_dir)
    values = [f.score.value for f in rep.findings]
    assert values == sorted(values, reverse=True) and all(f.score is None for f in rep.not_reproduced)
    assert re.search(r"\| Score \| 7\.8 of 10 \(", (write_report(run_dir)[1][1]).read_text(encoding="utf-8"))
