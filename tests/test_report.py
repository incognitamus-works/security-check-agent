"""Basic reporter (B9): Markdown + JSON from a finished run, and the audit log's hash chain.

Done when: a report comes out from B7-B8 (``test_report_from_orchestrator_run``
offline; ``test_juice_shop_report`` against the lab).
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from seccheck.checks.applicability import Feature
from seccheck.checks.base import CheckModule, FindingDraft
from seccheck.evidence.redact import Redactor
from seccheck.models.checks import CATALOG
from seccheck.models.findings import OutcomeStatus, Severity, VerificationStatus
from seccheck.models.run import RunResult
from seccheck.report import ReportError, build_report, render_markdown, write_report
from seccheck.safety import AuditHead, AuditLog, verify_audit_chain
from tests.conftest import make_scope
from tests.test_orchestrator import Simple, orch, run, site_map

HOSTILE = "Server: nginx [click me](https://evil.test/x) ![img](https://evil.test/i.png) <script>alert(1)</script> | x"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


class WithEvidence(CheckModule):
    """C1.1 finding backed by a note and a timing record; C7.1 finding naming site text and a missing evidence id."""

    check_ids = ("C1.1", "C7.1")

    async def run(self, check_id, rc):
        if check_id == "C1.1":
            note = rc.evidence.record_note("found /.git/config: [core] repositoryformatversion = 0", check_id="C1.1",
                                           label="exposed file")  # fmt: skip
            timing = rc.evidence.record_timing([12.0, 15.0, 30.0], check_id="C1.1", label="response times")
            return [FindingDraft(title="Exposed .git folder", severity=Severity.HIGH, url="https://shop.test/.git/config",
                                 description="The git folder is served.", business_impact="Source code can be downloaded.",
                                 recommendation="Block /.git.", reproduction=("GET https://shop.test/.git/config",),
                                 evidence_ids=(note, timing))]  # fmt: skip
        return [FindingDraft(title=HOSTILE, severity=Severity.LOW, description=f"token seen: {JWT}",
                             business_impact="b", recommendation="r", evidence_ids=("E999",))]  # fmt: skip

    async def verify(self, check_id, finding, rc):
        from seccheck.checks.base import VerifyResult

        return VerifyResult(True, note="second request matched")


def make_run(ctx_factory, **scope_kw) -> tuple[Path, RunResult]:
    ctx = ctx_factory(make_scope(**scope_kw))
    flaky = Simple(["C1.2"], finds={"C1.2": [("Old jQuery", Severity.MEDIUM)]}, reproduces=False)
    res = run(orch(ctx, WithEvidence(), flaky).run(site_map("https://shop.test", Feature.LOGIN)))
    ctx.close()
    return ctx.run_dir, res


# -- audit hash chain -------------------------------------------------------------------------


def _log(tmp_path) -> tuple[Path, AuditLog]:
    p = tmp_path / "a.sqlite"
    log = AuditLog(p)
    log.start_run("r1", make_scope())
    for i in range(5):
        log.event("r1", "request", method="GET", target=f"https://shop.test/{i}", status=200, duration_ms=1.5)
    return p, log


def test_chain_intact_and_head(tmp_path):
    p, log = _log(tmp_path)
    head = log.head("r1")
    log.close()
    check = verify_audit_chain(p, "r1", head)
    assert check.ok and check.events == 6 and check.head == head


def test_chain_survives_reopen(tmp_path):
    p, log = _log(tmp_path)
    log.close()
    log = AuditLog(p)
    log.event("r1", "note")
    log.close()
    assert verify_audit_chain(p, "r1").ok


def _tamper(p: Path, *sql: str) -> None:
    db = sqlite3.connect(p)
    db.executescript("DROP TRIGGER events_no_update; DROP TRIGGER events_no_delete;" + ";".join(sql))
    db.close()


@pytest.mark.parametrize("sql", [
    "UPDATE events SET status = 404 WHERE id = 3",
    "DELETE FROM events WHERE id = 3",
    "INSERT INTO events (run_id, ts, kind, hash) VALUES ('r1', 'x', 'forged', 'abc')",
])  # fmt: skip
def test_chain_catches_edits(tmp_path, sql):
    p, log = _log(tmp_path)
    log.close()
    _tamper(p, sql)
    check = verify_audit_chain(p, "r1")
    assert not check.ok and check.problems


def test_chain_catches_truncation_only_with_outside_head(tmp_path):
    p, log = _log(tmp_path)
    head = log.head("r1")
    log.close()
    _tamper(p, f"DELETE FROM events WHERE id = {head.event_id}")
    assert verify_audit_chain(p, "r1").ok  # the rest still chains: this is why a copy of the head is kept
    check = verify_audit_chain(p, "r1", head)
    assert not check.ok and "cut short" in check.problems[0]
    assert not verify_audit_chain(p, "r1", AuditHead(head.event_id - 1, "0" * 64)).ok


def test_pre_b9_log_is_reported_as_unchained(tmp_path):
    p = tmp_path / "old.sqlite"
    db = sqlite3.connect(p)
    db.executescript(
        "CREATE TABLE runs (run_id TEXT PRIMARY KEY, started_at TEXT, target TEXT, environment TEXT,"
        " authorization_ref TEXT, scope_sha256 TEXT);"
        "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, ts TEXT, kind TEXT, tool TEXT,"
        " check_id TEXT, method TEXT, target TEXT, ref_id INTEGER, status INTEGER, duration_ms REAL, bytes INTEGER,"
        " detail TEXT);"
        "INSERT INTO runs VALUES ('r1', 't', 'https://shop.test', 'staging', 'x', 'y');"
        "INSERT INTO events (run_id, ts, kind) VALUES ('r1', 't', 'run_start');"
    )  # fmt: skip
    db.close()
    log = AuditLog(p)  # still writable the old way
    log.event("r1", "note")
    assert log.head("r1") is None
    log.close()
    check = verify_audit_chain(p, "r1")
    assert check.unchained and not check.ok and check.events == 2 and not check.problems


# -- building the report ----------------------------------------------------------------------


def test_report_from_orchestrator_run(ctx_factory):
    run_dir, res = make_run(ctx_factory)
    assert res.audit_head is not None
    rep = build_report(run_dir)

    assert [f.title for f in rep.findings][0] == "Exposed .git folder"  # high before low
    assert [f.severity for f in rep.findings] == [Severity.HIGH, Severity.LOW]
    assert all(f.status is VerificationStatus.CONFIRMED for f in rep.findings)
    assert [f.title for f in rep.not_reproduced] == ["Old jQuery"]
    assert rep.summary.highest is Severity.HIGH
    assert rep.summary.by_severity["high"] == {"confirmed": 1, "unverified": 0}
    assert "2 findings (1 high, 1 low)" in rep.summary.verdict and "false positive" in rep.summary.verdict

    git = rep.findings[0]
    assert git.check_title == CATALOG["C1.1"].title and git.category == "Recon and exposure"
    assert [e.kind for e in git.evidence] == ["note", "timing"]
    assert git.evidence[0].summary.startswith("exposed file: found /.git/config")
    assert "median 15 ms (n=3)" in git.evidence[1].summary
    assert rep.findings[1].evidence[0].kind is None  # E999 doesn't exist: said, not hidden

    rows = [row for cat in rep.coverage for row in cat.checks]
    assert [r.check_id for r in rows] == list(CATALOG)
    c11 = next(r for r in rows if r.check_id == "C1.1")
    assert c11.status is OutcomeStatus.RAN and c11.finding_ids
    assert rep.summary.outcomes["ran"] == len(res.by_status(OutcomeStatus.RAN))

    assert rep.audit.chain_ok and rep.audit.matches_results is True
    assert rep.audit.events > res.audit_head.event_id  # run_end etc. came after results.json


def test_report_redacts_again(ctx_factory):
    run_dir, _ = make_run(ctx_factory)
    rep = build_report(run_dir)
    low = rep.findings[1]
    assert JWT not in low.description and "[REDACTED:" in low.description
    # A scope-aware redactor also scrubs values it knows are secret, wherever they appear.
    rep2 = build_report(run_dir, redactor=Redactor(["Exposed .git"]))
    assert "Exposed .git" not in rep2.model_dump_json()


def test_markdown_neutralises_site_content(ctx_factory):
    run_dir, _ = make_run(ctx_factory)
    md = render_markdown(build_report(run_dir))
    assert not re.search(r"(?<!\\)\]\(https://evil", md)  # every "]" before the URL is escaped: no link or image
    assert "<script>" not in md and "\\<script\\>" in md
    assert "\\[click me\\]" in md
    heading = next(line for line in md.splitlines() if line.startswith("### F") and "nginx" in line)
    assert "\\|" in heading  # a pipe can't open a table cell
    assert "## Did not reproduce" in md and "Old jQuery" in md
    assert "## Check coverage" in md and "### C10 AI chatbot" in md
    assert "Hash chain: intact" in md
    assert JWT not in md


def test_markdown_code_spans_cannot_break_out():
    from seccheck.report.markdown import _code, _t

    assert _code("a`b") == "``` a`b ```" or _code("a`b") == "`` a`b ``"
    assert _code("x") == "`x`"
    assert _t("# title") == "\\# title"
    assert _t("a\nb  c") == "a b c"
    assert _t("Tom & Jerry") == "Tom &amp; Jerry"


def test_report_without_findings(ctx_factory):
    ctx = ctx_factory()
    run(orch(ctx).run(site_map("https://shop.test")))
    ctx.close()
    rep = build_report(ctx.run_dir)
    assert rep.findings == [] and rep.summary.highest is None
    assert rep.summary.verdict.startswith("No findings.")
    md = render_markdown(rep)
    assert "## Findings\n\nNone." in md


def test_tampered_audit_shows_in_report(ctx_factory):
    run_dir, _ = make_run(ctx_factory)
    _tamper(run_dir / "audit.sqlite", "UPDATE events SET target = 'https://elsewhere.test/' WHERE kind = 'check_start'")
    rep = build_report(run_dir)
    assert not rep.audit.chain_ok and rep.audit.problems
    assert "failed its integrity check" in render_markdown(rep)


def test_missing_results(tmp_path):
    with pytest.raises(ReportError, match="no results.json"):
        build_report(tmp_path)
    (tmp_path / "results.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ReportError, match="cannot read"):
        build_report(tmp_path)


def test_write_report_files(ctx_factory, tmp_path):
    run_dir, _ = make_run(ctx_factory)
    rep, paths = write_report(run_dir)
    assert sorted(p.name for p in paths) == ["report.html", "report.json", "report.md"]
    data = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "2" and data["run_id"] == rep.run_id
    assert len(data["findings"]) == 2 and len(data["not_reproduced"]) == 1
    _, only = write_report(run_dir, out_dir=tmp_path / "out", formats=("md",))
    assert [p.name for p in only] == ["report.md"]
    with pytest.raises(ValueError, match="unknown report formats"):
        write_report(run_dir, formats=("docx",))


# -- CLI ----------------------------------------------------------------------------------------


def test_cli_report(ctx_factory):
    from seccheck.cli import app

    run_dir, _ = make_run(ctx_factory)
    ok = CliRunner().invoke(app, ["report", str(run_dir)])
    assert ok.exit_code == 0, ok.output
    assert "report.md" in ok.output and "audit log intact" in ok.output
    assert (run_dir / "report.md").exists() and (run_dir / "report.json").exists()

    bad_fmt = CliRunner().invoke(app, ["report", str(run_dir), "--format", "docx"])
    assert bad_fmt.exit_code == 2

    _tamper(run_dir / "audit.sqlite", "DELETE FROM events WHERE id = 2")
    tampered = CliRunner().invoke(app, ["report", str(run_dir)])
    assert tampered.exit_code == 1 and "FAILED" in tampered.output

    missing = CliRunner().invoke(app, ["report", str(run_dir / "nope")])
    assert missing.exit_code == 1 and "no results.json" in missing.output


def test_cli_run_writes_report(tmp_path, monkeypatch):
    from seccheck.checks import base
    from seccheck.cli import app

    monkeypatch.setattr(base, "installed_modules", lambda: [])
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "target: http://127.0.0.1:3000\nenvironment: staging\n"
        "authorization: {owner: Test, reference: test.pdf, valid_until: 2099-01-01}\n"
        "allowed_hosts: [127.0.0.1]\non_doubtful: skip\nconfig_review: skip\n",
        encoding="utf-8",
    )
    sm_file = site_map("http://127.0.0.1:3000").save(tmp_path / "sitemap.json")
    args = ["run", str(scope_file), "--sitemap", str(sm_file), "--runs-dir", str(tmp_path / "runs")]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    (run_dir,) = (tmp_path / "runs").iterdir()
    assert (run_dir / "report.md").exists() and "audit log intact" in result.output

    CliRunner().invoke(app, [*args, "--no-report"])
    assert sum((d / "report.md").exists() for d in (tmp_path / "runs").iterdir()) == 1


# -- against the running lab ------------------------------------------------------------------


@pytest.mark.lab
def test_juice_shop_report(tmp_path):
    """B9 done-when: a report comes out from a B7-B8 run on Juice Shop (passive modules, no nuclei)."""
    from seccheck.cli import app
    from tests.test_orchestrator import LAB, _lab_up

    if not _lab_up():
        pytest.skip("lab not running (seccheck lab up)")
    result = CliRunner().invoke(app, [
        "run", str(LAB / "scope.juiceshop.yaml"), "--env-file", str(LAB / ".env.lab"), "--no-browser",
        "--no-prompt", "--no-nuclei", "--max-pages", "20", "--runs-dir", str(tmp_path / "runs"),
    ])  # fmt: skip
    assert result.exit_code == 0, result.output
    (run_dir,) = (tmp_path / "runs").iterdir()
    rep = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    assert rep["findings"], "Juice Shop has exposed files and missing headers; the report should list them"
    assert {f["check_id"] for f in rep["findings"]} & {"C1.1", "C7.1"}
    assert rep["audit"]["chain_ok"] is True
    md = (run_dir / "report.md").read_text(encoding="utf-8")
    assert md.startswith("# Security check report:") and "## Check coverage" in md
