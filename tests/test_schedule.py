"""Scheduled runs and PDF reports (B18)."""

from __future__ import annotations

import subprocess
import sys

import pytest
from typer.testing import CliRunner

from seccheck.checks.base import CheckModule, FindingDraft
from seccheck.models.findings import Severity
from seccheck.orchestrator.schedule import AlreadyRunningError, last_scheduled, one_at_a_time, setup_command
from seccheck.report import write_report
from tests.test_report import make_run, site_map


class Switch(CheckModule):
    """Finds what the test tells it to; "blocked" means it could not judge."""

    check_ids = ("C7.1",)
    titles: tuple[str, ...] = ()
    blocked = False

    async def run(self, check_id, rc):
        if self.blocked:
            rc.partial(check_id, "blocked")
            return []
        return [FindingDraft(title=t, severity=Severity.LOW, description="d", business_impact="b", recommendation="r",
                             url="http://127.0.0.1:3000/") for t in self.titles]  # fmt: skip


@pytest.fixture
def job(tmp_path, monkeypatch):
    """Runs `seccheck scheduled` once and returns (exit code, output, changes.md of the newest run)."""
    from seccheck.checks import base
    from seccheck.cli import app

    module, ids = Switch(), iter(range(1, 99))
    monkeypatch.setattr(base, "installed_modules", lambda: [module])
    monkeypatch.setattr("seccheck.safety.context.new_run_id", lambda: f"20270101-0000{next(ids):02}-aaaaaa")
    scope_file, runs = tmp_path / "scope.yaml", tmp_path / "runs"
    sm = site_map("http://127.0.0.1:3000").save(tmp_path / "sitemap.json")

    def go(*titles, blocked=False, extra="", staging=True):
        module.titles, module.blocked = titles, blocked
        scope_file.write_text(
            f"target: http://127.0.0.1:3000\nenvironment: {'staging' if staging else 'production'}\n"
            "authorization: {owner: T, reference: t.pdf, valid_until: 2099-01-01}\n"
            f"allowed_hosts: [127.0.0.1]\non_doubtful: skip\nconfig_review: skip\n{extra}", encoding="utf-8")  # fmt: skip
        r = CliRunner().invoke(app, ["scheduled", str(scope_file), "--sitemap", str(sm), "--runs-dir", str(runs)])
        done = sorted(runs.glob("*/changes.md")) if runs.exists() else []
        return r.exit_code, r.output, done[-1].read_text(encoding="utf-8") if done else ""

    go.runs = runs
    return go


def test_new_still_there_and_gone(job):
    code, out, text = job("Alpha", "Beta")
    assert code == 3 and "2 new" in out and "first scheduled run" in text
    code, out, text = job("Alpha", "Beta")
    assert code == 0 and "0 new, 0 gone, 2 still there" in out
    code, out, text = job("Alpha", "Gamma")
    assert code == 3 and "1 new, 1 gone, 1 still there" in out
    assert "## New (1)" in text and "Gamma" in text and "## Gone (1)" in text


def test_not_judged_is_carried_until_it_can_be(job):
    job("Alpha")
    code, out, text = job(blocked=True)
    assert code == 0 and "0 gone" in out and "1 not judged" in out and "Could not be judged" in text
    code, out, _ = job("Alpha")  # not "new": it was never shown to be gone
    assert code == 0 and "0 new, 0 gone, 1 still there" in out


def test_other_sites_and_ordinary_runs_are_not_compared(job):
    job("Alpha")
    first = last_scheduled(job.runs, "http://127.0.0.1:3000", before="9")
    assert first is not None and last_scheduled(job.runs, "http://other.test", before="9") is None
    (first.run_dir / "changes.json").unlink()
    assert last_scheduled(job.runs, "http://127.0.0.1:3000", before="9") is None


def test_site_text_cannot_format_the_summary(job):
    _, _, text = job("Bad [link](http://evil.test)\n# Heading")
    assert "[link]" not in text and "\n# Heading" not in text


def test_refuses_purchases_expired_permission_and_overlap(job):
    buy = ("production_purchases: {enabled: true, approved_by: T, approval_reference: t.pdf, payment_source: gift_card,\n"
           "  window: {start: 2098-01-01T00:00, end: 2098-01-02T00:00}, max_per_order: 1, max_total_spend: 1, max_orders: 1,\n"
           "  currency: EUR, order_note: test, allowed_checks: [C4.1]}\n")  # fmt: skip
    code, out, _ = job(extra=buy, staging=False)
    assert code == 1 and "purchases" in out
    with one_at_a_time(job.runs, "http://127.0.0.1:3000"):
        code, out, _ = job("Alpha")
        assert code == 1 and "still going" in out
        with one_at_a_time(job.runs, "http://other.test"):
            pass
        with pytest.raises(AlreadyRunningError), one_at_a_time(job.runs, "http://127.0.0.1:3000/"):
            pass
    assert not list(job.runs.glob("*/results.json"))
    assert job("Alpha")[0] == 3  # the lock is free again


def test_setup_commands(tmp_path):
    args = ["-m", "seccheck.cli", "scheduled", "C:\\My Files\\it's.yaml"]
    win = setup_command("C:\\py.exe", args, tmp_path, "https://shop.test", at="03:05", weekly="Monday", windows=True)
    assert "-Weekly -DaysOfWeek Monday -At 03:05" in win and '"C:\\My Files\\it\'\'s.yaml"' in win and "\n" not in win
    cron = setup_command("/py", ["scheduled", "/a b/100%.yaml"], tmp_path, "https://shop.test", at="03:05", weekly="Sunday",
                         windows=False)  # fmt: skip
    assert cron.startswith("5 3 * * 0 cd ") and "'/a b/100\\%.yaml'" in cron


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell")
def test_windows_command_parses(tmp_path):
    """PowerShell reads the command as one statement. It is only parsed here, never run."""
    cmd = setup_command(sys.executable, ["scheduled", "C:\\a b\\it's $x.yaml"], tmp_path, "https://shop.test", at="03:00",
                        weekly=None, windows=True)  # fmt: skip
    (tmp_path / "c.txt").write_text(cmd, encoding="utf-8")
    script = ("$e=$null; $a=[Management.Automation.Language.Parser]::ParseInput((Get-Content -Raw c.txt),[ref]$null,[ref]$e);"
              " \"$($e.Count) $($a.EndBlock.Statements.Count)\"")  # fmt: skip
    r = subprocess.run(["powershell", "-NoProfile", "-Command", script], cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.stdout.split() == ["0", "1"], r.stdout + r.stderr


def test_schedule_only_prints(tmp_path):
    from seccheck.cli import app

    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text("target: http://127.0.0.1:3000\nenvironment: staging\nallowed_hosts: [127.0.0.1]\n"
                          "authorization: {owner: T, reference: t.pdf, valid_until: 2099-01-01}\n", encoding="utf-8")  # fmt: skip
    r = CliRunner().invoke(app, ["schedule", str(scope_file), "--at", "04:30"])
    assert r.exit_code == 0 and "Nothing was set up" in r.output and "seccheck.cli" in r.output
    assert CliRunner().invoke(app, ["schedule", str(scope_file), "--at", "25:00"]).exit_code == 2


# -- PDF ---------------------------------------------------------------------------------------


def test_pdf_report(ctx_factory):
    run_dir, _ = make_run(ctx_factory)
    _, paths = write_report(run_dir, formats=("pdf",))
    assert [p.name for p in paths] == ["report.pdf"] and paths[0].read_bytes().startswith(b"%PDF-")
    assert not (run_dir / "report.html").exists()


def test_pdf_without_chromium_keeps_the_other_formats(ctx_factory, monkeypatch, tmp_path):
    from seccheck.report import PdfError

    run_dir, _ = make_run(ctx_factory)
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path / "none"))
    with pytest.raises(PdfError, match="playwright install chromium"):
        write_report(run_dir, formats=("html", "pdf"))
    assert (run_dir / "report.html").exists()
