"""Reporter (A6): Markdown and JSON reports from a finished run (B9)."""

from __future__ import annotations

from pathlib import Path

from seccheck.evidence.redact import Redactor
from seccheck.report.build import Report, ReportError, build_report
from seccheck.report.markdown import render_markdown

FORMATS = ("md", "json")


def write_report(
    run_dir: str | Path,
    *,
    out_dir: str | Path | None = None,
    formats: tuple[str, ...] = FORMATS,
    redactor: Redactor | None = None,
) -> tuple[Report, list[Path]]:
    """Build the report for ``run_dir`` and write ``report.md`` / ``report.json`` (into the run folder by default)."""
    if unknown := set(formats) - set(FORMATS):
        raise ValueError(f"unknown report formats: {sorted(unknown)}")
    report = build_report(run_dir, redactor=redactor)
    out = Path(out_dir) if out_dir else Path(run_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if "md" in formats:
        p = out / "report.md"
        p.write_text(render_markdown(report), encoding="utf-8")
        written.append(p)
    if "json" in formats:
        written.append(report.save(out / "report.json"))
    return report, written


__all__ = ["FORMATS", "Report", "ReportError", "build_report", "render_markdown", "write_report"]
