"""Reporter (A6): HTML, Markdown, JSON (B9, B16) and PDF (B18) reports from a finished run."""

from __future__ import annotations

from pathlib import Path

from seccheck.evidence.redact import Redactor
from seccheck.report.build import Report, ReportError, build_report, evidence_bodies
from seccheck.report.html import render_html
from seccheck.report.markdown import render_markdown
from seccheck.report.pdf import PdfError, write_pdf

FORMATS = ("html", "md", "json")  # written after every run
ALL_FORMATS = (*FORMATS, "pdf")  # pdf only on request: it needs Chromium


def write_report(
    run_dir: str | Path,
    *,
    out_dir: str | Path | None = None,
    formats: tuple[str, ...] = FORMATS,
    redactor: Redactor | None = None,
) -> tuple[Report, list[Path]]:
    """Build the report for ``run_dir`` and write ``report.html`` / ``report.md`` / ``report.json`` (into the run folder by default)."""
    if unknown := set(formats) - set(ALL_FORMATS):
        raise ValueError(f"unknown report formats: {sorted(unknown)}")
    report = build_report(run_dir, redactor=redactor)
    out = Path(out_dir) if out_dir else Path(run_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if "html" in formats:
        ids = [e.id for f in [*report.findings, *report.not_reproduced] for e in f.evidence]
        p = out / "report.html"
        p.write_text(render_html(report, evidence_bodies(run_dir, ids, redactor or Redactor())), encoding="utf-8")
        written.append(p)
    if "md" in formats:
        p = out / "report.md"
        p.write_text(render_markdown(report), encoding="utf-8")
        written.append(p)
    if "json" in formats:
        written.append(report.save(out / "report.json"))
    if "pdf" in formats:  # last, so the others are there even if Chromium isn't
        written.append(write_pdf(render_html(report), out / "report.pdf"))
    return report, written


__all__ = ["ALL_FORMATS", "FORMATS", "PdfError", "Report", "ReportError", "build_report", "render_html", "render_markdown", "write_report"]
