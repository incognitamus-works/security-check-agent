"""A finished run's report for the browser: the saved report.html, or the same report made now; and the PDF."""

from __future__ import annotations

import threading
from pathlib import Path

from seccheck.evidence.redact import Redactor
from seccheck.report import PdfError, ReportError, build_report, render_html, write_report
from seccheck.report.build import evidence_bodies

HTML, PDF = "report.html", "report.pdf"
_pdf_lock = threading.Lock()  # Chromium is heavy, and two clicks must not write the same file at once


def report_html(folder: Path, redactor: Redactor) -> str:
    """The saved report if there is one: it was scrubbed with the credentials of its run. Making one writes nothing."""
    try:
        return (folder / HTML).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        report = build_report(folder, redactor=redactor)
        ids = [e.id for f in [*report.findings, *report.not_reproduced] for e in f.evidence]
        return render_html(report, evidence_bodies(folder, ids, redactor))


def make_pdf(folder: Path, redactor: Redactor) -> None:
    """Write report.pdf into the run folder, unless it is there and newer than the results."""
    with _pdf_lock:
        pdf = folder / PDF
        if pdf.is_file() and pdf.stat().st_size and pdf.stat().st_mtime_ns >= (folder / "results.json").stat().st_mtime_ns:
            return
        write_report(folder, formats=("pdf",), redactor=redactor)


__all__ = ["HTML", "PDF", "PdfError", "ReportError", "make_pdf", "report_html"]
