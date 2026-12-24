"""report.pdf (B18): the HTML report printed by headless Chromium, with everything opened up.

The raw evidence is left out: it runs to a hundred pages and more. report.html has it.

The page is the finished, self-contained report.html. Scripts are off, the browser is offline and any request is
refused, so printing contacts nothing, whatever text from the tested site the report quotes.
"""

from __future__ import annotations

from pathlib import Path

_FOOTER = ('<div style="width:100%;font-size:8px;color:#666;padding:0 14mm;text-align:right">'
           '<span class="pageNumber"></span> / <span class="totalPages"></span></div>')  # fmt: skip


class PdfError(Exception):
    """The PDF could not be made. The other report formats don't depend on it."""


def write_pdf(html: str, path: Path) -> Path:
    from playwright.sync_api import Error, sync_playwright

    # Paper has nothing to click: print the folded parts too. Text from the site is escaped, so only our own tags match.
    html = html.replace("<details", "<details open")
    html = html.replace("</main>", "<p>The full requests and answers behind each finding are in report.html.</p></main>")
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                context = browser.new_context(java_script_enabled=False, offline=True, color_scheme="light")
                context.route("**/*", lambda route: route.abort())
                page = context.new_page()
                page.set_content(html)
                page.pdf(path=str(path), format="A4", print_background=True, display_header_footer=True,
                         header_template="<span></span>", footer_template=_FOOTER, tagged=True, outline=True,
                         margin={"top": "14mm", "bottom": "16mm", "left": "14mm", "right": "14mm"})  # fmt: skip
            finally:
                browser.close()
    except Error as e:
        hint = " Run `playwright install chromium` first." if "Executable doesn't exist" in str(e) else ""
        raise PdfError(f"could not write {path.name}: {str(e).splitlines()[0]}.{hint}") from None
    except OSError as e:
        raise PdfError(f"could not write {path.name}: {e}") from None
    return path
