"""The console's web server: this machine only, and only for the browser that was given the link.

Any website open in the same browser can send requests to a local server, so being on localhost protects nothing
by itself. Every request is checked before anything else happens:

* The server listens on 127.0.0.1, on a random port. There is no option for another address.
* The ``Host`` header must be exactly ours, which stops DNS rebinding. The console has a name of its own
  (``seccheck.localhost``; browsers send ``*.localhost`` to this machine) because cookies ignore the port: on plain
  127.0.0.1 a tested site in the lab would be sent the console's cookie.
* The link in the terminal holds a key that works once. It is swapped for an HttpOnly, SameSite=Strict cookie that
  every page needs.
* A change needs a POST with our own ``Origin`` and the token from our own page.
* No CORS headers, and a Content-Security-Policy without any script. Only a run's own page may load one, ours.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import Callable
from datetime import date
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from tornado.httpserver import HTTPServer
from tornado.netutil import bind_sockets
from tornado.web import Application, RequestHandler

from seccheck.console import pages, run_pages
from seccheck.console.history import History, Run
from seccheck.console.live import Progress, read_progress
from seccheck.console.reports import PDF, PdfError, ReportError, make_pdf, report_html
from seccheck.console.runs import Options, RunManager, ScopeFiles, scope_digest
from seccheck.models.config_review import QUESTIONS, Answer, ConfigAnswers, ConfigReview, build_review
from seccheck.models.scope import Environment, Scope, scope_problems
from seccheck.runner import StartError, check_registry, previous_run

RUN = r"\d{8}-\d{6}-[0-9a-f]{6}"
HOST = "seccheck.localhost"
CSP = ("default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; "
       "base-uri 'none'")  # fmt: skip
LIVE_CSP = CSP + "; script-src 'self'; connect-src 'self'"
REPORT_PAGE_CSP = CSP + "; frame-src 'self'"
# The report holds text from tested sites. It is escaped; this is the second lock: no scripts, forms, links out or shared origin.
REPORT_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; "
              "frame-ancestors 'self'; sandbox")  # fmt: skip
MAX_BODY = 512 * 1024  # the config review has room for a note per question
JS = (Path(__file__).parent / "live.js").read_text(encoding="utf-8")


def _same(given: str | None, wanted: str) -> bool:
    return secrets.compare_digest((given or "").encode("utf-8", "replace"), wanted.encode())


class Console:
    """The state of one running console. Its secrets live in memory only."""

    def __init__(self, history: History, runs: RunManager, scopes: ScopeFiles):
        self.history = history
        self.runs = runs
        self.scopes = scopes
        self.port = 0
        self.key: str | None = secrets.token_urlsafe(32)  # None once used
        self.session = secrets.token_urlsafe(32)
        self.form_token = secrets.token_urlsafe(32)
        self.closing = asyncio.Event()

    @property
    def host(self) -> str:
        return f"{HOST}:{self.port}"

    @property
    def cookie_name(self) -> str:
        """Cookies ignore the port: with one name for all, opening a second console would sign out the first."""
        return f"seccheck_console_{self.port}"

    @property
    def link(self) -> str:
        return f"http://{self.host}/open?key={self.key}"


class Base(RequestHandler):
    needs_session = True

    def initialize(self, console: Console) -> None:
        self.console = console

    def set_default_headers(self) -> None:
        self.clear_header("Server")
        for name, value in {
            "Content-Security-Policy": CSP,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "same-origin",  # with no-referrer, browsers send "Origin: null" on our own forms
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cache-Control": "no-store",
        }.items():
            self.set_header(name, value)

    def refuse(self, status: int, title: str, text: str) -> None:
        self.set_status(status)
        self.finish(pages.message(title, text))

    def prepare(self) -> None:
        c = self.console
        if self.request.headers.get_list("Host") != [c.host]:
            return self.refuse(403, "Wrong address", "Open the console with the link shown in the terminal.")
        if self.needs_session and not _same(self.get_cookie(c.cookie_name), c.session):
            return self.refuse(403, "Not signed in", "Open the console with the link shown in the terminal. If that link was "
                                                     "used already, close the console and start it again.")  # fmt: skip
        if self.request.method not in ("GET", "HEAD"):
            tokens = self.get_body_arguments("token")
            if self.request.headers.get_list("Origin") != [f"http://{c.host}"] or len(tokens) != 1 \
                    or not _same(tokens[0], c.form_token):  # fmt: skip
                return self.refuse(403, "Request refused", "It did not come from a page of this console. Reload the page and "
                                                           "try again.")  # fmt: skip
        return None

    async def off_loop(self, fn: Callable[..., Any], *args: Any) -> Any:
        """Reading run folders can take a moment; keep the server answering meanwhile."""
        return await asyncio.get_running_loop().run_in_executor(None, partial(fn, *args))

    def write_error(self, status_code: int, **kwargs: Any) -> None:
        known = {404: ("Not found", "There is no such page. The run may have been moved or deleted."),
                 405: ("Not possible", "This page can't be used that way.")}  # fmt: skip
        title, text = known.get(status_code, ("Something went wrong", "The console could not show this page. The terminal has "
                                                                      "the details."))  # fmt: skip
        self.finish(pages.message(title, text))


class NotFound(Base):
    def prepare(self) -> None:
        super().prepare()
        if not self._finished:
            self.send_error(404)


class Open(Base):
    """Swaps the key from the terminal for the cookie."""

    needs_session = False

    def get(self) -> None:
        c = self.console
        keys = self.get_query_arguments("key")
        if c.key is None or len(keys) != 1 or not _same(keys[0], c.key):
            self.refuse(403, "This link doesn't work any more", "A link works once. Close the console and start it again to "
                                                                "get a new one.")  # fmt: skip
            return
        c.key = None
        self.set_cookie(c.cookie_name, c.session, expires_days=None, httponly=True, samesite="Strict", path="/")
        # Move on from a page of our own: after a direct redirect the browser may count the visit as coming from
        # wherever the link was clicked, and hold back the Strict cookie. It also takes the key out of the address bar.
        self.set_header("Refresh", "0; url=/")
        self.finish(pages.page("Opening", '<p><a href="/">Continue to the console</a></p>'))


class Style(Base):
    needs_session = False  # so that refusals are readable; it holds nothing private

    def get(self) -> None:
        self.set_header("Content-Type", "text/css; charset=utf-8")
        self.finish(pages.CSS)


class Dashboard(Base):
    async def get(self) -> None:
        def build() -> str:
            h = self.console.history
            sites, lost = h.sites()
            rows = [(s, h.changes(s, s.last) if s.last else None) for s in sites]
            job = self.console.runs.active
            return pages.dashboard(rows, lost, str(h.runs_dir), date.today(), self.console.form_token, job.run_id if job else "")

        self.finish(await self.off_loop(build))


class SitePage(Base):
    async def get(self, site_id: str) -> None:
        def build() -> str | None:
            h = self.console.history
            site = next((s for s in h.sites()[0] if s.id == site_id), None)  # looked up, never used as a path
            if site is None:
                return None
            return pages.site(site, {r.id: h.changes(site, r) for r in site.runs}, date.today(), self.console.form_token)

        body = await self.off_loop(build)
        if body is None:
            self.send_error(404)
        else:
            self.finish(body)


class Finished(Base):
    """A run with results. ``run_id`` can only match a run id, so it is safe as a folder name."""

    def finished(self, run_id: str) -> Run | None:
        job = self.console.runs.job(run_id)
        if job is not None and not job.done:
            return None  # the results may be there already, but not the last of them
        return next((r for r in self.console.history.runs() if r.id == run_id and r.result is not None), None)


class ReportPage(Finished):
    async def get(self, run_id: str) -> None:
        await self.show(run_id)

    async def show(self, run_id: str, notice: str = "") -> None:
        run = await self.off_loop(self.finished, run_id)
        if run is None:
            self.send_error(404)
            return
        self.set_header("Content-Security-Policy", REPORT_PAGE_CSP)
        self.finish(run_pages.report(run_id, run.target, run.can_retest, self.console.form_token, notice))


class ReportFile(Finished):
    """The report itself, for the frame."""

    async def get(self, run_id: str) -> None:
        def build() -> str | None:
            run = self.finished(run_id)
            return report_html(run.folder, self.console.scopes.redactor(run.target)) if run else None

        try:
            body = await self.off_loop(build)
        except (ReportError, OSError) as err:
            self.refuse(500, "No report", f"The report of this run can't be made ({type(err).__name__}). Its files may be damaged.")
            return
        if body is None:
            self.send_error(404)
            return
        self.set_header("Content-Security-Policy", REPORT_CSP)
        self.set_header("X-Frame-Options", "SAMEORIGIN")
        self.clear_header("Cross-Origin-Opener-Policy")  # browsers refuse it together with a sandbox
        self.finish(body)


class MakePdf(ReportPage):
    async def get(self, run_id: str) -> None:
        self.send_error(405)

    async def post(self, run_id: str) -> None:
        def build() -> bool:
            run = self.finished(run_id)
            if run is not None:
                make_pdf(run.folder, self.console.scopes.redactor(run.target))
            return run is not None

        try:
            found = await self.off_loop(build)
        except (PdfError, ReportError, OSError) as err:
            self.set_status(500)
            await self.show(run_id, f"The PDF could not be made: {err}" if isinstance(err, PdfError)
                            else f"The PDF could not be made ({type(err).__name__}).")  # fmt: skip
            return
        if found:
            self.redirect(f"/run/{run_id}/{PDF}", status=303)
        else:
            self.send_error(404)


class PdfFile(Finished):
    async def get(self, run_id: str) -> None:
        def read() -> bytes | None:
            run = self.finished(run_id)
            try:
                return (run.folder / PDF).read_bytes() if run else None
            except OSError:
                return None

        body = await self.off_loop(read)
        if body is None:
            self.send_error(404)
            return
        self.set_header("Content-Type", "application/pdf")
        self.set_header("Content-Disposition", f'attachment; filename="seccheck-{run_id}.pdf"')
        self.finish(body)


class Retest(Finished):
    async def get(self, run_id: str) -> None:
        await self.show(run_id, self.get_query_argument("scope", ""), run_pages.DEFAULTS)

    async def show(self, run_id: str, sid: str, form: dict[str, str], error: StartError | None = None) -> None:
        def build() -> str | None:
            c, run = self.console, self.finished(run_id)
            if run is None:
                return None

            def no(headline: str, details: list[str] | None = None) -> str:
                return run_pages.cannot_retest(run_id, run.target, headline, details or [], c.form_token)

            files = c.scopes.for_site(run.target)
            if not files:
                return no("There is no scope file for this site.", [
                    f"A retest needs one in {c.scopes.folder}: the owner's permission and the limits are read again."])
            if sid not in files and len(files) > 1:
                return run_pages.choose_for_retest(run_id, run.target, {k: p.name for k, (p, _) in files.items()}, c.form_token)
            chosen = sid if sid in files else next(iter(files))
            path = files[chosen][0]
            try:
                previous = previous_run(run.folder)
                scope, env = c.scopes.load(path)
            except StartError as err:
                return no(err.headline, err.details)
            job = c.runs.active
            return run_pages.prepare_retest(
                run_id, previous, chosen, path.name, scope, scope_problems(scope, env=env).warnings, check_registry().available(), form,
                date.today(), c.form_token, error=(error.headline, error.details) if error else None,
                active=job.run_id if job else "")  # fmt: skip

        body = await self.off_loop(build)
        if body is None:
            self.send_error(404)
            return
        if error:
            self.set_status(409)
        self.finish(body)

    async def post(self, run_id: str) -> None:
        form = {k: self.get_body_argument(k) for k in self.request.body_arguments}

        def start() -> str:
            c, run = self.console, self.finished(run_id)
            if run is None:
                raise StartError("That run is gone or has no results.")
            path = c.scopes.all().get(form.get("scope", ""))
            if path is None:
                raise StartError("That scope file is gone.")
            scope, env = c.scopes.load(path)
            options = _confirmed(scope, form)
            return c.runs.start(scope, env, options, None, previous_run(run.folder))

        try:
            new = await self.off_loop(start)
        except StartError as err:
            await self.show(run_id, form.get("scope", ""), form, err)
            return
        self.redirect(f"/run/{new}", status=303)


class Quit(Base):
    def post(self) -> None:
        job = self.console.runs.active
        if job and self.get_body_argument("sure", "") != "yes":
            self.finish(run_pages.confirm_quit(job.run_id, self.console.form_token))
            return
        self.finish(pages.message("Console closing" if job else "Console closed",
                                  "The run is being stopped. The terminal says when refunds and clean-up are done." if job
                                  else "You can close this tab."))  # fmt: skip
        self.console.closing.set()


class Script(Base):
    needs_session = False  # it holds nothing private

    def get(self) -> None:
        self.set_header("Content-Type", "text/javascript; charset=utf-8")
        self.finish(JS)


class ChooseScope(Base):
    async def get(self) -> None:
        def build() -> str:
            files, rows = self.console.scopes, []
            for sid, path in files.all().items():
                try:
                    rows.append(run_pages.ScopeRow(sid, path.name, files.load(path)[0]))
                except StartError as err:
                    rows.append(run_pages.ScopeRow(sid, path.name, None, max(1, len(err.details))))
            return run_pages.choose(rows, str(files.folder), date.today(), self.console.form_token)

        self.finish(await self.off_loop(build))


def _confirmed(scope: Scope, form: dict[str, str]) -> Options:
    """The options of a start or retest form, once it is clear that the person saw this scope and meant this site."""
    if form.get("digest") != scope_digest(scope):
        raise StartError("The scope file was changed after this page was opened. Look it over again, then start.")
    if scope.environment is Environment.PRODUCTION and form.get("confirm", "").lower() != urlsplit(scope.target).hostname:
        raise StartError("To start on a live site, type its host name in the last field.")
    pages_ = form.get("max_pages", "")
    if not (pages_.isascii() and pages_.isdigit() and 1 <= int(pages_[:6]) <= 1000):
        raise StartError("The number of pages must be from 1 to 1000.")
    return Options(browser="browser" in form, login="login" in form, nuclei="nuclei" in form, max_pages=int(pages_))


class StartRun(Base):
    async def get(self, sid: str) -> None:
        await self.show(sid, run_pages.DEFAULTS)

    async def show(self, sid: str, form: dict[str, str], error: StartError | None = None) -> None:
        def build() -> str | None:
            files, token = self.console.scopes, self.console.form_token
            path = files.all().get(sid)
            if path is None:
                return None
            try:
                scope, env = files.load(path)
            except StartError as err:
                return run_pages.unusable(path.name, err.headline, err.details, token)
            job = self.console.runs.active
            return run_pages.prepare(
                sid, path.name, scope, scope_problems(scope, env=env).warnings, check_registry().available(), form, date.today(), token,
                error=(error.headline, error.details) if error else None, active=job.run_id if job else "")  # fmt: skip

        body = await self.off_loop(build)
        if body is None:
            self.send_error(404)
            return
        if error:
            self.set_status(409)
        self.finish(body)

    async def post(self, sid: str) -> None:
        form = {k: self.get_body_argument(k) for k in self.request.body_arguments}
        try:
            run_id = await self.off_loop(self._start, sid, form)
        except StartError as err:
            await self.show(sid, form, err)
            return
        self.redirect(f"/run/{run_id}", status=303)

    def _start(self, sid: str, form: dict[str, str]) -> str:
        c = self.console
        path = c.scopes.all().get(sid)
        if path is None:
            raise StartError("That scope file is gone.")
        scope, env = c.scopes.load(path)  # read again: the permission may have ended since the page was opened
        options = _confirmed(scope, form)
        return c.runs.start(scope, env, options, self._review(scope, form))

    @staticmethod
    def _review(scope: Scope, form: dict[str, str]) -> ConfigReview:
        mode = scope.config_review
        given = {q: Answer(answer=form[q], note=form.get(f"{q}_note", "")[:500]) for q in QUESTIONS if form.get(q)}
        if mode == "skip" or not given:
            return build_review(mode)
        if not form.get("answered_by"):
            raise StartError("Say who answered the config review questions.")
        try:
            return build_review(mode, ConfigAnswers(answered_by=form["answered_by"][:200], answered_on=date.today(), answers=given))
        except ValueError:
            raise StartError("A config review answer is not one of the choices. Reload the page and try again.") from None


class RunPage(Base):
    """A run, whoever started it. ``run_id`` can only match a run id, so it is safe as a folder name."""

    async def progress(self, run_id: str) -> Progress | None:
        return await self.off_loop(read_progress, self.console.history.runs_dir / run_id)

    async def show(self, run_id: str, notice: str = "") -> None:
        p = await self.progress(run_id)
        if p is None:
            self.send_error(404)
            return
        self.set_header("Content-Security-Policy", LIVE_CSP)
        self.finish(run_pages.live(run_id, p, self.console.runs.job(run_id), self.console.form_token, notice))

    async def get(self, run_id: str) -> None:
        await self.show(run_id)


class LiveParts(RunPage):
    async def get(self, run_id: str) -> None:
        job = self.console.runs.job(run_id)
        over = job is not None and job.done
        p = await self.progress(run_id)
        if job is not None and job.done and not over:  # it ended while the log was being read: read the rest
            p = await self.progress(run_id)
        if p is None:
            self.send_error(503)  # the page asks again
            return
        self.finish(run_pages.live_parts(run_id, p, job, self.console.form_token))


class StopRun(Base):
    def post(self, run_id: str) -> None:
        self.console.runs.stop(run_id)  # a run that has just ended needs no stopping
        self.redirect(f"/run/{run_id}", status=303)


class AnswerQuestion(RunPage):
    async def get(self, run_id: str) -> None:
        self.send_error(405)

    async def post(self, run_id: str) -> None:
        job, number = self.console.runs.active, self.get_body_argument("question", "")
        decision = self.get_body_argument("decision", "")
        if decision not in ("allow", "skip") or not (number.isascii() and number.isdigit() and len(number) < 16):
            self.send_error(400)
            return
        allow = decision == "allow"
        if allow and self.get_body_argument("read", "") != "on":
            self.set_status(409)
            await self.show(run_id, "Nothing was allowed. To allow the action, tick the box as well.")
            return
        if job is None or job.run_id != run_id or job.approver is None or not job.approver.answer(int(number), allow):
            self.set_status(409)
            await self.show(run_id, "That question was already answered, ran out of time or was dropped when the run stopped. This answer "
                                    "changed nothing.")  # fmt: skip
            return
        self.redirect(f"/run/{run_id}", status=303)


def make_app(console: Console) -> Application:
    args = {"console": console}
    return Application(
        [(r"/", Dashboard, args), (r"/site/([0-9a-f]{12})", SitePage, args), (r"/open", Open, args),
         (r"/start", ChooseScope, args), (r"/start/([0-9a-f]{12})", StartRun, args),
         (rf"/run/({RUN})", RunPage, args), (rf"/run/({RUN})/live", LiveParts, args), (rf"/run/({RUN})/stop", StopRun, args),
         (rf"/run/({RUN})/answer", AnswerQuestion, args), (rf"/run/({RUN})/report", ReportPage, args),
         (rf"/run/({RUN})/report\.html", ReportFile, args), (rf"/run/({RUN})/pdf", MakePdf, args),
         (rf"/run/({RUN})/report\.pdf", PdfFile, args), (rf"/run/({RUN})/retest", Retest, args), (r"/live\.js", Script, args), (r"/quit", Quit, args), (r"/style\.css", Style, args)],
        default_handler_class=NotFound, default_handler_args=args,
        log_function=lambda handler: None,  # request lines would put the key in the terminal's history
    )  # fmt: skip


async def serve(
    runs_dir: Path, scopes_dir: Path, ready: Callable[[str], None], *, env_file: Path | None = None,
    say: Callable[[str], None] = lambda text: None,
) -> None:  # fmt: skip
    """Serve until the page's button is pressed or the task is cancelled (Ctrl+C). A run that is going is stopped first."""
    runs = RunManager(runs_dir)
    history = History(runs_dir, scopes_dir, lambda: runs.active.run_id if runs.active else "")
    console = Console(history, runs, ScopeFiles(scopes_dir, env_file))
    sockets = bind_sockets(0, "127.0.0.1")
    console.port = sockets[0].getsockname()[1]
    server = HTTPServer(make_app(console), max_body_size=MAX_BODY, max_buffer_size=2 * MAX_BODY)
    server.add_sockets(sockets)
    try:
        ready(console.link)
        await console.closing.wait()
    finally:
        if runs.active:
            say("Stopping the run. Waiting for refunds and clean-up; press Ctrl+C again to quit at once.")
        runs.close()
        while runs.active:  # not a blocking wait, so that a second Ctrl+C gets through
            await asyncio.sleep(0.1)
        server.stop()
        await server.close_all_connections()
