"""Runs started from the console: one at a time, in a thread of its own, with the questions put to the browser.

This is the same run as ``seccheck run``. The browser can start one, answer the gate's questions and stop it;
everything else (scope, budget, permits, refunds) stays with the engine.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from seccheck.evidence.redact import Redactor
from seccheck.lab.setup import load_env_file
from seccheck.models.config_review import ConfigReview
from seccheck.models.scope import Scope, ScopeError, load_scope
from seccheck.orchestrator.schedule import AlreadyRunningError, one_at_a_time
from seccheck.orchestrator.retest import Previous
from seccheck.runner import StartError, check_registry, full_run, retest_run, same_site, scope_for_run
from seccheck.safety import ApprovalAnswer, ApprovalRequest, SafetyContext
from seccheck.safety.errors import BudgetExceededError, RunStoppedError
from seccheck.safety.limits import KillSwitch

ANSWER_TIME_S = 300.0  # as in the terminal


@dataclass
class Question:
    request: ApprovalRequest
    until: datetime  # shown to the person
    answer: bool | None = None

    @property
    def id(self) -> int:
        return self.request.gate_event_id


class WebApprover:
    """Puts the gate's question on the live page. No answer in time, a stopped run or a closed tab all mean no."""

    def __init__(self, kill: KillSwitch, timeout_s: float = ANSWER_TIME_S, operator: str = "operator (web console)"):
        self._kill = kill
        self._timeout = timeout_s
        self._operator = operator
        self._lock = threading.Lock()  # the question lives in the run's thread, the answer comes from the server's
        self._question: Question | None = None

    @property
    def question(self) -> Question | None:
        return self._question

    def answer(self, question_id: int, approved: bool) -> bool:
        """True if this was the open question and it is now answered. Each question takes one answer."""
        with self._lock:
            q = self._question
            if q is None or q.id != question_id or q.answer is not None or self._kill.stopped:
                return False
            q.answer = approved
            return True

    async def ask(self, request: ApprovalRequest) -> ApprovalAnswer | None:
        q = Question(request, datetime.now().astimezone() + timedelta(seconds=self._timeout))
        end = time.monotonic() + self._timeout
        with self._lock:
            self._question = q
        try:
            while q.answer is None and not self._kill.stopped and time.monotonic() < end:
                await asyncio.sleep(0.1)
        finally:
            with self._lock:  # from here on answer() says no, so nobody is told "allowed" about a skipped action
                self._question = None
        if q.answer is None or self._kill.stopped:
            return None
        return ApprovalAnswer(q.answer, self._operator)


def scope_digest(scope: Scope) -> str:
    return hashlib.sha256(scope.model_dump_json().encode()).hexdigest()


class ScopeFiles:
    """The scope files the console may use. The browser names one by id; a path never comes from it."""

    def __init__(self, folder: Path, env_file: Path | None):
        self.folder = folder
        self.env_file = env_file

    def all(self) -> dict[str, Path]:
        files = sorted([*self.folder.glob("*.yaml"), *self.folder.glob("*.yml")])
        return {hashlib.sha256(p.name.encode()).hexdigest()[:12]: p for p in files if p.is_file()}

    def load(self, path: Path) -> tuple[Scope, dict[str, str]]:
        """The scope and credentials, or StartError with every problem."""
        try:
            return scope_for_run(path, self.env_file)
        except (OSError, UnicodeDecodeError) as e:
            raise StartError(f"cannot read {path.name}", [type(e).__name__]) from None

    def for_site(self, target: str) -> dict[str, tuple[Path, Scope]]:
        """The readable scope files about this site, whether or not a run may start with them now."""
        out = {}
        for sid, path in self.all().items():
            try:
                scope = load_scope(path)
            except (ScopeError, OSError, UnicodeDecodeError):
                continue
            if scope.target.rstrip("/") == target.rstrip("/"):
                out[sid] = (path, scope)
        return out

    def redactor(self, target: str) -> Redactor:
        """Knows the test-account credentials of every scope file about this site."""
        red = Redactor()
        env = {**os.environ, **(load_env_file(self.env_file) if self.env_file else {})}
        for _, scope in self.for_site(target).values():
            for a in scope.test_accounts:
                for name in (a.username_env, a.password_env):
                    red.learn(env.get(name, ""))
        return red


@dataclass(frozen=True)
class Options:
    browser: bool = True
    login: bool = True
    nuclei: bool = True
    max_pages: int = 60


@dataclass
class Job:
    scope: Scope
    env: dict[str, str]
    options: Options
    review: ConfigReview | None  # a retest keeps the answers of the earlier run
    previous: Previous | None = None  # set: this is a retest of that run
    ctx: SafetyContext | None = None
    approver: WebApprover | None = None
    refused: str = ""  # it never started
    problem: str = ""  # it started, but something went wrong
    done: bool = False
    up: threading.Event = field(default_factory=threading.Event)
    # One for the whole run: a new one would give the placeholders new tags, and the live page would swap a question that
    # has not changed, taking the tick and the focus with it.
    redactor: Redactor = field(init=False)

    def __post_init__(self) -> None:
        self.redactor = Redactor.for_scope(self.scope, self.env)

    @property
    def run_id(self) -> str:
        return self.ctx.run_id if self.ctx else ""


class RunManager:
    def __init__(self, runs_dir: Path):
        self.runs_dir = runs_dir
        self.answer_time_s = ANSWER_TIME_S
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}  # this console's runs, by run id
        self._current: Job | None = None
        self._closing = False

    @property
    def active(self) -> Job | None:
        job = self._current
        return job if job is not None and not job.done else None

    def job(self, run_id: str) -> Job | None:
        return self._jobs.get(run_id)

    def start(self, scope: Scope, env: dict[str, str], options: Options, review: ConfigReview | None,
              previous: Previous | None = None) -> str:  # fmt: skip
        """Start a run and return its id. Blocks until the run folder exists; StartError if it can't start."""
        if scope.purchases_active:
            raise StartError("Production purchases are on in this scope. Those runs need someone at the terminal: use `seccheck run`.")
        if previous is not None:
            same_site(previous, scope, Path("the scope file"))
        job = Job(scope, env, options, review, previous)
        with self._lock:
            if self._closing:
                raise StartError("The console is closing.")
            if self.active:
                raise StartError("A run is already going. The console does one at a time.")
            self._current = job
        # A daemon, so that a second Ctrl+C can end the program without waiting, as in the terminal.
        threading.Thread(target=self._work, args=(job,), name="seccheck-run", daemon=True).start()
        job.up.wait()
        if job.refused:
            raise StartError(job.refused)
        return job.run_id

    def stop(self, run_id: str, reason: str = "stopped in the web console") -> bool:
        job = self.active
        if job is None or job.ctx is None or job.run_id != run_id:
            return False
        job.ctx.kill.stop(reason)
        return True

    def close(self) -> None:
        """No new runs, and stop the one that is going. It still refunds and cleans up: wait until ``active`` is None."""
        with self._lock:
            self._closing = True
            job = self.active
        if job:
            job.up.wait()
            self.stop(job.run_id, "the web console was closed")

    def _work(self, job: Job) -> None:
        def clean(e: Exception) -> str:
            return f"{type(e).__name__}: {job.redactor.text(str(e))[:500]}"

        try:
            with one_at_a_time(self.runs_dir, job.scope.target):
                registry = check_registry(nuclei=job.options.nuclei)
                ctx = SafetyContext.create(job.scope, runs_dir=self.runs_dir)
                job.approver = WebApprover(ctx.kill, self.answer_time_s)
                job.ctx = ctx
                self._jobs[ctx.run_id] = job
                job.up.set()
                if job.previous is not None:  # explores the way the earlier run did
                    retest_run(ctx, job.previous, registry=registry, env=job.env, approver=job.approver,
                               max_pages=job.options.max_pages)  # fmt: skip
                else:
                    full_run(ctx, registry=registry, env=job.env, approver=job.approver, review=job.review,
                             browser=job.options.browser, max_pages=job.options.max_pages, login=job.options.login)  # fmt: skip
                self._report(job)
        except AlreadyRunningError as e:
            job.refused = str(e)
        except (RunStoppedError, BudgetExceededError) as e:
            job.problem = f"It ended while the site was still being explored, before any check ran, so there are no results. {clean(e)}"
        except StartError as e:  # such as a site that is down: said in words already
            text = job.redactor.text(e.headline)
            job.refused, job.problem = (text, "") if job.ctx is None else ("", text)
        except Exception as e:  # noqa: BLE001  the page says what happened; the console lives on
            if job.ctx is None:
                job.refused = f"The run could not start. {clean(e)}"
            else:
                job.problem = f"The run failed. {clean(e)}"
        finally:
            job.done = True
            job.up.set()

    @staticmethod
    def _report(job: Job) -> None:
        from seccheck.report import FORMATS, ReportError, write_report

        assert job.ctx is not None
        try:
            rep, _ = write_report(job.ctx.run_dir, formats=FORMATS, redactor=job.redactor)
        except (ReportError, OSError) as e:
            job.problem = f"The results are saved, but the report could not be written ({type(e).__name__})."
            return
        if not rep.audit.chain_ok and not rep.audit.unchained:
            job.problem = "The audit log failed its integrity check. The report says what is wrong."
