"""seccheck command line: `validate`, `checks`, `lab` (the local test lab, B4), `evidence` (B5), `recon` (B6), `run` (B7), `tools` (B8), `report` (B9), `config-review` (B15) and `retest` (B16)."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import typer

from seccheck.models.checks import CATALOG, CATEGORIES, ProdMode
from seccheck.models.scope import Scope, ScopeError, load_scope, scope_problems

app = typer.Typer(add_completion=False, help="Authorized website security audit agent (defensive use only).")
lab_app = typer.Typer(add_completion=False, help="Local test lab: Juice Shop, DVWA, callback server, test inbox.")
app.add_typer(lab_app, name="lab")
evidence_app = typer.Typer(add_completion=False, help="Evidence store of a run.")
app.add_typer(evidence_app, name="evidence")
tools_app = typer.Typer(add_completion=False, help="External scanners (nuclei in a Docker sandbox).")
app.add_typer(tools_app, name="tools")

LAB_DIR = Path(__file__).resolve().parents[2] / "lab"

_PROD_MARK = {ProdMode.SAFE: "ok", ProdMode.LIMITED: "limited", ProdMode.PURCHASE: "purchase", ProdMode.STAGING_ONLY: "staging"}


@app.command()
def validate(
    scope_file: Path = typer.Argument(..., help="Path to scope.yaml"),
    env_file: Path | None = typer.Option(None, help="KEY=VALUE file with test-account credentials, e.g. lab/.env.lab"),
) -> None:
    """Check a scope file. Exit code 1 if the agent would refuse to run with it."""
    from seccheck.lab.setup import load_env_file

    try:
        scope = load_scope(scope_file)
    except ScopeError as e:
        typer.secho(f"INVALID  {scope_file}", fg=typer.colors.RED, err=True)
        for msg in e.messages:
            typer.echo(f"  error: {msg}", err=True)
        raise typer.Exit(1) from None

    if env_file is not None and not env_file.exists():
        typer.secho(f"env file not found: {env_file}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    env = {**os.environ, **(load_env_file(env_file) if env_file else {})}
    problems = scope_problems(scope, env=env)
    for w in problems.warnings:
        typer.secho(f"  warning: {w}", fg=typer.colors.YELLOW)
    if problems.errors:
        typer.secho(f"INVALID  {scope_file}", fg=typer.colors.RED, err=True)
        for msg in problems.errors:
            typer.echo(f"  error: {msg}", err=True)
        raise typer.Exit(1)

    selected = scope.checks.selected()
    typer.secho(f"OK  {scope_file}", fg=typer.colors.GREEN)
    typer.echo(f"  target:        {scope.target} ({scope.environment.value})")
    typer.echo(f"  authorized by: {scope.authorization.owner}, until {scope.authorization.valid_until}")
    typer.echo(f"  hosts:         {', '.join(scope.allowed_hosts)}")
    typer.echo(f"  test accounts: {len(scope.test_accounts)}")
    typer.echo(f"  checks:        {len(selected)} of {len(CATALOG)} selected (applicability decided after recon)")
    typer.echo(f"  purchases:     {'ON (R7)' if scope.purchases_active else 'off'}")
    typer.echo(f"  doubtful:      {scope.on_doubtful}")


@app.command()
def checks(category: str | None = typer.Argument(None, help="Only this category, e.g. C4")) -> None:
    """List the check catalog."""
    for cat, name in CATEGORIES.items():
        if category and cat != category.upper():
            continue
        typer.secho(f"{cat}  {name}", bold=True)
        for c in CATALOG.values():
            if c.category == cat:
                typer.echo(f"  {c.id:<6} {c.priority.value}  {_PROD_MARK[c.prod]:<8} {c.title}")


def _compose(*args: str) -> None:
    cmd = ["docker", "compose", "-f", str(LAB_DIR / "docker-compose.yml"), *args]
    try:
        code = subprocess.call(cmd)
    except FileNotFoundError:
        typer.secho("docker not found; install Docker Desktop and start it", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from None
    if code:
        raise typer.Exit(code)


def _lab_setup(env_file: Path, timeout: float) -> None:
    from seccheck.lab.setup import LabError, setup_all

    typer.echo("Waiting for Juice Shop and DVWA, then creating test accounts...")
    try:
        values = asyncio.run(setup_all(env_file, timeout=timeout))
    except LabError as e:
        typer.secho(f"lab setup failed: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from None
    users = [v for k, v in values.items() if k.startswith(("SC_JS_USER", "SC_JS_ADMIN", "SC_DVWA_USER", "SC_DVWA_ADMIN")) and "PASS" not in k]
    typer.secho(f"Test accounts ready ({', '.join(users)}). Credentials written to {env_file}", fg=typer.colors.GREEN)


@lab_app.command("up")
def lab_up(
    env_file: Path = typer.Option(LAB_DIR / ".env.lab", help="Where to write test-account credentials"),
    timeout: float = typer.Option(240, help="Seconds to wait for the targets"),
) -> None:
    """Start the lab (127.0.0.1 only), wait until ready, create test accounts."""
    _compose("up", "-d")
    _lab_setup(env_file, timeout)
    lab_status()


@lab_app.command("setup")
def lab_setup(
    env_file: Path = typer.Option(LAB_DIR / ".env.lab", help="Where to write test-account credentials"),
    timeout: float = typer.Option(240, help="Seconds to wait for the targets"),
) -> None:
    """Create (or check) the test accounts on a running lab."""
    _lab_setup(env_file, timeout)


@lab_app.command("status")
def lab_status() -> None:
    """Show which lab services answer."""
    from seccheck.lab.setup import status

    for s in asyncio.run(status()):
        mark = typer.style("up  ", fg=typer.colors.GREEN) if s.up else typer.style("down", fg=typer.colors.RED)
        typer.echo(f"  {mark}  {s.name:<16} {s.url}")


@lab_app.command("down")
def lab_down(volumes: bool = typer.Option(False, "--volumes", help="Also delete lab data (DVWA database)")) -> None:
    """Stop and remove the lab containers."""
    _compose("down", *(["--volumes"] if volumes else []))


def _scope_for_run(scope_file: Path, env_file: Path | None) -> tuple[Scope, dict[str, str]]:
    """Load the scope and credentials, or exit: the agent refuses to run on a scope with errors (R1)."""
    from seccheck.lab.setup import load_env_file

    try:
        scope = load_scope(scope_file)
    except ScopeError as e:
        typer.secho(f"INVALID  {scope_file}", fg=typer.colors.RED, err=True)
        for msg in e.messages:
            typer.echo(f"  error: {msg}", err=True)
        raise typer.Exit(1) from None
    if env_file is not None and not env_file.exists():
        typer.secho(f"env file not found: {env_file}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    env = {**os.environ, **(load_env_file(env_file) if env_file else {})}
    problems = scope_problems(scope, env=env)
    if problems.errors:
        typer.secho(f"refusing to run: {scope_file} has errors (seccheck validate)", fg=typer.colors.RED, err=True)
        for msg in problems.errors:
            typer.echo(f"  error: {msg}", err=True)
        raise typer.Exit(1)
    return scope, env


@app.command()
def recon(
    scope_file: Path = typer.Argument(..., help="Path to scope.yaml"),
    env_file: Path | None = typer.Option(None, help="KEY=VALUE file with test-account credentials, e.g. lab/.env.lab"),
    browser: bool = typer.Option(True, "--browser/--no-browser", help="Render pages in headless Chromium (needed for single-page apps)"),
    max_pages: int = typer.Option(60, help="Stop after this many pages (the logged-in crawl gets the same number again)"),
    login: bool = typer.Option(True, "--login/--no-login", help="Crawl again signed in as the first user test account"),
    runs_dir: Path = typer.Option(Path("runs"), help="Where run folders are created"),
) -> None:
    """Crawl the target (read-only) and write runs/<id>/sitemap.json, then show which checks apply."""
    import asyncio as _asyncio

    from seccheck.checks.applicability import plan_checks
    from seccheck.models.findings import OutcomeStatus
    from seccheck.recon import ReconLimits, run_recon
    from seccheck.safety import HarmGate, SafetyContext

    scope, env = _scope_for_run(scope_file, env_file)

    ctx = SafetyContext.create(scope, runs_dir=runs_dir)
    typer.echo(f"run {ctx.run_id}: recon of {scope.target} ({'browser' if browser else 'http'}); to stop, create the file {ctx.run_dir / 'STOP'}")
    try:
        sm = _asyncio.run(run_recon(
            ctx, browser=browser, limits=ReconLimits(max_pages=max_pages), env=env, gate=HarmGate(ctx), login=login))
    finally:
        ctx.close()

    typer.secho(f"site map: {ctx.run_dir / 'sitemap.json'}", fg=typer.colors.GREEN)
    typer.echo(f"  pages {len(sm.pages)}, routes {len(sm.routes)}, forms {len(sm.forms)}, "
               f"endpoints {len(sm.endpoints)} ({len(sm.api_endpoints())} API), scripts {len(sm.scripts)}")
    if sm.logged_in:
        typer.echo(f"  logged in: yes, {len(sm.login_only_pages())} page(s) and "
                   f"{sum(e.logged_in for e in sm.endpoints)} endpoint(s) found only after login")
    if sm.tech:
        typer.echo(f"  tech: {', '.join(t.name for t in sm.tech)}")
    for fl in sm.flows:
        items = [*(r.split('#')[-1] for r in fl.routes[:3]), *fl.endpoints[:4]]
        typer.echo(f"  {fl.kind:<15} {', '.join(items)}")
    for n in sm.notes[:5]:
        typer.secho(f"  note: {n}", fg=typer.colors.YELLOW)

    plan = plan_checks(scope, sm.facts(), env=env)
    na = plan.by_status(OutcomeStatus.NOT_APPLICABLE)
    typer.echo(f"checks: {len(plan.to_run)} applicable, {len(na)} not applicable, "
               f"{len(plan.by_status(OutcomeStatus.DISABLED))} disabled, {len(plan.by_status(OutcomeStatus.BLOCKED_BY_TIER))} blocked by tier")


@app.command("run")
def run_cmd(
    scope_file: Path = typer.Argument(..., help="Path to scope.yaml"),
    env_file: Path | None = typer.Option(None, help="KEY=VALUE file with test-account credentials, e.g. lab/.env.lab"),
    sitemap: Path | None = typer.Option(None, help="Reuse a site map from an earlier `seccheck recon` instead of crawling again"),
    browser: bool = typer.Option(True, "--browser/--no-browser", help="Recon in headless Chromium (needed for single-page apps)"),
    max_pages: int = typer.Option(60, help="Recon stops after this many pages (the logged-in crawl gets the same number again)"),
    login: bool = typer.Option(True, "--login/--no-login", help="Crawl again signed in as the first user test account"),
    prompt: bool = typer.Option(True, "--prompt/--no-prompt", help="Ask in the terminal about doubtful actions (on_doubtful: ask)"),
    nuclei: bool = typer.Option(True, "--nuclei/--no-nuclei", help="Run nuclei (Docker) for C1.2"),
    report: bool = typer.Option(True, "--report/--no-report", help="Write report.html, report.md and report.json at the end"),
    config_answers: Path | None = typer.Option(None, help="Owner's config review answers (see `seccheck config-review`)"),
    runs_dir: Path = typer.Option(Path("runs"), help="Where run folders are created"),
) -> None:
    """Full run: recon, plan, run the installed check modules, verify, chain; writes runs/<id>/results.json and the report."""
    from seccheck.checks.base import ModuleRegistry, installed_modules
    from seccheck.models.findings import OutcomeStatus
    from seccheck.orchestrator import SiteMapMismatchError, run_orchestrator
    from seccheck.recon import ReconLimits, SiteMap
    from seccheck.safety import ConsoleApprover, NoApprover, SafetyContext

    scope, env = _scope_for_run(scope_file, env_file)
    sm = None
    if sitemap is not None:
        try:
            sm = SiteMap.load(sitemap)
        except (OSError, ValueError) as e:
            typer.secho(f"cannot read site map {sitemap}: {e}", fg=typer.colors.RED, err=True)
            raise typer.Exit(1) from None

    from seccheck.checks.nuclei import NucleiModule

    modules = [NucleiModule(use_nuclei=False) if isinstance(m, NucleiModule) and not nuclei else m for m in installed_modules()]
    registry = ModuleRegistry(modules)
    interactive = prompt and scope.on_doubtful == "ask" and sys.stdin.isatty()
    approver = ConsoleApprover() if interactive else NoApprover()
    review = _config_review(scope, config_answers, can_ask=prompt and sys.stdin.isatty())

    ctx = SafetyContext.create(scope, runs_dir=runs_dir)
    ctx.kill.install_sigint()
    typer.echo(f"run {ctx.run_id}: {scope.target} ({scope.environment.value}); to stop, press Ctrl+C or create {ctx.run_dir / 'STOP'}")
    typer.echo(f"  modules: {len(registry.modules())} installed, covering {len(registry.available())} checks")
    if scope.on_doubtful == "ask" and not interactive:
        typer.secho("  doubtful actions will be skipped: nobody is at the terminal to approve them", fg=typer.colors.YELLOW)
    try:
        result = asyncio.run(run_orchestrator(
            ctx, sm, registry=registry, env=env, approver=approver, config_review=review,
            **({} if sm else {"browser": browser, "limits": ReconLimits(max_pages=max_pages), "login": login}),
        ))  # fmt: skip
    except SiteMapMismatchError as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from None
    finally:
        ctx.close()

    r = result.recon
    typer.echo(f"recon ({r.mode}): pages {r.pages}, endpoints {r.endpoints} ({r.api_endpoints} API); "
               f"flows: {', '.join(r.flows) or 'none'}")
    counts = {s: len(result.by_status(s)) for s in OutcomeStatus}
    typer.echo("checks: " + ", ".join(f"{n} {s.value.replace('_', ' ')}" for s, n in counts.items() if n))
    if result.findings:
        typer.secho(f"findings: {len(result.findings)}", bold=True)
        for f in result.findings:
            typer.echo(f"  {f.id:<4} {f.severity.value:<8} {f.status.value:<14} {f.check_id:<6} {f.title}")
    else:
        typer.echo("findings: none")
    for status in (OutcomeStatus.SKIPPED, OutcomeStatus.ERROR):
        for o in result.by_status(status):
            typer.secho(f"  {status.value}: {o.check_id} {o.reason}", fg=typer.colors.YELLOW)

    typer.secho("not applicable:", bold=True)
    by_reason: dict[str, list[str]] = {}
    for o in result.by_status(OutcomeStatus.NOT_APPLICABLE):
        by_reason.setdefault(o.reason or "", []).append(o.check_id)
    for reason, ids in sorted(by_reason.items(), key=lambda kv: -len(kv[1])):
        typer.echo(f"  {reason}: {', '.join(ids)}")
    if result.stopped:
        typer.secho(f"run stopped early: {result.stopped}", fg=typer.colors.YELLOW)
    typer.secho(f"results: {ctx.run_dir / 'results.json'}", fg=typer.colors.GREEN)
    if report:
        _write_report(ctx.run_dir, None, None, _redactor(scope, env))


@app.command("retest")
def retest_cmd(
    previous: str = typer.Argument(..., help="The earlier run: its folder, or its id, e.g. 20261217-101500-ab12cd"),
    scope_file: Path = typer.Option(..., "--scope", help="Path to scope.yaml (authorization, accounts and limits are read again)"),
    env_file: Path | None = typer.Option(None, help="KEY=VALUE file with test-account credentials, e.g. lab/.env.lab"),
    browser: bool | None = typer.Option(None, "--browser/--no-browser", help="Recon in headless Chromium (default: as in the earlier run)"),
    max_pages: int = typer.Option(60, help="Recon stops after this many pages (the logged-in crawl gets the same number again)"),
    prompt: bool = typer.Option(True, "--prompt/--no-prompt", help="Ask in the terminal about doubtful actions (on_doubtful: ask)"),
    nuclei: bool = typer.Option(True, "--nuclei/--no-nuclei", help="Run nuclei (Docker) if C1.2 is retested"),
    runs_dir: Path = typer.Option(Path("runs"), help="Where run folders are created, and where a run id is looked up"),
) -> None:
    """Test an earlier run's findings again after a fix: fixed, still present, or could not be retested. Writes a new run and report."""
    from seccheck.checks.base import ModuleRegistry, installed_modules
    from seccheck.checks.nuclei import NucleiModule
    from seccheck.models.retest import RetestStatus
    from seccheck.orchestrator import RetestError, SiteMapMismatchError, load_previous, run_retest
    from seccheck.recon import ReconLimits
    from seccheck.safety import ConsoleApprover, NoApprover, SafetyContext

    def fail(e: Exception) -> typer.Exit:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        return typer.Exit(1)

    folder = Path(previous) if Path(previous).is_dir() else runs_dir / previous
    try:
        prev = load_previous(folder)
    except RetestError as e:
        raise fail(e) from None
    scope, env = _scope_for_run(scope_file, env_file)
    if prev.result.target.rstrip("/") != scope.target.rstrip("/"):
        raise fail(ValueError(f"run {prev.result.run_id} tested {prev.result.target}, but {scope_file} is for {scope.target}"))
    registry = ModuleRegistry([
        NucleiModule(use_nuclei=False) if isinstance(m, NucleiModule) and not nuclei else m for m in installed_modules()])
    interactive = prompt and scope.on_doubtful == "ask" and sys.stdin.isatty()

    ctx = SafetyContext.create(scope, runs_dir=runs_dir)
    ctx.kill.install_sigint()
    typer.echo(f"run {ctx.run_id}: retest of {prev.result.run_id} on {scope.target} ({scope.environment.value}); "
               f"to stop, press Ctrl+C or create {ctx.run_dir / 'STOP'}")
    typer.echo(f"  {len(prev.findings)} finding(s) to retest with: {', '.join(sorted(prev.checks))}")
    if scope.on_doubtful == "ask" and not interactive:
        typer.secho("  doubtful actions will be skipped, and findings that need them can't be retested: nobody is at the terminal "
                    "to approve them", fg=typer.colors.YELLOW)  # fmt: skip
    try:
        result = asyncio.run(run_retest(
            ctx, prev, registry=registry, env=env, approver=ConsoleApprover() if interactive else NoApprover(),
            browser=browser, limits=ReconLimits(max_pages=max_pages),
        ))  # fmt: skip
    except (RetestError, SiteMapMismatchError) as e:
        raise fail(e) from None
    finally:
        ctx.close()

    rt = result.retest
    assert rt is not None
    looks = {RetestStatus.FIXED: ("fixed", typer.colors.GREEN), RetestStatus.STILL_PRESENT: ("still present", typer.colors.RED),
             RetestStatus.NOT_RETESTED: ("could not retest", typer.colors.YELLOW)}  # fmt: skip
    red = _redactor(scope, env)
    for item in rt.items:
        label, colour = looks[item.status]
        f = item.finding
        typer.secho(f"  {label:<17} {f.id:<4} {f.severity.value:<8} {f.check_id:<6} {red.text(f.title)}", fg=colour)
        if item.status is not RetestStatus.STILL_PRESENT:
            typer.echo(f"  {'':<17} {red.text(item.reason)}")
    for f in result.findings:
        if f.id in rt.new_ids:
            typer.secho(f"  {'new':<17} {f.id:<4} {f.severity.value:<8} {f.check_id:<6} {red.text(f.title)}", fg=typer.colors.YELLOW)
    typer.secho(", ".join(f"{len(rt.by_status(s))} {looks[s][0]}" for s in RetestStatus) + f", {len(rt.new_ids)} new", bold=True)
    typer.secho(f"results: {ctx.run_dir / 'results.json'}", fg=typer.colors.GREEN)
    _write_report(ctx.run_dir, None, None, red)


def _ask_config_review():  # noqa: ANN202
    """Put the section 7 questions to the person at the terminal. Enter leaves a question unanswered."""
    from datetime import date

    from seccheck.models.config_review import DONT_KNOW, QUESTIONS, Answer, ConfigAnswers

    typer.secho("Config review: 7 questions about things a test from outside can't see.", bold=True)
    typer.echo("Pick a number, or press Enter to leave one unanswered. Don't type passwords or keys.")
    answers: dict[str, Answer | None] = {}
    for q in QUESTIONS.values():
        typer.secho(f"\n{q.id} {q.title}: {q.ask}", bold=True)
        choices = [*((k, o.label) for k, o in q.options.items()), (DONT_KNOW, "Don't know")]
        for n, (_, label) in enumerate(choices, 1):
            typer.echo(f"  {n}. {label}")
        while True:
            got = typer.prompt("Answer", default="", show_default=False).strip()
            if not got:
                break
            if got.isdigit() and 1 <= int(got) <= len(choices):
                note = typer.prompt("Note (optional)", default="", show_default=False).strip()[:500]
                answers[q.id] = Answer(answer=choices[int(got) - 1][0], note=note)
                break
            typer.echo(f"Type a number from 1 to {len(choices)}, or just Enter.")
    if not answers:
        return None
    return ConfigAnswers(answered_by=typer.prompt("\nYour name and role").strip() or "not given",
                         answered_on=date.today(), answers=answers)  # fmt: skip


def _config_review(scope: Scope, answers_file: Path | None, *, can_ask: bool):  # noqa: ANN202
    """The run's config review: from the answers file, else from the terminal, else not assessed."""
    from seccheck.models.config_review import ConfigAnswersError, build_review, load_answers

    mode = scope.config_review
    if mode == "skip":
        if answers_file is not None:
            typer.secho("  config_review is 'skip' in scope.yaml: the answers file is ignored", fg=typer.colors.YELLOW)
        return build_review(mode)
    try:
        if answers_file is not None:
            return build_review(mode, load_answers(answers_file))
        answers = None
        if can_ask and typer.confirm("Answer the 7 config review questions now?", default=False):
            answers = _ask_config_review()
        if answers is None:
            typer.secho("  config review: not answered; the report will say so", fg=typer.colors.YELLOW)
        return build_review(mode, answers)
    except ConfigAnswersError as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from None


@app.command("config-review")
def config_review_cmd(
    out: Path = typer.Argument(Path("config-answers.yaml"), help="Answers file to write"),
    blank: bool = typer.Option(False, "--template", help="Write a blank file to send to the owner instead of asking"),
) -> None:
    """Ask the owner about backups, logging, password storage etc. (PLAN.md section 7). Sends nothing."""
    from datetime import date

    from seccheck.models.config_review import save_answers, template

    if out.exists():
        typer.secho(f"{out} already exists; choose another name", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    if blank:
        out.write_text(template(date.today()), encoding="utf-8")
    else:
        answers = _ask_config_review()
        if answers is None:
            typer.echo("No answers given; nothing written.")
            return
        save_answers(out, answers)
    typer.secho(f"written: {out}", fg=typer.colors.GREEN)
    typer.echo(f"  use it with: seccheck run <scope.yaml> --config-answers {out}")


def _redactor(scope: Scope | None, env: dict[str, str]):
    from seccheck.evidence.redact import Redactor

    return Redactor.for_scope(scope, env) if scope is not None else Redactor()


def _write_report(run_dir: Path, out_dir: Path | None, formats: tuple[str, ...] | None, redactor) -> bool:
    """Write the report; False if the audit log failed its integrity check (the report says so too)."""
    from seccheck.report import FORMATS, ReportError, write_report

    try:
        rep, paths = write_report(run_dir, out_dir=out_dir, formats=formats or FORMATS, redactor=redactor)
    except ReportError as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from None
    for p in paths:
        typer.secho(f"report: {p}", fg=typer.colors.GREEN)
    a = rep.audit
    if a.unchained:
        typer.secho("  audit log predates hash chaining; its integrity can't be checked", fg=typer.colors.YELLOW)
    elif not a.chain_ok:
        typer.secho("  audit log FAILED its integrity check:", fg=typer.colors.RED, err=True)
        for prob in a.problems:
            typer.echo(f"    {prob}", err=True)
        return False
    elif a.head_hash:
        typer.echo(f"  audit log intact, {a.events} events; head {a.head_hash} (keep a copy elsewhere)")
    return True


@app.command("report")
def report_cmd(
    run_dir: Path = typer.Argument(..., help="A run folder with results.json, e.g. runs/20261217-101500-ab12cd"),
    fmt: str = typer.Option("html,md,json", "--format", help="Comma-separated: html, md, json"),
    out: Path | None = typer.Option(None, help="Write the report here instead of into the run folder"),
    scope_file: Path | None = typer.Option(None, "--scope", help="scope.yaml, to also scrub its test-account credentials"),
    env_file: Path | None = typer.Option(None, help="KEY=VALUE file with those credentials, e.g. lab/.env.lab"),
) -> None:
    """Write report.html / report.md / report.json for a finished run. Sends nothing. Exit code 1 if the audit log was tampered with."""
    from seccheck.lab.setup import load_env_file
    from seccheck.report import FORMATS

    formats = tuple(f.strip().lower() for f in fmt.split(",") if f.strip())
    if not formats or set(formats) - set(FORMATS):
        typer.secho(f"--format takes a comma-separated list of: {', '.join(FORMATS)}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    scope = None
    env: dict[str, str] = dict(os.environ)
    if scope_file is not None:
        try:
            scope = load_scope(scope_file)
        except ScopeError as e:
            typer.secho(f"INVALID  {scope_file}", fg=typer.colors.RED, err=True)
            for msg in e.messages:
                typer.echo(f"  error: {msg}", err=True)
            raise typer.Exit(1) from None
        if env_file is not None:
            env.update(load_env_file(env_file))
    if not _write_report(run_dir, out, formats, _redactor(scope, env)):
        raise typer.Exit(1)


@tools_app.command("nuclei-setup")
def nuclei_setup() -> None:
    """Pull the pinned nuclei and relay images and download or update nuclei's templates (needs internet)."""
    from seccheck.tools import docker_nuclei as dn

    typer.echo(f"nuclei {dn.NUCLEI_VERSION}: pulling images if missing, then updating templates in volume {dn.TEMPLATES_VOLUME}...")
    try:
        msg = asyncio.run(dn.setup_templates())
    except dn.NucleiUnavailableError as e:
        typer.secho(str(e), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from None
    typer.secho(f"ready: {msg}", fg=typer.colors.GREEN)


@tools_app.command("status")
def tools_status() -> None:
    """Say whether nuclei can run."""
    from seccheck.tools import docker_nuclei as dn

    reason = asyncio.run(dn.unavailable_reason())
    if reason:
        typer.secho(reason, fg=typer.colors.YELLOW)
        raise typer.Exit(1)
    typer.secho(f"nuclei {dn.NUCLEI_VERSION} ready (Docker sandbox, templates in {dn.TEMPLATES_VOLUME})", fg=typer.colors.GREEN)


@evidence_app.command("verify")
def evidence_verify(
    run_dir: Path = typer.Argument(..., help="A run folder, e.g. runs/20261217-101500-ab12cd"),
    scope_file: Path | None = typer.Option(None, "--scope", help="scope.yaml, to also look for its test-account credentials"),
    env_file: Path | None = typer.Option(None, help="KEY=VALUE file with those credentials, e.g. lab/.env.lab"),
) -> None:
    """Check a run's saved evidence for anything that should have been redacted. Exit code 1 if something is found."""
    from seccheck.evidence import verify_evidence
    from seccheck.lab.setup import load_env_file

    db = run_dir / "evidence.sqlite"
    if not db.exists():
        typer.secho(f"no evidence store in {run_dir}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    known: list[str] = []
    if scope_file is not None:
        env = {**os.environ, **(load_env_file(env_file) if env_file else {})}
        for acct in load_scope(scope_file).test_accounts:
            known += [env.get(acct.username_env, ""), env.get(acct.password_env, "")]
    problems = verify_evidence(db, known)
    if problems:
        typer.secho(f"LEAKS  {db}", fg=typer.colors.RED, err=True)
        for p in problems:
            typer.echo(f"  {p}", err=True)
        raise typer.Exit(1)
    typer.secho(f"CLEAN  {db} (checked against {len([k for k in known if k])} known secrets)", fg=typer.colors.GREEN)


if __name__ == "__main__":
    app()
