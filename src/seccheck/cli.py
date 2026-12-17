"""seccheck command line: `validate`, `checks`, `lab` (the local test lab, B4) and `evidence` (B5)."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path

import typer

from seccheck.models.checks import CATALOG, CATEGORIES, ProdMode
from seccheck.models.scope import ScopeError, load_scope, scope_problems

app = typer.Typer(add_completion=False, help="Authorized website security audit agent (defensive use only).")
lab_app = typer.Typer(add_completion=False, help="Local test lab: Juice Shop, DVWA, callback server, test inbox.")
app.add_typer(lab_app, name="lab")
evidence_app = typer.Typer(add_completion=False, help="Evidence store of a run.")
app.add_typer(evidence_app, name="evidence")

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
