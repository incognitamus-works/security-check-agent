"""seccheck command line. Only `validate` and `checks` exist so far (build step B0)."""

from __future__ import annotations

from pathlib import Path

import typer

from seccheck.models.checks import CATALOG, CATEGORIES, ProdMode
from seccheck.models.scope import ScopeError, load_scope, scope_problems

app = typer.Typer(add_completion=False, help="Authorized website security audit agent (defensive use only).")

_PROD_MARK = {ProdMode.SAFE: "ok", ProdMode.LIMITED: "limited", ProdMode.PURCHASE: "purchase", ProdMode.STAGING_ONLY: "staging"}


@app.command()
def validate(scope_file: Path = typer.Argument(..., help="Path to scope.yaml")) -> None:
    """Check a scope file. Exit code 1 if the agent would refuse to run with it."""
    try:
        scope = load_scope(scope_file)
    except ScopeError as e:
        typer.secho(f"INVALID  {scope_file}", fg=typer.colors.RED, err=True)
        for msg in e.messages:
            typer.echo(f"  error: {msg}", err=True)
        raise typer.Exit(1) from None

    problems = scope_problems(scope)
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


if __name__ == "__main__":
    app()
