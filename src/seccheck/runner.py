"""What it takes to start a run, shared by the command line and the web console (B19). Prints nothing.

Callers make the ``SafetyContext`` themselves (so they can show the run id and offer a way to stop it) and pass
it in; it is closed here when the run ends, whatever happens. Each run gets an event loop of its own, so these
functions can also be called from a background thread.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import TYPE_CHECKING

from seccheck.models.scope import Scope, ScopeError, load_scope, scope_problems

if TYPE_CHECKING:
    from seccheck.checks.base import ModuleRegistry
    from seccheck.models.config_review import ConfigReview
    from seccheck.models.run import RunResult
    from seccheck.orchestrator.retest import Previous
    from seccheck.recon import SiteMap
    from seccheck.safety import SafetyContext
    from seccheck.safety.gate import Approver


class StartError(Exception):
    """The run can't start. ``details`` holds one line per problem."""

    def __init__(self, headline: str, details: list[str] | None = None):
        super().__init__(headline)
        self.headline = headline
        self.details = details or []


def scope_for_run(scope_file: Path, env_file: Path | None) -> tuple[Scope, dict[str, str]]:
    """The scope and the credentials. The agent refuses to run on a scope with errors (R1)."""
    from seccheck.lab.setup import load_env_file

    try:
        scope = load_scope(scope_file)
    except ScopeError as e:
        raise StartError(f"INVALID  {scope_file}", e.messages) from None
    if env_file is not None and not env_file.exists():
        raise StartError(f"env file not found: {env_file}")
    env = {**os.environ, **(load_env_file(env_file) if env_file else {})}
    if errors := scope_problems(scope, env=env).errors:
        raise StartError(f"refusing to run: {scope_file} has errors (seccheck validate)", errors)
    return scope, env


def load_site_map(path: Path) -> SiteMap:
    from seccheck.recon import SiteMap

    try:
        return SiteMap.load(path)
    except (OSError, ValueError) as e:
        raise StartError(f"cannot read site map {path}: {e}") from None


def check_registry(*, nuclei: bool = True) -> ModuleRegistry:
    from seccheck.checks.base import ModuleRegistry, installed_modules
    from seccheck.checks.nuclei import NucleiModule

    return ModuleRegistry([
        NucleiModule(use_nuclei=False) if isinstance(m, NucleiModule) and not nuclei else m for m in installed_modules()])


def full_run(
    ctx: SafetyContext, *, registry: ModuleRegistry, env: dict[str, str], approver: Approver,
    review: ConfigReview | None = None, sitemap: SiteMap | None = None, browser: bool = True, max_pages: int = 60,
    login: bool = True,
) -> RunResult:  # fmt: skip
    """Recon (unless a site map is given), checks, verification; writes results.json."""
    from seccheck.orchestrator import SiteMapMismatchError, run_orchestrator
    from seccheck.recon import ReconLimits

    recon = {} if sitemap else {"browser": browser, "limits": ReconLimits(max_pages=max_pages), "login": login}
    try:
        return asyncio.run(run_orchestrator(ctx, sitemap, registry=registry, env=env, approver=approver,
                                            config_review=review, **recon))  # fmt: skip
    except SiteMapMismatchError as e:
        raise StartError(str(e)) from None
    finally:
        ctx.close()


def previous_run(folder: Path) -> Previous:
    """The run to retest."""
    from seccheck.orchestrator import RetestError, load_previous

    try:
        return load_previous(folder)
    except RetestError as e:
        raise StartError(str(e)) from None


def same_site(prev: Previous, scope: Scope, scope_file: Path) -> None:
    if prev.result.target.rstrip("/") != scope.target.rstrip("/"):
        raise StartError(f"run {prev.result.run_id} tested {prev.result.target}, but {scope_file} is for {scope.target}")


def retest_run(
    ctx: SafetyContext, previous: Previous, *, registry: ModuleRegistry, env: dict[str, str], approver: Approver,
    browser: bool | None = None, max_pages: int = 60,
) -> RunResult:  # fmt: skip
    from seccheck.orchestrator import RetestError, SiteMapMismatchError, run_retest
    from seccheck.recon import ReconLimits

    try:
        return asyncio.run(run_retest(ctx, previous, registry=registry, env=env, approver=approver, browser=browser,
                                      limits=ReconLimits(max_pages=max_pages)))  # fmt: skip
    except (RetestError, SiteMapMismatchError) as e:
        raise StartError(str(e)) from None
    finally:
        ctx.close()
