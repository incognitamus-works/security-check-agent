"""Command-line settings that point external scanners at the scoping proxy.

Proxy settings alone are a request, not a guarantee: a scanner can still make
its own DNS lookups, out-of-band callbacks (nuclei's interactsh) or non-HTTP
connections. So each builder also turns those features off, and build step B8
runs the scanners in Docker on a network whose only way out is this proxy
(R10: a tool that can't be forced through the proxy is not used).

nuclei runs in Docker (``seccheck.tools.docker_nuclei``, B8). ZAP is not wired
yet: its upstream-proxy option names differ between versions, so they are added
against the ZAP version actually installed, with a test.
"""

from __future__ import annotations

from seccheck.safety.context import SafetyContext
from seccheck.safety.proxy import CHECK_HEADER, TOOL_HEADER, ScopingProxy


def nuclei_args(
    ctx: SafetyContext, proxy: ScopingProxy, *, check_id: str | None = None, proxy_url: str | None = None
) -> list[str]:
    """Base nuclei arguments. Callers add templates and targets.

    ``proxy_url`` replaces ``proxy.url`` when nuclei reaches the proxy another way (from a
    container, through the relay in ``seccheck.tools.docker_nuclei``).
    """
    args = [
        "-proxy", proxy_url or proxy.url,
        "-no-interactsh",  # no out-of-band callbacks to a public server; B4 adds our own callback server
        "-disable-update-check",
        "-pt", "http",  # HTTP templates only: dns/network/ssl templates would bypass the proxy
        "-rate-limit", str(max(1, int(ctx.scope.limits.rps))),
        "-H", f"{TOOL_HEADER}: nuclei",
        "-H", f"User-Agent: {ctx.user_agent}",
        "-no-color",
        "-jsonl",
    ]  # fmt: skip
    if check_id:
        args += ["-H", f"{CHECK_HEADER}: {check_id}"]
    return args
