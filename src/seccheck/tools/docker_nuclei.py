"""nuclei in a Docker sandbox whose only way out is the scoping proxy (R10, B8).

Proxy flags are a request, not a guarantee, so nuclei runs in a container on
an ``--internal`` Docker network: no route to the internet, the host or the
target. The only other container on that network is a socat relay, which
forwards one port to the scoping proxy on the host and nothing else. So every
request nuclei makes either goes through the proxy (scope guard, gate, budget,
rate limit, audit log) or goes nowhere. DNS lookups fail inside the sandbox;
nuclei hands the host name to the proxy, which resolves and pins it.

Images are pinned by digest. Templates live in a Docker volume filled once by
``seccheck tools nuclei-setup`` (the only step that talks to the internet, and
only to ProjectDiscovery's template repository); scans mount it read-only.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from seccheck.safety.context import SafetyContext
from seccheck.safety.proxy import ScopingProxy

NUCLEI_VERSION = "v3.11.1"
NUCLEI_IMAGE = "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
RELAY_IMAGE = "alpine/socat@sha256:9377a8c05fe81402d2f68885eb417d485c02c1456b9ca6b8b60ce09064252908"
TEMPLATES_VOLUME = "seccheck-nuclei-templates"
TEMPLATES_DIR = "/root/nuclei-templates"
RELAY_PORT = 3128
HOST_ALIAS = "host.docker.internal"


class NucleiUnavailableError(Exception):
    pass


async def docker(*args: str, timeout: float = 120.0) -> tuple[int, str, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
    except FileNotFoundError as e:
        raise NucleiUnavailableError("docker is not installed") from e
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise
    return proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def unavailable_reason() -> str | None:
    """None if a scan can run; otherwise what's missing, for the report."""
    try:
        code, _, err = await docker("info", "--format", "{{.ServerVersion}}", timeout=20)
    except (NucleiUnavailableError, TimeoutError) as e:
        return f"nuclei not run: {e or 'docker did not answer'}"
    if code:
        return "nuclei not run: the Docker engine is not running"
    for image in (NUCLEI_IMAGE, RELAY_IMAGE):
        code, _, _ = await docker("image", "inspect", image, timeout=20)
        if code:
            return f"nuclei not run: image {image.split('@')[0]} is not installed (seccheck tools nuclei-setup)"
    code, _, _ = await docker("volume", "inspect", TEMPLATES_VOLUME, timeout=20)
    if code:
        return "nuclei not run: templates are not installed (seccheck tools nuclei-setup)"
    return None


async def setup_templates(timeout: float = 900.0) -> str:
    """Pull the pinned images (if missing) and download or update the templates into the volume."""
    for image in (NUCLEI_IMAGE, RELAY_IMAGE):
        code, _, _ = await docker("image", "inspect", image, timeout=20)
        if code:
            code, _, err = await docker("pull", image, timeout=timeout)
            if code:
                raise NucleiUnavailableError(f"docker pull {image} failed: {err.strip()[-300:]}")
    await docker("volume", "create", TEMPLATES_VOLUME, timeout=30)
    code, out, err = await docker(
        "run", "--rm", "-v", f"{TEMPLATES_VOLUME}:{TEMPLATES_DIR}", NUCLEI_IMAGE,
        "-update-templates", "-ud", TEMPLATES_DIR, "-no-color", timeout=timeout,
    )  # fmt: skip
    if code:
        raise NucleiUnavailableError(f"template update failed: {(err or out).strip()[-300:]}")
    return (err or out).strip().splitlines()[-1] if (err or out).strip() else "templates up to date"


@dataclass(frozen=True)
class Sandbox:
    network: str
    proxy_url: str  # how containers on the sandbox network reach the scoping proxy


@asynccontextmanager
async def sandbox(ctx: SafetyContext, proxy: ScopingProxy) -> AsyncIterator[Sandbox]:
    """An internal network plus a relay to the proxy. Removed afterwards, also on errors."""
    if proxy.port is None:
        raise RuntimeError("proxy not started")
    name = f"seccheck-{ctx.run_id}".lower()
    relay = f"{name}-relay"
    created_net = created_relay = False
    try:
        code, _, err = await docker("network", "create", "--internal", "--label", "seccheck=1", name)
        if code:
            raise NucleiUnavailableError(f"could not create the sandbox network: {err.strip()[-200:]}")
        created_net = True
        code, _, err = await docker(
            "run", "-d", "--rm", "--name", relay, "--label", "seccheck=1", "--add-host", f"{HOST_ALIAS}:host-gateway",
            RELAY_IMAGE, f"TCP-LISTEN:{RELAY_PORT},fork,reuseaddr", f"TCP:{HOST_ALIAS}:{proxy.port}",
        )  # fmt: skip
        if code:
            raise NucleiUnavailableError(f"could not start the proxy relay: {err.strip()[-200:]}")
        created_relay = True
        code, _, err = await docker("network", "connect", name, relay)
        if code:
            raise NucleiUnavailableError(f"could not attach the relay: {err.strip()[-200:]}")
        ctx.audit.event(ctx.run_id, "sandbox_start", tool="nuclei", detail={"network": name, "proxy_port": proxy.port})
        yield Sandbox(name, f"http://{relay}:{RELAY_PORT}")
    finally:
        if created_relay:
            await docker("rm", "-f", relay, timeout=30)
        if created_net:
            await docker("network", "rm", name, timeout=30)
        ctx.audit.event(ctx.run_id, "sandbox_end", tool="nuclei", detail={"network": name})


async def run_in_sandbox(
    ctx: SafetyContext,
    box: Sandbox,
    args: list[str],
    *,
    timeout: float = 900.0,
    name: str | None = None,
    stats_interval: int = 10,
    idle_intervals: int = 3,
) -> tuple[int, list[dict[str, Any]], str]:
    """Run nuclei with ``args`` in the sandbox. Returns (exit code, JSONL results, stderr tail).

    The container is killed if the run's kill switch fires or the timeout passes. nuclei
    sometimes stays idle after its last request instead of exiting, so it reports progress
    (``-stats -sj``) and is stopped once it reports 100% and has sent nothing for
    ``idle_intervals`` reports. Results are streamed as they're found, so none are lost.
    """
    cname = name or f"{box.network}-scan"
    cmd = [
        "run", "--rm", "--name", cname, "--label", "seccheck=1", "--network", box.network,
        "-v", f"{TEMPLATES_VOLUME}:{TEMPLATES_DIR}:ro", NUCLEI_IMAGE, *args,
        "-stats", "-sj", "-si", str(stats_interval),
    ]  # fmt: skip
    proc = await asyncio.create_subprocess_exec(
        "docker", *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    results: list[dict[str, Any]] = []
    err_tail: list[str] = []
    finished = asyncio.Event()
    reason: list[str] = []

    async def read_out() -> None:
        assert proc.stdout is not None
        async for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("{"):
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    async def read_err() -> None:
        assert proc.stderr is not None
        last_requests, idle = -1, 0
        async for raw in proc.stderr:
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("{") and '"percent"' in line:
                try:
                    st = json.loads(line)
                    pct, reqs = int(st.get("percent", 0)), int(st.get("requests", 0))
                except (ValueError, json.JSONDecodeError):
                    continue
                idle = idle + 1 if (pct >= 100 and reqs == last_requests) else 0
                last_requests = reqs
                if idle >= idle_intervals:
                    reason.append(f"finished ({reqs} requests) but did not exit; stopped")
                    finished.set()
                continue
            if line:
                err_tail.append(line)
                del err_tail[:-40]

    async def watch() -> None:
        while proc.returncode is None:
            if ctx.kill.stopped:
                reason.append("run stopped")
                finished.set()
            if finished.is_set():
                await docker("kill", cname, timeout=30)
                return
            await asyncio.sleep(0.5)

    tasks = [asyncio.create_task(t) for t in (read_out(), read_err(), watch())]
    try:
        await asyncio.wait_for(proc.wait(), timeout)
    except TimeoutError:
        reason.append(f"timed out after {timeout:g}s; stopped")
        await docker("kill", cname, timeout=30)
        await proc.wait()
    finally:
        await asyncio.gather(*tasks[:2], return_exceptions=True)
        tasks[2].cancel()
    code = proc.returncode or 0
    if reason and reason[0].startswith("finished"):
        code = 0  # a clean finish that we had to end ourselves
    ctx.audit.event(ctx.run_id, "nuclei_end", tool="nuclei", detail={"exit": proc.returncode, "results": len(results),
                                                                       "note": reason[0] if reason else None})  # fmt: skip
    return code, results, "\n".join(err_tail)[-2000:]
