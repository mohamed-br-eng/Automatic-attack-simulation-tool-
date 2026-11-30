from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from core.context import Context, Target
from core.finding import Finding
from core.plugin import AttackPlugin, get_registry
from scoring import CvssError, score as cvss_score


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class PluginExecutionResult:
    plugin_name: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    started_at: str = field(default_factory=_utcnow_iso)
    finished_at: str = field(default_factory=_utcnow_iso)


@dataclass
class OrchestrationResult:
    findings: list[Finding] = field(default_factory=list)
    plugin_results: list[PluginExecutionResult] = field(default_factory=list)


def enrich_cvss(findings: list[Finding]) -> list[Finding]:
    """Recompute cvss_score and severity from cvss_vector when present."""
    for f in findings:
        if f.cvss_vector:
            try:
                result = cvss_score(f.cvss_vector)
                f.cvss_score = result.base_score
                f.severity = result.severity
            except CvssError:
                pass
    return findings


async def run_plugins(
    target: Target,
    ctx: Context,
    plugins: dict[str, type[AttackPlugin]] | None = None,
    plugin_timeout: float | None = None,
    on_plugin_done: Callable[[PluginExecutionResult], None] | None = None,
) -> OrchestrationResult:
    """
    Execute registered AttackPlugin classes concurrently with a Semaphore bound.
    Enforces ethics_gate before any execution.
    """
    ctx.ethics_gate(target)

    registry = plugins if plugins is not None else get_registry()
    if not registry:
        return OrchestrationResult(findings=[], plugin_results=[])

    concurrency = max(1, ctx.max_concurrency)
    semaphore = asyncio.Semaphore(concurrency)
    timeout = plugin_timeout if plugin_timeout is not None else max(1.0, ctx.timeout)

    async def _run_one(name: str, plugin_cls: type[AttackPlugin]) -> PluginExecutionResult:
        started = _utcnow_iso()
        async with semaphore:
            plugin = plugin_cls()
            plugin_name = getattr(plugin, "name", None) or name
            try:
                coro = plugin.run(target, ctx)
                raw_findings = await asyncio.wait_for(coro, timeout=timeout)
                normalized: list[Finding] = []
                for f in raw_findings or []:
                    if not f.plugin:
                        f.plugin = plugin_name
                    if not f.target:
                        f.target = target.base_url or target.host
                    normalized.append(f)
                enrich_cvss(normalized)
                res = PluginExecutionResult(
                    plugin_name=plugin_name,
                    findings=normalized,
                    error=None,
                    started_at=started,
                    finished_at=_utcnow_iso(),
                )
            except asyncio.TimeoutError:
                res = PluginExecutionResult(
                    plugin_name=plugin_name,
                    findings=[],
                    error=f"Plugin '{plugin_name}' timed out after {timeout}s.",
                    started_at=started,
                    finished_at=_utcnow_iso(),
                )
            except Exception as exc:
                res = PluginExecutionResult(
                    plugin_name=plugin_name,
                    findings=[],
                    error=f"Plugin '{plugin_name}' failed: {type(exc).__name__}.",
                    started_at=started,
                    finished_at=_utcnow_iso(),
                )

        if on_plugin_done is not None:
            on_plugin_done(res)
        return res

    tasks = [asyncio.create_task(_run_one(name, cls)) for name, cls in registry.items()]
    results = await asyncio.gather(*tasks)

    all_findings: list[Finding] = []
    for item in results:
        all_findings.extend(item.findings)

    return OrchestrationResult(findings=all_findings, plugin_results=list(results))