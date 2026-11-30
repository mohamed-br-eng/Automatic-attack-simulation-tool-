"""Integration regressions: synthetic plugins only, never real scan traffic."""
import asyncio
import json
from pathlib import Path
import subprocess
import sys

import pytest
from httpx import ASGITransport, AsyncClient

from backend.app import create_app
from backend.models import CreateScanRequest
from backend.store import ScanStore
from core.plugin import AttackPlugin
from core.finding import Finding, Severity
from core.orchestrator import run_plugins


ROOT = Path(__file__).resolve().parents[1]


class EmptyPlugin(AttackPlugin):
    name = "synthetic_empty"

    async def run(self, target, ctx):
        return []


class BrokenPlugin(AttackPlugin):
    name = "synthetic_broken"

    async def run(self, target, ctx):
        raise RuntimeError("Synthetic plugin failure")


class FindingPlugin(AttackPlugin):
    name = "synthetic_finding"

    async def run(self, target, ctx):
        return [Finding(category="synthetic", title="Synthetic observation",
                        severity=Severity.INFO, evidence="Synthetic only",
                        recommendation="No action; test fixture")]


class SlowPlugin(AttackPlugin):
    name = "synthetic_timeout"

    async def run(self, target, ctx):
        await asyncio.sleep(60)
        return []


async def finished_scan(monkeypatch, registry, authorized=True):
    monkeypatch.setattr("backend.store.get_registry", lambda: registry)
    store = ScanStore()
    snapshot = await store.create_and_start_scan(
        CreateScanRequest(target="127.0.0.1", authorized=authorized)
    )
    # Wait for completion deterministically, without sleep-based races.
    await asyncio.wait_for(asyncio.gather(*store._tasks.values()), timeout=3)
    return store, snapshot


def test_fresh_backend_startup_registers_existing_plugins():
    result = subprocess.run(
        [sys.executable, "-B", "-c",
         "import backend.app; from core.plugin import get_registry; "
         "import json; print(json.dumps(sorted(get_registry())))"],
        cwd=ROOT, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert {"bruteforce", "access_control", "http_auth"} <= set(json.loads(result.stdout))


@pytest.mark.asyncio
@pytest.mark.parametrize("authorized", [True, False])
async def test_report_endpoint_after_scan_finishes(monkeypatch, authorized):
    store, snapshot = await finished_scan(monkeypatch, {"empty": EmptyPlugin}, authorized)
    transport = ASGITransport(app=create_app(store), raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(f"/scans/{snapshot.id}/report")
    assert response.status_code == 200, response.text
    assert response.json()["meta"]["scan_id"] == snapshot.id
    assert response.json()["summary"]["total"] == 0


@pytest.mark.asyncio
async def test_all_plugins_failing_is_not_a_successful_scan(monkeypatch):
    _, snapshot = await finished_scan(monkeypatch, {"broken": BrokenPlugin})
    assert snapshot.status == "failed"
    assert snapshot.error


@pytest.mark.asyncio
async def test_empty_registry_is_not_a_successful_scan(monkeypatch):
    _, snapshot = await finished_scan(monkeypatch, {})
    assert snapshot.status == "failed"
    assert snapshot.error


@pytest.mark.asyncio
async def test_partial_failure_retains_findings_and_reports_incomplete_coverage(monkeypatch):
    store, snapshot = await finished_scan(
        monkeypatch, {"finding": FindingPlugin, "broken": BrokenPlugin}
    )
    assert snapshot.status == "failed"
    assert "1 of 2" in snapshot.error
    report = store.get_report(snapshot.id)
    assert report["summary"]["total"] == 1
    assert report["findings"][0]["title"] == "Synthetic observation"


@pytest.mark.asyncio
async def test_plugin_timeout_is_failed_scan_with_retrievable_report(monkeypatch):
    async def short_timeout(**kwargs):
        return await run_plugins(**kwargs, plugin_timeout=0.01)

    monkeypatch.setattr("backend.store.run_plugins", short_timeout)
    store, snapshot = await finished_scan(monkeypatch, {"slow": SlowPlugin})
    assert snapshot.status == "failed"
    assert snapshot.error
    assert store.get_report(snapshot.id)["summary"]["total"] == 0


@pytest.mark.asyncio
async def test_api_snapshot_passes_actual_frontend_zod_schema():
    store = ScanStore()
    store.register_completed_scan([], "http://127.0.0.1", scan_id="synthetic-contract")
    async with AsyncClient(transport=ASGITransport(app=create_app(store)), base_url="http://test") as client:
        response = await client.get("/scans")
    assert response.status_code == 200
    # Compile the real frontend schema in memory; do not duplicate its rules.
    script = r"""
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const ts = require('typescript');
const filename = path.resolve('src/data/schema.ts');
const mod = new Module(filename);
mod.filename = filename;
mod.paths = Module._nodeModulePaths(process.cwd());
mod._compile(ts.transpileModule(fs.readFileSync(filename, 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }
}).outputText, filename);
const scans = JSON.parse(fs.readFileSync(0, 'utf8'));
for (const scan of scans) {
  const result = mod.exports.scanSchema.safeParse(scan);
  if (!result.success) { console.error(JSON.stringify(result.error.issues)); process.exit(1); }
}
"""
    result = subprocess.run(["node", "-e", script], cwd=ROOT / "frontend",
                            input=response.text, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


@pytest.mark.asyncio
async def test_configured_frontend_origin_is_allowed(monkeypatch):
    origin = "http://127.0.0.1:5174"
    monkeypatch.setenv("AAST_FRONTEND_ORIGINS", origin)
    async with AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://test") as client:
        response = await client.options("/scans", headers={
            "Origin": origin, "Access-Control-Request-Method": "GET",
        })
    assert response.status_code == 200, response.text
    assert response.headers.get("access-control-allow-origin") == origin


@pytest.mark.asyncio
async def test_unlisted_cors_origin_is_rejected(monkeypatch):
    monkeypatch.setenv("AAST_FRONTEND_ORIGINS", "http://127.0.0.1:5174")
    async with AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://test") as client:
        response = await client.options("/scans", headers={
            "Origin": "https://untrusted.example", "Access-Control-Request-Method": "GET",
        })
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.parametrize("origin", ["*", "https://untrusted.example", "http://localhost:5174/path"])
def test_invalid_local_cors_configuration_fails_startup(monkeypatch, origin):
    monkeypatch.setenv("AAST_FRONTEND_ORIGINS", origin)
    with pytest.raises(ValueError):
        create_app()
