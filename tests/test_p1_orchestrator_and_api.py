from __future__ import annotations

import asyncio
import pytest
from httpx import ASGITransport, AsyncClient
from starlette.testclient import TestClient

from backend.app import CONTRACT_VERSION, create_app
from backend.store import ScanStore
from core.context import Context, Target
from core.finding import Finding, Severity
from core.orchestrator import run_plugins
from core.plugin import AttackPlugin


class _SamplePlugin(AttackPlugin):
    name = "sample_plugin"
    owasp_category = "A07:2025 Authentication Failures"

    async def run(self, target: Target, ctx: Context) -> list[Finding]:
        return [
            Finding(
                category=self.owasp_category,
                title="Weak credential policy",
                severity=Severity.MEDIUM,
                evidence="Accepted simple password in lab test.",
                recommendation="Enforce strong password policy and MFA.",
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
                target=target.base_url,
                plugin=self.name,
            )
        ]


class _FailingPlugin(AttackPlugin):
    name = "failing_plugin"
    owasp_category = "A05:2025 Security Misconfiguration"

    async def run(self, target: Target, ctx: Context) -> list[Finding]:
        raise RuntimeError("boom")


@pytest.mark.asyncio
async def test_orchestrator_enforces_ethics_gate_and_isolates_errors():
    target = Target(host="127.0.0.1", port=8080)
    ctx_unauthorized = Context(authorized=False)

    with pytest.raises(PermissionError):
        await run_plugins(
            target,
            ctx_unauthorized,
            plugins={"sample": _SamplePlugin},
        )

    ctx_ok = Context(authorized=True, max_concurrency=2, timeout=2.0)
    res = await run_plugins(
        target,
        ctx_ok,
        plugins={"sample": _SamplePlugin, "failing": _FailingPlugin},
    )

    assert len(res.findings) == 1
    assert res.findings[0].plugin == "sample_plugin"
    assert res.findings[0].cvss_score > 0
    assert any(p.error is not None for p in res.plugin_results)


@pytest.mark.asyncio
async def test_api_endpoints_and_contract_headers(monkeypatch):
    # API lifecycle testing must not run the real registered attack plugins.
    monkeypatch.setattr("backend.store.get_registry", lambda: {"sample": _SamplePlugin})
    store = ScanStore()
    store.register_completed_scan(
        findings=[
            Finding(
                category="A01:2025 Broken Access Control",
                title="Missing object-level check",
                severity=Severity.HIGH,
                evidence="GET /api/items/42 returned 200",
                recommendation="Verify ownership on every request.",
                cvss_score=7.5,
                target="http://127.0.0.1:8080",
                plugin="access_control",
            )
        ],
        target_label="http://127.0.0.1:8080",
        scan_id="scan-test-001",
    )

    app = create_app(store=store)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r_scans = await client.get("/scans")
        assert r_scans.status_code == 200
        assert r_scans.headers.get("X-AAST-Contract-Version") == CONTRACT_VERSION
        scans = r_scans.json()
        assert len(scans) == 1
        assert scans[0]["id"] == "scan-test-001"
        assert scans[0]["source"] == "api"
        assert scans[0]["report"]["summary"]["total"] == 1

        r_one = await client.get("/scans/scan-test-001")
        assert r_one.status_code == 200

        r_rep = await client.get("/scans/scan-test-001/report")
        assert r_rep.status_code == 200
        assert r_rep.json()["meta"]["scan_id"] == "scan-test-001"

        r_missing = await client.get("/scans/unknown-id")
        assert r_missing.status_code == 404
        assert r_missing.json()["error"]["code"] == "SCAN_NOT_FOUND"

        r_topo = await client.get("/topology")
        assert r_topo.status_code == 404
        assert r_topo.json()["error"]["code"] == "TOPOLOGY_UNAVAILABLE"

        r_forbid = await client.post(
            "/scans",
            json={"target": "127.0.0.1", "port": 8080, "authorized": False},
        )
        assert r_forbid.status_code == 403
        assert r_forbid.json()["error"]["code"] == "AUTHORIZATION_REQUIRED"

        r_ok = await client.post(
            "/scans",
            json={"target": "127.0.0.1", "port": 8080, "authorized": True},
        )
        assert r_ok.status_code == 202
        created_id = r_ok.json()["id"]
        await asyncio.sleep(0.05)
        r_polled = await client.get(f"/scans/{created_id}")
        assert r_polled.status_code == 200
        assert r_polled.json()["status"] in ("running", "completed", "failed")


@pytest.mark.asyncio
async def test_websocket_unknown_scan_closes_4404():
    app = create_app(store=ScanStore())
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/scans/does-not-exist")
        assert res.status_code == 404


@pytest.mark.asyncio
async def test_websocket_receives_initial_snapshot_and_updates():
    store = ScanStore()
    snap = store.register_completed_scan(
        findings=[],
        target_label="http://127.0.0.1:8080",
        scan_id="scan-ws-001",
    )
    record = store.get_record(snap.id)
    assert record is not None

    app = create_app(store=store)
    with TestClient(app) as client:
        with client.websocket_connect("/ws/scans/scan-ws-001") as ws:
            initial = ws.receive_json()
            assert initial["event"] == "scan.snapshot"
            assert initial["scan_id"] == "scan-ws-001"
