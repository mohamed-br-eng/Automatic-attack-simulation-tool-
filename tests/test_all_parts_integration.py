"""P1-owned integration coverage; no real attack traffic."""
import httpx
import pytest
import respx

from backend.plugins import NetworkPipeline, WebPipeline, get_registry, p3_modules
from backend.models import ReportOut
from core import Context, Target
from reporting import ReportBuilder
from backend.store import ScanStore
from backend.models import CreateScanRequest
import asyncio


def test_backend_registry_contains_all_parts_without_automatic_dos():
    from backend.app import create_app
    create_app()
    names = set(get_registry())
    assert {"bruteforce", "access_control", "http_auth", "p2_network", "p3_web", "cors", "host_header_injection"} <= names
    assert not any(name.startswith("dos_") for name in names)
    assert not names.intersection({"port_scan", "banner", "cve_lookup"})


@pytest.mark.asyncio
async def test_network_dependency_order(monkeypatch):
    order = []

    async def ports(self, target, ctx):
        order.append("ports")
        ctx.extra["open_ports"] = [12345]
        return []

    async def banner(self, target, ctx):
        assert ctx.extra["open_ports"] == [12345]
        order.append("banner")
        ctx.extra["services"] = [{"product": "synthetic"}]
        return []

    async def cve(self, target, ctx):
        assert ctx.extra["services"] == [{"product": "synthetic"}]
        order.append("cve")
        return []

    monkeypatch.setattr("backend.plugins.PortScanPlugin.run", ports)
    monkeypatch.setattr("backend.plugins.BannerPlugin.run", banner)
    monkeypatch.setattr("backend.plugins.CveLookupPlugin.run", cve)
    await NetworkPipeline().run(Target("127.0.0.1"), Context(authorized=True))
    assert order == ["ports", "banner", "cve"]


@pytest.mark.asyncio
async def test_legacy_web_maps_to_shared_report_and_preserves_core():
    import core
    shared = core.Finding
    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://127.0.0.1:8008/robots.txt").mock(return_value=httpx.Response(404))
        mock.route().mock(return_value=httpx.Response(200, text='<a href="/?q=1">test</a>', headers={"Content-Type": "text/html"}))
        findings = await WebPipeline().run(Target("127.0.0.1", port=8008), Context(authorized=True))
    assert core.Finding is shared
    assert findings and len({f.id for f in findings}) == len(findings)
    assert all(f.cvss_vector == "" for f in findings)
    assert all(f.plugin.startswith("p3_") for f in findings)
    report = ReportOut.model_validate(ReportBuilder(findings).to_dict())
    assert report.summary.total == len(findings)
    legacy, _ = p3_modules()
    assert legacy.Finding is not shared


@pytest.mark.asyncio
@pytest.mark.parametrize("authorized,host", [(False, "127.0.0.1"), (True, "192.168.1.1")])
async def test_legacy_scope_is_not_broadened(authorized, host):
    with pytest.raises(PermissionError):
        await WebPipeline().run(Target(host), Context(authorized=authorized))


@pytest.mark.asyncio
async def test_all_parts_scan_lifecycle_with_mocked_io(monkeypatch):
    from backend.app import create_app
    from httpx import ASGITransport, AsyncClient

    async def closed(*args):
        return False

    async def no_banner(*args):
        return ""

    monkeypatch.setattr("plugins.p2_network.port_scan.check_tcp", closed)
    monkeypatch.setattr("plugins.p2_network.banner.grab_tcp_banner", no_banner)
    monkeypatch.setattr("plugins.p2_network.banner.grab_http_banner", no_banner)
    store = ScanStore()
    app = create_app(store)
    with respx.mock(assert_all_called=False) as mock:
        mock.get("http://127.0.0.1:8008/robots.txt").mock(return_value=httpx.Response(404))
        mock.route().mock(return_value=httpx.Response(200, text="<html>synthetic</html>", headers={"Content-Type": "text/html"}))
        snapshot = await store.create_and_start_scan(CreateScanRequest(
            target="127.0.0.1", port=8008, authorized=True, timeout=3,
            extra={"ports": [12345]},
        ))
        await asyncio.wait_for(asyncio.gather(*store._tasks.values()), timeout=5)
    assert snapshot.status == "completed", snapshot.error
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://127.0.0.1") as client:
        response = await client.get(f"/scans/{snapshot.id}/report")
    assert response.status_code == 200
    report = ReportOut.model_validate(response.json())
    plugins = {item.plugin for item in report.findings}
    assert {"port_scan", "cve_lookup", "cors", "host_header_injection", "p3_crawler", "p3_headers"} <= plugins
    assert not any(name.startswith("dos_") for name in plugins)
