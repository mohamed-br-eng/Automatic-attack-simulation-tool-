"""P1-owned integration adapters; contributor plugin source remains unchanged."""
import builtins
import importlib.util
from pathlib import Path
import sys
import types
import threading

from core import AttackPlugin, Finding, Severity
from core.plugin import get_registry as original_registry
from plugins.p2_network.port_scan import PortScanPlugin
from plugins.p2_network.banner import BannerPlugin
from plugins.p2_network.cve_lookup import CveLookupPlugin
import plugins.p2_web  # noqa: F401


class NetworkPipeline(AttackPlugin):
    name = "p2_network"

    async def run(self, target, ctx):
        findings = []
        for plugin in (PortScanPlugin(), BannerPlugin(), CveLookupPlugin()):
            findings.extend(await plugin.run(target, ctx))
        return findings


_P3_LOCK = threading.Lock()


def p3_modules():
    with _P3_LOCK:
        return _load_p3_modules()


def _load_p3_modules():
    """Isolate legacy `core` imports without replacing shared sys.modules['core']."""
    name = "_aast_p3_legacy_core"
    if name not in sys.modules:
        source = Path(__file__).resolve().parents[1] / "p3_web_recon 2"
        spec = importlib.util.spec_from_file_location(name, source / "core.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        legacy_import = builtins.__import__

        def isolated_import(import_name, *args, **kwargs):
            if import_name == "core":
                return module
            return legacy_import(import_name, *args, **kwargs)

        web = types.ModuleType("_aast_p3_legacy_web")
        web.__dict__["__builtins__"] = {**vars(builtins), "__import__": isolated_import}
        web.__file__ = str(source / "plugins/web.py")
        try:
            exec(compile(Path(web.__file__).read_text(encoding="utf-8-sig"), web.__file__, "exec"), web.__dict__)
        except Exception:
            sys.modules.pop(name, None)
            raise
        sys.modules[web.__name__] = web
    return sys.modules[name], sys.modules["_aast_p3_legacy_web"]


class WebPipeline(AttackPlugin):
    name = "p3_web"

    async def run(self, target, ctx):
        legacy, web = p3_modules()
        state = legacy.Context(authorized=ctx.authorized, timeout=ctx.timeout)
        # Preserve P3's loopback restriction and its original shared request quota.
        state.check(target.base_url)
        state.request_count = 0
        output = []
        for plugin in web.PLUGINS:
            if state.request_count >= state.max_requests:
                raise RuntimeError("P3 request quota exhausted; coverage incomplete")
            for item in await plugin.run(legacy.Target(target.base_url), state):
                # Legacy IDs are observation labels, not globally unique UUIDs.
                # Keep the original label in evidence; use shared Finding IDs.
                output.append(Finding(
                    category=item.category, title=f"P3 {plugin.name}: {item.id}",
                    severity=Severity(item.severity.upper()),
                    evidence=f"P3 observation: {item.id}\n{item.evidence}",
                    recommendation=item.recommendation, target=target.base_url,
                    plugin=f"p3_{plugin.name}", timestamp=item.timestamp,
                    # P3 does not compute CVSS; do not copy its N/A string as a vector.
                    cvss_vector="",
                ))
        return output


def get_registry():
    registry = original_registry()
    # Ordered P2 members run only through NetworkPipeline. DoS remains an explicit
    # separate lab capability, never part of API auto-execution.
    selected = {name: cls for name, cls in registry.items()
            if name not in {"port_scan", "banner", "cve_lookup"}
            and not name.startswith("dos_")}
    return {**selected, NetworkPipeline.name: NetworkPipeline, WebPipeline.name: WebPipeline}
