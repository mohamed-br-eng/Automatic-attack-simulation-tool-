from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
import uuid

from core.context import Context, Target
from core.finding import Finding
from core.orchestrator import PluginExecutionResult, run_plugins
from backend.plugins import get_registry
from reporting import ReportBuilder, ReportMeta
from backend.models import CreateScanRequest, ReportOut, ScanSnapshotOut


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_report_payload(
    findings: list[Finding],
    target_label: str,
    scan_id: str,
    generated_at: str | None = None,
) -> ReportOut:
    meta = ReportMeta(
        target=target_label,
        scan_id=scan_id,
        generated_at=generated_at or _utcnow_iso(),
    )
    builder = ReportBuilder(findings=findings, target=target_label, scan_id=scan_id, meta=meta)
    data = builder.to_dict()
    for item in data.get("findings", []):
        if isinstance(item.get("timestamp"), datetime):
            item["timestamp"] = item["timestamp"].isoformat()
    return ReportOut.model_validate(data)


@dataclass
class ScanRecord:
    snapshot: ScanSnapshotOut
    _listeners: list[Callable[[dict[str, Any]], Any]] = field(default_factory=list)

    def next_seq(self) -> int:
        self.snapshot.event_sequence += 1
        return self.snapshot.event_sequence

    def subscribe(self, cb: Callable[[dict[str, Any]], Any]) -> None:
        self._listeners.append(cb)

    def unsubscribe(self, cb: Callable[[dict[str, Any]], Any]) -> None:
        if cb in self._listeners:
            self._listeners.remove(cb)

    async def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        seq = self.next_seq()
        message = {
            "event": event_type,
            "seq": seq,
            "timestamp": _utcnow_iso(),
            "scan_id": self.snapshot.id,
            "payload": payload,
        }
        for cb in list(self._listeners):
            res = cb(message)
            if asyncio.iscoroutine(res):
                await res


class ScanStore:
    def __init__(self) -> None:
        self._records: dict[str, ScanRecord] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}

    def list_scans(self) -> list[ScanSnapshotOut]:
        items = [rec.snapshot for rec in self._records.values()]
        return sorted(
            items,
            key=lambda s: (s.startedAt is None, s.startedAt or "", s.id),
            reverse=False,
        )

    def get_scan(self, scan_id: str) -> ScanSnapshotOut | None:
        rec = self._records.get(scan_id)
        return rec.snapshot if rec else None

    def get_record(self, scan_id: str) -> ScanRecord | None:
        return self._records.get(scan_id)

    def get_report(self, scan_id: str) -> dict[str, Any] | None:
        rec = self._records.get(scan_id)
        if not rec:
            return None
        return rec.snapshot.report.model_dump()

    def register_completed_scan(
        self,
        findings: list[Finding],
        target_label: str,
        name: str | None = None,
        scan_id: str | None = None,
        started_at: str | None = None,
        finished_at: str | None = None,
    ) -> ScanSnapshotOut:
        sid = scan_id or f"scan-{uuid.uuid4().hex[:8]}"
        start_ts = started_at or _utcnow_iso()
        end_ts = finished_at or _utcnow_iso()
        report_dict = _build_report_payload(findings, target_label, sid, generated_at=end_ts)
        snap = ScanSnapshotOut(
            id=sid,
            name=name or f"Scan {target_label}",
            target=target_label,
            status="completed",
            progress=100.0,
            startedAt=start_ts,
            finishedAt=end_ts,
            source="api",
            report=report_dict,
            event_sequence=1,
            error=None,
        )
        self._records[sid] = ScanRecord(snapshot=snap)
        return snap

    async def create_and_start_scan(self, req: CreateScanRequest) -> ScanSnapshotOut:
        sid = f"scan-{uuid.uuid4().hex[:8]}"
        target_obj = Target(host=req.target, base_url=req.base_url, port=req.port)
        target_label = target_obj.base_url or target_obj.host
        empty_report = _build_report_payload([], target_label, sid)

        snap = ScanSnapshotOut(
            id=sid,
            name=req.name or f"Scan {target_label}",
            target=target_label,
            status="queued",
            progress=0.0,
            startedAt=None,
            finishedAt=None,
            source="api",
            report=empty_report,
            event_sequence=0,
            error=None,
        )
        record = ScanRecord(snapshot=snap)
        self._records[sid] = record

        ctx = Context(
            authorized=req.authorized,
            rate_limit=req.rate_limit,
            timeout=req.timeout,
            max_concurrency=req.max_concurrency,
            extra=dict(req.extra),
        )

        task = asyncio.create_task(self._execute_scan(record, target_obj, ctx))
        self._tasks[sid] = task
        return snap

    async def _execute_scan(self, record: ScanRecord, target: Target, ctx: Context) -> None:
        snap = record.snapshot
        start_ts = _utcnow_iso()
        snap.status = "running"
        snap.startedAt = start_ts
        snap.progress = 5.0
        await record.emit(
            "scan.updated",
            {"status": snap.status, "progress": snap.progress, "startedAt": snap.startedAt},
        )

        try:
            ctx.ethics_gate(target)
        except Exception as exc:
            end_ts = _utcnow_iso()
            snap.status = "failed"
            snap.finishedAt = end_ts
            snap.progress = 100.0
            snap.error = str(exc)
            snap.report = _build_report_payload([], snap.target, snap.id, generated_at=end_ts)
            await record.emit(
                "scan.updated",
                {
                    "status": snap.status,
                    "progress": snap.progress,
                    "finishedAt": snap.finishedAt,
                    "error": snap.error,
                },
            )
            return

        registry = get_registry()
        total_plugins = max(1, len(registry))
        completed_count = 0
        collected: list[Finding] = []

        def _on_plugin_done(res: PluginExecutionResult) -> None:
            nonlocal completed_count
            completed_count += 1
            snap.progress = round(min(95.0, 10.0 + (completed_count / total_plugins) * 85.0), 1)
            for f in res.findings:
                collected.append(f)

        try:
            if not registry:
                raise RuntimeError("No attack plugins registered")
            orch = await run_plugins(
                target=target,
                ctx=ctx,
                plugins=registry,
                on_plugin_done=_on_plugin_done,
            )
            findings = orch.findings if orch.findings else collected
            end_ts = _utcnow_iso()
            snap.report = _build_report_payload(findings, snap.target, snap.id, generated_at=end_ts)
            snap.progress = 100.0
            snap.finishedAt = end_ts
            failures = [result for result in orch.plugin_results if result.error]
            if failures:
                snap.status = "failed"
                snap.error = (
                    f"{len(failures)} of {len(orch.plugin_results)} plugins failed; "
                    "scan coverage is incomplete. Available findings are retained."
                )
            else:
                snap.status = "completed"
            await record.emit(
                "report.ready",
                {"scan_id": snap.id, "total_findings": len(findings)},
            )
            await record.emit(
                "scan.updated",
                {
                    "status": snap.status,
                    "progress": snap.progress,
                    "finishedAt": snap.finishedAt,
                    **({"error": snap.error} if snap.error else {}),
                },
            )
        except Exception as exc:
            end_ts = _utcnow_iso()
            snap.status = "failed"
            snap.finishedAt = end_ts
            snap.progress = 100.0
            snap.error = f"Scan execution failed: {type(exc).__name__}."
            snap.report = _build_report_payload(collected, snap.target, snap.id, generated_at=end_ts)
            await record.emit(
                "scan.updated",
                {
                    "status": snap.status,
                    "progress": snap.progress,
                    "finishedAt": snap.finishedAt,
                    "error": snap.error,
                },
            )
