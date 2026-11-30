from __future__ import annotations

import asyncio
import os
import uuid
from urllib.parse import urlsplit
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.models import CreateScanRequest, ScanSnapshotOut
from backend.store import ScanStore
from backend.assistant import AssistantGateway, assistant_router

# Match the existing scanner entry point: import only implemented, approved
# plugin packages. Registration does not execute scans.
import plugins.p4_auth  # noqa: F401


CONTRACT_VERSION = "1.0"


def _frontend_origins() -> list[str]:
    configured = os.environ.get("AAST_FRONTEND_ORIGINS")
    if configured is None:
        return [f"http://{host}:{port}" for host in ("localhost", "127.0.0.1")
                for port in (5173, 3000)]
    origins = [value.strip() for value in configured.split(",") if value.strip()]
    for origin in origins:
        parsed = urlsplit(origin)
        if (parsed.scheme not in ("http", "https")
                or parsed.hostname not in ("localhost", "127.0.0.1", "::1")
                or parsed.username or parsed.password or parsed.path
                or parsed.query or parsed.fragment):
            raise ValueError("AAST_FRONTEND_ORIGINS must contain exact local HTTP(S) origins")
        _ = parsed.port  # Reject malformed ports at startup.
    return list(dict.fromkeys(origins))


def create_app(store: ScanStore | None = None, *, assistant_service=None) -> FastAPI:
    app = FastAPI(
        title="Automatic Attacks Simulation Tool — Backend API",
        version=CONTRACT_VERSION,
    )

    app.state.store = store if store is not None else ScanStore()
    app.state.frontend_origins = _frontend_origins()
    app.state.assistant = AssistantGateway(assistant_service)
    app.include_router(assistant_router(app.state.assistant))

    app.add_middleware(
        CORSMiddleware,
        allow_origins=app.state.frontend_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-AAST-Contract-Version", "X-Request-ID"],
    )

    @app.middleware("http")
    async def _contract_headers_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers["X-AAST-Contract-Version"] = CONTRACT_VERSION
        response.headers["X-Request-ID"] = req_id
        return response

    def _error_response(
        request: Request,
        status_code: int,
        code: str,
        message: str,
        details: list | None = None,
    ) -> JSONResponse:
        req_id = getattr(request.state, "request_id", None) or str(uuid.uuid4())
        payload = {
            "error": {
                "code": code,
                "message": message,
                "request_id": req_id,
                "details": details or [],
            }
        }
        res = JSONResponse(status_code=status_code, content=payload)
        res.headers["X-AAST-Contract-Version"] = CONTRACT_VERSION
        res.headers["X-Request-ID"] = req_id
        return res

    @app.exception_handler(HTTPException)
    async def _http_exception_handler(request: Request, exc: HTTPException):
        detail = exc.detail
        if isinstance(detail, dict):
            code = str(detail.get("code", f"HTTP_{exc.status_code}"))
            message = str(detail.get("message", "Request failed."))
            details = list(detail.get("details", []))
        else:
            code = f"HTTP_{exc.status_code}"
            message = str(detail) if detail else "Request failed."
            details = []
        return _error_response(request, exc.status_code, code, message, details)

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception):
        return _error_response(
            request,
            status_code=500,
            code="INTERNAL_SERVER_ERROR",
            message="An internal error occurred.",
            details=[],
        )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "contract_version": CONTRACT_VERSION}

    @app.get("/capabilities")
    async def capabilities() -> dict[str, object]:
        return {
            "contract_version": CONTRACT_VERSION,
            "realtime_ws": True,
            "ai_remediation": app.state.assistant.configured,
            "ai_prioritization": False,
            "topology_available": False,
        }

    @app.get("/topology")
    async def get_topology(request: Request):
        return _error_response(
            request,
            status_code=404,
            code="TOPOLOGY_UNAVAILABLE",
            message="Network topology is not available yet.",
            details=[],
        )

    @app.get("/scans", response_model=list[ScanSnapshotOut])
    async def list_scans() -> list[ScanSnapshotOut]:
        scan_store: ScanStore = app.state.store
        return scan_store.list_scans()

    @app.post("/scans", response_model=ScanSnapshotOut, status_code=202)
    async def create_scan(payload: CreateScanRequest, request: Request):
        if not payload.authorized:
            return _error_response(
                request,
                status_code=403,
                code="AUTHORIZATION_REQUIRED",
                message="Scan refused: explicit authorization is required.",
                details=[],
            )
        scan_store: ScanStore = app.state.store
        snap = await scan_store.create_and_start_scan(payload)
        return snap

    @app.get("/scans/{scan_id}", response_model=ScanSnapshotOut)
    async def get_scan(scan_id: str, request: Request):
        scan_store: ScanStore = app.state.store
        snap = scan_store.get_scan(scan_id)
        if not snap:
            return _error_response(
                request,
                status_code=404,
                code="SCAN_NOT_FOUND",
                message=f"Scan '{scan_id}' was not found.",
                details=[],
            )
        return snap

    @app.get("/scans/{scan_id}/report")
    async def get_scan_report(scan_id: str, request: Request):
        scan_store: ScanStore = app.state.store
        report = scan_store.get_report(scan_id)
        if report is None:
            return _error_response(
                request,
                status_code=404,
                code="SCAN_NOT_FOUND",
                message=f"Report for scan '{scan_id}' was not found.",
                details=[],
            )
        return report

    @app.websocket("/ws/scans/{scan_id}")
    async def scan_events_ws(websocket: WebSocket, scan_id: str) -> None:
        scan_store: ScanStore = app.state.store
        record = scan_store.get_record(scan_id)
        if record is None:
            await websocket.close(code=4404)
            return

        await websocket.accept()
        queue: asyncio.Queue[dict] = asyncio.Queue()

        async def _push(msg: dict) -> None:
            await queue.put(msg)

        record.subscribe(_push)
        try:
            await websocket.send_json(
                {
                    "event": "scan.snapshot",
                    "seq": record.snapshot.event_sequence,
                    "scan_id": scan_id,
                    "payload": record.snapshot.model_dump(),
                }
            )
            while True:
                msg = await queue.get()
                await websocket.send_json(msg)
        except WebSocketDisconnect:
            pass
        finally:
            record.unsubscribe(_push)

    return app


app = create_app()
