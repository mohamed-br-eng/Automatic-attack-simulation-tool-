"""P1 transport for the existing read-only P5 assistant; no model logic here."""
import asyncio
import json
import os
import queue
import threading
import uuid

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse

from p5_rag.assistant import AssistantService
from p5_rag.dev_api import MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
from p5_rag.http_contract import to_response, validate_request
from p5_rag.providers import OllamaProvider, strict_json
from p5_rag.streaming import encode_event, result_events, MAX_STREAM_BYTES


def failure(status, code):
    # Never expose input, provider output or exception details.
    return JSONResponse({"error": {"code": code, "message": "Assistant request unavailable."}},
                        status_code=status, headers={"Cache-Control": "no-store"})


class AssistantGateway:
    def __init__(self, service=None, timeout=50):
        self.service = service
        self.timeout = timeout
        self.slots = threading.BoundedSemaphore(2)

    @property
    def configured(self):
        return self.service is not None or bool(os.environ.get("P5_OLLAMA_MODEL"))

    def work(self, value, cancelled, phases):
        try:
            service = self.service
            if service is None:
                service = AssistantService(OllamaProvider.from_env(timeout=45))
            result = service.answer(value["question"], value.get("finding"),
                                    cancelled=cancelled.is_set,
                                    progress=lambda phase: phases.put_nowait(phase))
            response = to_response(result, value["question"])
            if len(json.dumps(response, allow_nan=False).encode()) > MAX_RESPONSE_BYTES:
                return None
            return response
        except Exception:
            return None
        finally:
            # Cancellation cannot stop a blocking provider call. Keep its slot
            # reserved until that call actually exits, including on disconnect.
            self.slots.release()


def assistant_router(gateway):
    router = APIRouter()

    async def handle(request: Request, stream=False):
        # CORS controls browser reads; reject unwanted origins before generation.
        origins = request.headers.getlist("origin")
        if len(origins) > 1 or origins and origins[0] not in request.app.state.frontend_origins:
            return failure(403, "forbidden")
        hosts = request.headers.getlist("host")
        from urllib.parse import urlsplit
        try:
            host = urlsplit("http://" + hosts[0]) if len(hosts) == 1 else None
            if host is None or host.hostname not in {"localhost", "127.0.0.1", "::1"} or host.username or host.password:
                return failure(403, "forbidden")
            _ = host.port
        except ValueError:
            return failure(403, "forbidden")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return failure(415, "media_type")
        lengths = request.headers.getlist("content-length")
        if len(lengths) > 1:
            return failure(400, "invalid_request")
        if lengths:
            if not lengths[0].isascii() or not lengths[0].isdigit():
                return failure(400, "invalid_request")
            if len(lengths[0]) > 6 or int(lengths[0]) > MAX_REQUEST_BYTES:
                return failure(413, "too_large")
        try:
            body = bytearray()
            async with asyncio.timeout(5):
                async for chunk in request.stream():
                    body.extend(chunk)
                    if len(body) > MAX_REQUEST_BYTES:
                        return failure(413, "too_large")
            value = validate_request(strict_json(body.decode("utf-8")))
        except TimeoutError:
            return failure(408, "request_timeout")
        except (ValueError, TypeError, RecursionError):
            return failure(400, "invalid_request")
        if not gateway.configured:
            return failure(503, "unavailable")
        if not gateway.slots.acquire(blocking=False):
            return failure(503, "busy")
        cancelled, phases = threading.Event(), queue.Queue(maxsize=12)
        try:
            job = asyncio.get_running_loop().run_in_executor(None, gateway.work, value, cancelled, phases)
        except Exception:
            gateway.slots.release()
            return failure(503, "unavailable")
        if not stream:
            try:
                response = await asyncio.wait_for(asyncio.shield(job), gateway.timeout)
                if response is None:
                    return failure(502, "provider_error")
                status = {"invalid_input": 400, "unavailable": 503, "model_unavailable": 503,
                          "timeout": 504, "invalid_response": 502, "provider_error": 502,
                          "blocked_context": 500}.get(response["status"], 200)
                return JSONResponse(response, status_code=status, headers={"Cache-Control": "no-store"})
            except TimeoutError:
                return failure(504, "timeout")
            finally:
                cancelled.set()

        async def events():
            sequence, total = 0, 0
            request_id = str(uuid.uuid4())

            def frame(kind, payload):
                nonlocal sequence, total
                sequence += 1
                data = encode_event(request_id, sequence, kind, payload)
                total += len(data)
                if total > MAX_STREAM_BYTES:
                    raise ValueError("Stream limit")
                return data

            try:
                yield frame("status", {"phase": "accepted"})
                deadline = asyncio.get_running_loop().time() + gateway.timeout
                while True:
                    while not phases.empty():
                        yield frame("status", {"phase": phases.get_nowait()})
                    if job.done():
                        response = job.result()
                        if response is None:
                            yield frame("error", {"status": "provider_error", "message": "Validated response unavailable."})
                            yield frame("complete", {"status": "provider_error"})
                        else:
                            yield frame("status", {"phase": "preparing"})
                            for kind, payload in result_events(response):
                                yield frame(kind, payload)
                        return
                    if asyncio.get_running_loop().time() >= deadline:
                        yield frame("error", {"status": "timeout", "message": "Local assistant timed out."})
                        yield frame("complete", {"status": "timeout"})
                        return
                    yield b": keepalive\n\n"
                    await asyncio.sleep(0.1)
            finally:
                cancelled.set()

        return StreamingResponse(events(), media_type="text/event-stream", headers={
            "Cache-Control": "no-store, no-transform", "X-Accel-Buffering": "no",
            "X-Content-Type-Options": "nosniff",
        })

    @router.post("/p5/assistant")
    async def ask(request: Request):
        return await handle(request)

    @router.post("/p5/assistant/stream")
    async def stream(request: Request):
        return await handle(request, stream=True)

    return router
