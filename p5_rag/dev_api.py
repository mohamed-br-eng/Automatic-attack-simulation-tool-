"""Loopback-only P5 development API. No P1 routes, scanners, database or logging."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import queue
import socket
import threading
import time
import uuid
from urllib.parse import urlsplit

from .assistant import AssistantService, AssistantCancelled
from .http_contract import to_response, validate_request
from .providers import OllamaProvider, strict_json
from .validation import require
from .streaming import encode_event, result_events, MAX_STREAM_BYTES

MAX_REQUEST_BYTES = 16_384
MAX_RESPONSE_BYTES = 128_000


class DevelopmentServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 8

    def __init__(self, address, service, frontend_origin="http://127.0.0.1:5173"):
        require(address[0] in {"127.0.0.1", "localhost"}, "Development API must bind to IPv4 loopback")
        origin = urlsplit(frontend_origin)
        require(origin.scheme == "http" and origin.hostname in {"127.0.0.1", "localhost"}
                and origin.port is not None and not origin.username and not origin.password
                and not origin.path and not origin.query and not origin.fragment, "Set one exact local frontend origin")
        self.frontend_origin, self.service = frontend_origin, service
        self.read_timeout = 5
        self.workers = threading.BoundedSemaphore(4)
        self.model_jobs = threading.BoundedSemaphore(2)
        self.stream_timeout = 50
        self.heartbeat_interval = .5
        super().__init__(("127.0.0.1", address[1]), Handler)

    def process_request(self, request, client_address):
        # Bound all handler threads, including slow request-body readers.
        if not self.workers.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.workers.release()

    def handle_error(self, request, client_address):
        pass  # Never print tracebacks/request payloads from worker failures.


class Handler(BaseHTTPRequestHandler):
    server: DevelopmentServer
    server_version = "P5Local"

    def setup(self):
        super().setup()
        self.connection.settimeout(self.server.read_timeout)

    def log_message(self, *_):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": {"code": "http_error", "message": "Invalid HTTP request."}})

    def reply(self, status, value):
        body = json.dumps(value, ensure_ascii=True, allow_nan=False).encode("utf-8")
        if len(body) > MAX_RESPONSE_BYTES:
            status, body = 500, b'{"error":{"code":"internal_error","message":"Assistant response unavailable."}}'
        self.send_response(status)
        if self.headers.get("Origin") == self.server.frontend_origin:
            self.send_header("Access-Control-Allow-Origin", self.server.frontend_origin)
        self.send_header("Vary", "Origin")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if self.command == "OPTIONS" and status == 200:
            self.send_header("Access-Control-Allow-Methods", "POST")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def fail(self, code, reason):
        messages = {"invalid_request": "Supply a valid question and selected finding metadata.",
                    "forbidden": "Request origin or host is not allowed.", "not_found": "Route not found.",
                    "too_large": "Request exceeds the 16 KB limit.", "media_type": "Use application/json.",
                    "request_timeout": "Request body timed out.", "internal_error": "Assistant response unavailable."}
        self.reply(code, {"error": {"code": reason, "message": messages[reason]}})

    def allowed(self):
        host = self.headers.get("Host")
        origin = self.headers.get("Origin")
        if (host not in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
                or len(self.headers.get_all("Host", [])) != 1
                or len(self.headers.get_all("Origin", [])) > 1
                or origin is not None and origin != self.server.frontend_origin):
            self.fail(403, "forbidden")
            return False
        return True

    def do_OPTIONS(self):
        if not self.allowed(): return
        if self.path not in {"/p5/assistant", "/p5/assistant/stream"}: return self.fail(404, "not_found")
        if (self.headers.get("Access-Control-Request-Method") != "POST"
                or {s.strip().lower() for s in self.headers.get("Access-Control-Request-Headers", "").split(",") if s.strip()} - {"content-type"}):
            return self.fail(403, "forbidden")
        self.reply(200, {})

    def do_GET(self):
        if not self.allowed(): return
        if self.path != "/health": return self.fail(404, "not_found")
        self.reply(200, {"service": "p5-local-assistant", "status": "ready"})

    def do_POST(self):
        if not self.allowed(): return
        if self.path not in {"/p5/assistant", "/p5/assistant/stream"}: return self.fail(404, "not_found")
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return self.fail(415, "media_type")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or self.headers.get("Transfer-Encoding"):
            return self.fail(400, "invalid_request")
        if len(lengths[0]) > 6: return self.fail(413, "too_large")
        size = int(lengths[0])
        if size > MAX_REQUEST_BYTES: return self.fail(413, "too_large")
        try:
            body = self.rfile.read(size)
            require(len(body) == size, "Incomplete body")
            request = validate_request(strict_json(body.decode("utf-8")))
        except (socket.timeout, TimeoutError):
            return self.fail(408, "request_timeout")
        except (ValueError, TypeError, RecursionError):
            return self.fail(400, "invalid_request")
        if not self.server.model_jobs.acquire(blocking=False):
            return self.reply(503, {"error": {"code": "busy", "message": "Local assistant is busy. Try again shortly."}})
        if self.path == "/p5/assistant/stream":
            return self.stream_answer(request)
        try:
            response = to_response(self.server.service.answer(request["question"], request.get("finding")), request["question"])
            status = {"invalid_input": 400, "unavailable": 503, "model_unavailable": 503,
                      "timeout": 504, "invalid_response": 502, "provider_error": 502, "blocked_context": 500}.get(response["status"], 200)
            self.reply(status, response)
        except Exception:
            self.fail(500, "internal_error")
        finally:
            self.server.model_jobs.release()

    def stream_answer(self, request):
        cancelled, events = threading.Event(), queue.Queue(maxsize=12)
        request_id, sequence, total = str(uuid.uuid4()), 0, 0

        def work():
            try:
                value = self.server.service.answer(request["question"], request.get("finding"),
                    progress=lambda phase: events.put_nowait(("phase", phase)), cancelled=cancelled.is_set)
                if not cancelled.is_set():
                    value = to_response(value, request["question"])  # Final DTO validation before ANY content.
                    events.put_nowait(("result", value))
            except AssistantCancelled:
                pass
            except Exception:
                if not cancelled.is_set(): events.put_nowait(("failure", "provider_error"))
            finally:
                self.server.model_jobs.release()  # Held until inference actually ends.

        def emit(event, payload):
            nonlocal sequence, total
            sequence += 1
            frame = encode_event(request_id, sequence, event, payload)
            total += len(frame)
            if total > MAX_STREAM_BYTES: raise OSError("Stream limit")
            self.wfile.write(frame)
            self.wfile.flush()

        started = False
        try:
            self.send_response(200)
            if self.headers.get("Origin") == self.server.frontend_origin:
                self.send_header("Access-Control-Allow-Origin", self.server.frontend_origin)
            for key, value in (("Vary", "Origin"), ("Content-Type", "text/event-stream; charset=utf-8"),
                               ("Cache-Control", "no-store, no-transform"), ("X-Accel-Buffering", "no"),
                               ("X-Content-Type-Options", "nosniff"), ("Connection", "close")):
                self.send_header(key, value)
            self.end_headers()
            self.close_connection = True
            emit("status", {"phase": "accepted"})
            threading.Thread(target=work, daemon=True, name="p5-assistant-job").start()
            started = True
            deadline = time.monotonic() + self.server.stream_timeout
            while not cancelled.is_set():
                if time.monotonic() >= deadline:
                    emit("error", {"status": "timeout", "message": "Local assistant timed out."})
                    emit("complete", {"status": "timeout"})
                    return
                try:
                    kind, value = events.get(timeout=self.server.heartbeat_interval)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()  # Detect disconnected clients while Ollama is busy.
                    continue
                if kind == "phase":
                    emit("status", {"phase": value})
                elif kind == "result":
                    emit("status", {"phase": "preparing"})
                    for event, payload in result_events(value): emit(event, payload)
                    return
                else:
                    emit("error", {"status": "provider_error", "message": "Local assistant could not prepare a validated response."})
                    emit("complete", {"status": "provider_error"})
                    return
        except OSError:
            pass  # No raw input/model/exception logging on disconnect.
        finally:
            cancelled.set()
            if not started: self.server.model_jobs.release()


def main(argv=None):
    parser = argparse.ArgumentParser(description="P5 local development assistant API; no shared backend endpoints")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--frontend-origin", default="http://127.0.0.1:5173")
    parser.add_argument("--model")
    parser.add_argument("--timeout", type=float, default=45)
    args = parser.parse_args(argv)
    server = None
    try:
        require(1 <= args.port <= 65535 and 0 < args.timeout <= 45, "Invalid API configuration")
        provider = OllamaProvider.from_env(model=args.model, timeout=args.timeout)
        server = DevelopmentServer(("127.0.0.1", args.port), AssistantService(provider), args.frontend_origin)
        print(f"P5 development API listening on http://127.0.0.1:{args.port}; read-only; no request logging.", flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError):
        print("P5 API configuration or startup failed. Check the local port, origin and model settings.")
        return 2
    finally:
        if server: server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
