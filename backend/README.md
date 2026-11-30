# Local backend development

Run commands from the repository root. Python 3.13 was used for verification.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
$env:AAST_FRONTEND_ORIGINS = 'http://127.0.0.1:5174'
.\.venv\Scripts\python.exe -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

`backend/requirements.txt` installs the API runtime and JSON/HTML reporting
dependencies without requiring PDF system libraries. Existing root requirements
remain available for P4 PDF support and Python tests. To install test packages:

```powershell
.\.venv\Scripts\python.exe -m pip install pytest==8.3.2 pytest-asyncio==0.23.8 respx==0.21.1
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

The frontend Zod compatibility regression additionally requires Node and installed
frontend dependencies. Use `npm ci` inside `frontend/` before running it.
`tests/test_p1_frontend_http.py` starts a temporary loopback API with synthetic
stored reports and loads the unchanged frontend HTTP adapter through Vite. It
checks completed/failed payloads, topology unavailability, CORS, missing scans
and request cancellation. It executes no attack plugins and shuts down its
temporary API and Vite servers after the check.

`AAST_FRONTEND_ORIGINS` is a comma-separated list of exact local HTTP(S) origins,
without trailing paths, wildcards, credentials or query strings. When omitted,
localhost and 127.0.0.1 on ports 5173 and 3000 remain allowed. An empty setting
disables cross-origin access. Configuration is read when the application is created.

Select `VITE_DATA_SOURCE=api` and `VITE_API_BASE_URL=http://127.0.0.1:8000` in the
frontend environment when performing the later dashboard integration check.

## Lifecycle and compatibility

- Startup imports the existing P4 plugin package for registration only. It does
  not run plugins. Register future approved packages explicitly; importing every
  package automatically could enable unintended attack capabilities.
- Scan launch still requires explicit authorization and the existing ethics gate.
- Empty registries fail instead of reporting successful empty coverage.
- Plugin failures/timeouts mark scans failed. Findings from successful plugins
  remain retrievable; `error` explains incomplete coverage without raw exceptions.
- Reports remain validated `ReportOut` models through queued, completed and failed
  states. The report endpoint always returns the P4 JSON structure.
- A scan with no error omits `error` in HTTP and WebSocket serialization, matching
  P5's optional-string field. Progress and lifecycle timestamps remain nullable.

## Limits

This remains a local development service with in-memory storage, no user
authentication, no global scan admission limit, and no durable event replay.
CORS is not authentication. Keep it bound to loopback. The existing orchestrator
uses the context timeout as the whole-plugin timeout; long plugin runs can time
out even when individual requests are healthy. Such failures are now visible.
WebSocket backpressure/disconnect handling and production deployment hardening
need separate review. RAG and the Ollama assistant remain on the local `rag`
branch and are not part of this backend fix branch yet.
