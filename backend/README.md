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
need separate review. Mohamed's scanner/CLI workflow is left unchanged.

## P5 assistant through P1

The integration candidate exposes the existing read-only assistant at
`POST /p5/assistant` and `POST /p5/assistant/stream`. The standalone P5 development
API remains available. Both use the same retrieval, redaction, citation checks,
response schemas, deterministic Markdown and approved-content SSE encoder.

```powershell
$env:P5_OLLAMA_MODEL = 'qwen2.5:7b' # choose an installed local model
$env:AAST_FRONTEND_ORIGINS = 'http://127.0.0.1:5174'
.\.venv\Scripts\python.exe -m uvicorn backend.app:app --host 127.0.0.1 --port 8000 --no-access-log
```

Ollama must already be running locally. `P5_OLLAMA_URL` optionally selects another
loopback HTTP address; the existing provider rejects external and cloud targets.
No configured model produces an explicit HTTP 503 unavailable state. The
`ai_remediation` capability means configured, not a health guarantee; model
connection and validation failures remain explicit on each request.

In the frontend, copy `.env.example` to `.env.local`, then restart Vite. API mode
uses P1 for scans and assistant by default. Explicit assistant URL overrides still
support the standalone P5 API. Backend findings and imported P4 findings can be
selected; demo findings remain excluded. Only ID/title/category/plugin metadata
is sent. Evidence, HTTP data, recommendation, scores and target are never sent.
Finding labels remain untrusted and guidance never confirms a vulnerability.

Transport limits: 16 KB body, 5-second body read, 45-second provider deadline,
50-second response deadline, two inference jobs, bounded response/stream bytes.
Stop/disconnect cancels result delivery. Blocking model calls may continue until
their provider deadline; their capacity slot stays occupied until they finish.
Only completely validated canonical content is streamed, never raw model tokens.
Request bodies, prompts and raw evidence are not logged by this adapter. Use the
loopback-only startup command above; this is not an authenticated production API.

The opt-in React/Ollama test accepts `P5_LIVE_API=http://127.0.0.1:8000/p5/assistant`
and `P5_LIVE_ARTIFACT_PATH` to save the result outside historical evaluation files.
Run it from `frontend/` with `npm exec -- vitest run src/test/assistant.live.test.tsx`.
The ordinary suite uses mocked providers and does not require Ollama.

## All-parts integration candidate

The local `integration/all-parts-20261214` candidate additionally contains the
replacement repository's P4 snapshot, Fael's P2 and Djelloul's standalone P3.
It is uncommitted pending review; existing `main` and contributor refs are intact.

P1's `backend/plugins.py` runs P2 port scan -> banner -> CVE correlation in order,
and exposes P2 CORS/Host-header plugins. DoS implementations are preserved but
excluded from automatic API execution. This does not certify their safety or
the accuracy of P2's heuristic/offline CVE matches and fixed demo EPSS values.

P3 source remains under its original `p3_web_recon 2/` folder. A private import
namespace adapts its `core` import without replacing the shared `core` module.
The P3 pipeline retains one request budget and runs crawler before subsequent
checks. Its loopback-only scope is preserved. Its observation IDs become evidence
labels; shared Finding UUIDs prevent duplicates. P3 has no computed CVSS: the
shared default score remains zero and the vector is blank, not an asserted score.
SQLi error signatures and reflected inert XSS canaries remain unconfirmed signals.
Command/NoSQL checks remain explicitly unimplemented. BeautifulSoup is required.

The main CLI remains Mohamed's implementation; the unified pipeline is exposed
through P1's API. The existing per-plugin orchestration deadline also bounds each
composite pipeline, so sufficiently slow scans can fail and retain only findings
from completed plugins. Persistent storage and production hardening are separate.
