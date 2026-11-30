# Sentinel streaming chat — local validation

Branch: `rag`. No commit, push, merge, PR or remote write was performed.

## Implementation

Centered responsive chat, independently scrollable transcript, compact auto-resizing composer, keyboard submission, Stop/Retry/New Chat, session-only history (20 turns), imported P4 metadata context, numbered citations and collapsible source/uncertainty/model details. Each question is independent; no history is submitted.

POST `/p5/assistant/stream` wraps the existing assistant, retrieval, redaction, provider, bounded completion and final DTO validators. The JSON route remains available. Progress is genuine; citation/section events are released only after whole-answer validation. No raw model tokens, new knowledge base or tool execution.

## Exact files changed in this streaming milestone

Modified (some were already uncommitted/untracked before this milestone):

- `frontend/.env.example`
- `frontend/README.md`
- `frontend/src/data/assistant-api.ts`
- `frontend/src/pages/assistant.tsx`
- `frontend/src/styles.css`
- `frontend/src/test/assistant.live.test.tsx`
- `frontend/src/test/assistant.test.tsx`
- `p5_rag/LOCAL_API.md`
- `p5_rag/assistant.py`
- `p5_rag/dev_api.py`

Added:

- `frontend/src/data/assistant-stream.ts`
- `frontend/src/test/assistant-stream.test.tsx`
- `frontend/src/test/stream-fixture.ts`
- `p5_rag/evaluation/stream-chat-e2e-2026-11-22.json`
- `p5_rag/evaluation/stream-chat-validation-2026-11-22.md`
- `p5_rag/streaming.py`
- `p5_rag/tests/test_streaming.py`

## SSE v1

Every event has `id: <UUID>:<sequence>` and `{version:"1.0",request_id,sequence,...payload}`. Status phases: accepted → applicable retrieving/generating/validating → preparing. Normal answered content: unique citations → description/remediation/verification sections → uncertainty → complete with full DTO. Clarification/abstention/error replace answer content for other statuses. Deadline/worker failures emit a safe error then matching complete without a DTO. The client rejects duplicates, wrong ordering/IDs, invalid sources, inconsistent final content, truncation and missing completion, and waits for clean EOF before completion. Full schemas: [LOCAL_API.md](../LOCAL_API.md#secure-streaming-chat-sse-v1).

## Security and preservation

Loopback/Host/exact-origin CORS, metadata allowlist, redaction before model invocation, canonical claim/source grounding, request/response limits, timeouts, read-only behavior, escaped text, no raw evidence/model/error logs and model replaceability are preserved. No scores, finding CWE assignments or scan confirmations are added. Cancellation checkpoints discard abandoned results; two inference slots remain held until actual work exits.

Baseline hashes confirm all other pre-existing `frontend/src` and `p5_rag` files were retained unchanged, including App/sidebar, dashboard tests, HTTP schemas, provider, retrieval, redaction, corpus, original tests/evaluations and earlier E2E artifacts. `git diff --exit-code HEAD -- core plugins reporting scoring tests requirements.txt pytest.ini` passed. No P1–P4 or shared contract edits.

## Verification

- `python -m unittest discover -s p5_rag/tests -q`: **115 passed** (105 existing + 10 streaming).
- `python -m pytest -q`: **23 passed** using isolated temporary pinned test dependencies; two existing pytest cache-permission warnings.
- `python -m p5_rag check`: 8 entries / 17 sources valid.
- `python -m p5_rag evaluate`: **27/27 passed**.
- `python -m p5_rag evaluate-assistant`: **14/14 passed**, mocked-provider evaluations.
- `npm test -- --reporter=dot`: **77 passed**, one opt-in live test skipped normally.
- `npm run lint`: passed, zero lint errors/warnings.
- `npm run build`: passed, with existing upstream Zod comment annotations and >500 KB bundle advisory.
- Live test: **1 passed**, real React/jsdom P4 import → POST SSE API → installed Ollama `qwen2.5:7b` → validated chat answer, about **3.77 seconds**. [Machine-readable artifact](stream-chat-e2e-2026-11-22.json). No mock provider was used.
- Native Edge: second independent SSRF question answered by real local Ollama; citation click expanded/focused the correct official reference. Desktop and 390 × 844 mobile rendering reviewed; viewport restored. The native check is separate from the React/jsdom imported-finding E2E.
- Git whitespace and protected-module checks passed.

## Limitations and local runtime

No safe conversational memory: repeat the vulnerability/context for each follow-up. Corpus coverage remains eight topics; no evidence assessment or vulnerability confirmation. Redaction is heuristic, source content is manually reviewed, and citations do not independently prove a diagnosis. In-flight synchronous Ollama inference may continue after Stop until its timeout; delivery is cancelled and the result discarded. This localhost development server is not authenticated for multi-user production.

The P5 API is running locally at `127.0.0.1:8765` for frontend origin `http://127.0.0.1:5174`; existing Vite/Ollama processes were retained. Startup/configuration/protocol details are in [LOCAL_API.md](../LOCAL_API.md).

## Exact local Git status

```text
 M frontend/.env.example
 M frontend/README.md
 M frontend/src/App.tsx
 M frontend/src/pages/assistant.tsx
 M frontend/src/styles.css
 M frontend/src/test/dashboard.test.tsx
 M p5_rag/ASSISTANT.md
 M p5_rag/README.md
 M p5_rag/assistant.py
?? frontend/src/data/assistant-api.ts
?? frontend/src/data/assistant-stream.ts
?? frontend/src/test/assistant-stream.test.tsx
?? frontend/src/test/assistant.live.test.tsx
?? frontend/src/test/assistant.test.tsx
?? frontend/src/test/fixtures/assistant-finding-response.json
?? frontend/src/test/fixtures/assistant-response.json
?? frontend/src/test/stream-fixture.ts
?? p5_rag/LOCAL_API.md
?? p5_rag/dev_api.py
?? p5_rag/evaluation/dev-api-e2e-2026-11-22.json
?? p5_rag/evaluation/stream-chat-e2e-2026-11-22.json
?? p5_rag/evaluation/stream-chat-validation-2026-11-22.md
?? p5_rag/http_contract.py
?? p5_rag/streaming.py
?? p5_rag/tests/test_dev_api.py
?? p5_rag/tests/test_streaming.py
```
