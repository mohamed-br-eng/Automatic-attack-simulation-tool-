# Sentinel chat presentation and response quality — local validation

Branch: `rag`. All work remains local. No commit, push, merge, pull request,
branch switch, reset or remote history operation was performed.

## UI

Flowing safe Markdown on the conversation surface, a compact header, one transcript
scroll region, an anchored auto-resizing composer, subtle user bubbles and an
icon/collapsed references/details toolbar. Repeated general labels, success ticks,
request labels for general questions and long composer instructions are removed.
Finding-specific guidance remains explicitly unconfirmed. Model/uncertainty/source
metadata stays intact behind accessible disclosures. Code blocks and responses
have copy controls. New Chat, Stop, retry, keyboard handling and near-bottom
scroll behavior are retained; no conversation history is sent or persisted.

## Response quality and grounding

The previous brief answers came from terse source claims, minimal claim selection
and a composer that omitted explanation from ordinary fix answers. Four existing
entries (SQL injection, IDOR, SSRF, XSS) now contain reviewed explanations, rationale,
practical boundaries and verification guidance. Two short attributed OWASP code
excerpts are included; no model-generated examples were accepted. The corpus remains
8 topics / 17 sources, with unchanged concept mappings and preserved license notes.

`canonical-markdown-v2` includes explanation in ordinary remediation answers,
keeps explicit brief definitions concise and recognizes verification-first and
example requests. V1 and no-Markdown legacy DTOs are still validated. The model
selects claim IDs/source IDs under the existing strict validator; the v4 prompt
requests relevant depth. It never supplies unrestricted user-facing prose. Final
Markdown is deterministically composed and checked for exact canonical equality.

Status and audit events precede approved Markdown SSE events; every fragment must
extend the expected canonical representation. Complete-event/EOF, cancellation,
timeout and invalid-stream checks remain. No raw Ollama tokens are streamed.
Redaction, metadata allowlists, source validation, read-only behavior, localhost,
CORS, request limits and bounded worker behavior are unchanged. There is no new
backend architecture, shared contract, scan execution, AI routing or anomaly model.

## Test results

- P5 unit/API/stream/security/Markdown/quality tests: **134 passed**.
- Frontend: **107 passed**, one opt-in real-model test skipped normally.
- Shared Python regressions: **23 passed** using isolated temporary test tools.
- Corpus validation: 8 entries and 17 sources valid.
- Existing retrieval evaluations: **27/27 passed**.
- Existing mocked-provider assistant evaluations: **14/14 passed**.
- New synthetic quality rubric with canonical fixture provider: **10/10 passed**.
- Same question rubric with installed real `qwen2.5:7b`: **10/10 passed**.
- ESLint: passed. TypeScript/Vite production build: passed. Existing upstream Zod
  annotation and >500 KB entry-chunk advisories remain; Markdown is lazy-loaded.
- Real React/jsdom import of the P4 fixture, selected IDOR metadata → local HTTP
  SSE API → real Ollama → rendered and copied Markdown: **1 passed**.
- Protected-module diff and Git whitespace checks: passed.

The quality rubric checks exact canonical claims/citations, required substantive
concepts, focus, broad length ranges, non-repetition, example support, finding
references and correct abstention. It does not independently prove semantic source
entailment or guarantee future model behavior. Word count is not its sole metric.

Live imported-IDOR E2E elapsed time: **4.19 seconds**.

| Live case | Status | Words | Rubric |
| --- | --- | ---: | --- |
| sql-brief | answered | 52 | Passed |
| sql-fix | answered | 230 | Passed |
| sql-detail | answered | 263 | Passed |
| sql-verify | answered | 46 | Passed |
| idor-definition | answered | 55 | Passed |
| ssrf-prevention | answered | 238 | Passed |
| xss-examples | answered | 232 | Passed |
| unknown | abstained | 9 | Passed |
| ambiguous | clarification_required | 13 | Passed |
| imported-idor | answered | 200 | Passed |

Native Edge confirmed the expanded real SQL answer, compact controls and no success
labels. Responsive DOM measurements showed page dimensions equal viewport dimensions,
composer inside the viewport and transcript-only scrolling for the long mobile
answer. Recorded CSS widths: mobile 433 px, desktop 2124 px; temporary viewport
overrides were restored. Two screenshot captures timed out, so no final-layout
screenshot is claimed. The older hot-reloaded tab retained a stale transport;
a fresh preview succeeded without erasing that older conversation.

Artifacts: [live quality](quality-live-2026-11-22.json),
[fixture quality](quality-fixture-2026-11-22.json),
[real React import/SSE/Ollama](quality-chat-e2e-2026-11-22.json),
[browser geometry](quality-browser-layout-2026-11-22.json).
Earlier non-stream, section-chat and initial Markdown E2E artifacts were preserved.

## Knowledge provenance

Reviewed official OWASP SQL Injection Prevention, IDOR Prevention, SSRF Prevention
and XSS Prevention pages, plus the corresponding MITRE CWE definitions. Source
reviewed sections/notes and dates are in `data/sources.json`; unknown publication
or update dates remain null. [DATA_NOTICES.md](../DATA_NOTICES.md) records adaptation,
CC BY-SA attribution, MITRE terms and the exact source sections for the JDBC and
textContent excerpts. No unverified CWE assignment or new scan data is added.

## Files modified in this combined Markdown and quality work

This manifest compares the start-of-Markdown-task file hashes, preserving all
other existing local work. Some listed files were already untracked/uncommitted.

- `frontend/README.md`
- `frontend/package-lock.json`
- `frontend/package.json`
- `frontend/src/data/assistant-api.ts`
- `frontend/src/data/assistant-stream.ts`
- `frontend/src/pages/assistant.tsx`
- `frontend/src/styles.css`
- `frontend/src/test/assistant-stream.test.tsx`
- `frontend/src/test/assistant.live.test.tsx`
- `frontend/src/test/assistant.test.tsx`
- `frontend/src/test/stream-fixture.ts`
- `frontend/tsconfig.tsbuildinfo`
- `p5_rag/DATA_NOTICES.md`
- `p5_rag/LOCAL_API.md`
- `p5_rag/assistant.py`
- `p5_rag/data/entries.json`
- `p5_rag/data/sources.json`
- `p5_rag/dev_api.py`
- `p5_rag/http_contract.py`
- `p5_rag/streaming.py`

## Files added

- `frontend/src/components/assistant-markdown.tsx`
- `frontend/src/data/assistant-markdown.ts`
- `frontend/src/test/assistant-markdown.test.tsx`
- `frontend/src/test/fixtures/assistant-markdown-response.json`
- `frontend/src/test/fixtures/assistant-quality-response.json`
- `p5_rag/evaluation/chat-quality-validation-2026-11-22.md`
- `p5_rag/evaluation/markdown-chat-e2e-2026-11-22.json`
- `p5_rag/evaluation/quality-browser-layout-2026-11-22.json`
- `p5_rag/evaluation/quality-chat-e2e-2026-11-22.json`
- `p5_rag/evaluation/quality-fixture-2026-11-22.json`
- `p5_rag/evaluation/quality-live-2026-11-22.json`
- `p5_rag/evaluation/quality_cases.json`
- `p5_rag/markdown.py`
- `p5_rag/quality_evaluate.py`
- `p5_rag/tests/test_markdown.py`
- `p5_rag/tests/test_quality.py`

No changes were made to P1–P4, shared Finding/report/scoring contracts, or the
existing retrieval/redaction/provider implementation. App/navigation and earlier
local work outside this manifest were retained.

## Remaining limitations

Eight-topic coverage; the four unexpanded topics retain shorter guidance. Intent
selection is lexical; source entailment is manually reviewed; model abstention or
claim-selection variability can still occur outside the tested cases. Examples
are limited to reviewed JDBC and textContent fragments, not arbitrary requested
languages or complete drop-in applications. No finding evidence is assessed and
no vulnerability, remediation success, risk score or CWE assignment is confirmed.
Redaction remains heuristic. In-flight Ollama work can continue under its bounded
timeout after delivery is cancelled. The localhost API is a development service,
not an authenticated multi-user deployment. Refresh or open a fresh tab after
protocol changes during Vite hot reload; history is intentionally memory-only.

The production npm audit reported zero advisories. The full audit reports the
existing Vitest/mocker/tinypool development chain (one moderate and two critical
package findings); no unrelated force/major upgrade was applied.

The API is running at `127.0.0.1:8765` for frontend origin `http://127.0.0.1:5174`.
See [LOCAL_API.md](../LOCAL_API.md#chat-polish-and-response-depth-milestone-current)
for setup, schemas and commands.

## Exact local Git status

```text
 M frontend/.env.example
 M frontend/README.md
 M frontend/package-lock.json
 M frontend/package.json
 M frontend/src/App.tsx
 M frontend/src/pages/assistant.tsx
 M frontend/src/styles.css
 M frontend/src/test/dashboard.test.tsx
 M p5_rag/ASSISTANT.md
 M p5_rag/DATA_NOTICES.md
 M p5_rag/README.md
 M p5_rag/assistant.py
 M p5_rag/data/entries.json
 M p5_rag/data/sources.json
?? frontend/src/components/assistant-markdown.tsx
?? frontend/src/data/assistant-api.ts
?? frontend/src/data/assistant-markdown.ts
?? frontend/src/data/assistant-stream.ts
?? frontend/src/test/assistant-markdown.test.tsx
?? frontend/src/test/assistant-stream.test.tsx
?? frontend/src/test/assistant.live.test.tsx
?? frontend/src/test/assistant.test.tsx
?? frontend/src/test/fixtures/assistant-finding-response.json
?? frontend/src/test/fixtures/assistant-markdown-response.json
?? frontend/src/test/fixtures/assistant-quality-response.json
?? frontend/src/test/fixtures/assistant-response.json
?? frontend/src/test/stream-fixture.ts
?? p5_rag/LOCAL_API.md
?? p5_rag/dev_api.py
?? p5_rag/evaluation/chat-quality-validation-2026-11-22.md
?? p5_rag/evaluation/dev-api-e2e-2026-11-22.json
?? p5_rag/evaluation/markdown-chat-e2e-2026-11-22.json
?? p5_rag/evaluation/quality-browser-layout-2026-11-22.json
?? p5_rag/evaluation/quality-chat-e2e-2026-11-22.json
?? p5_rag/evaluation/quality-fixture-2026-11-22.json
?? p5_rag/evaluation/quality-live-2026-11-22.json
?? p5_rag/evaluation/quality_cases.json
?? p5_rag/evaluation/stream-chat-e2e-2026-11-22.json
?? p5_rag/evaluation/stream-chat-validation-2026-11-22.md
?? p5_rag/http_contract.py
?? p5_rag/markdown.py
?? p5_rag/quality_evaluate.py
?? p5_rag/streaming.py
?? p5_rag/tests/test_dev_api.py
?? p5_rag/tests/test_markdown.py
?? p5_rag/tests/test_quality.py
?? p5_rag/tests/test_streaming.py
```
