# P5 · Sentinel dashboard

React + strict TypeScript + Vite dashboard for the Automatic Attacks Simulation Tool. P5 frontend code is contained in `frontend/`. Shared Python models, reporting, scoring and attack plugins remain maintained by their respective owners.

## Run locally

Use Node 22.12+ (tested with 22.16) and npm 10+. From `frontend/`:

```powershell
npm ci
npm run dev
```

Open the local address printed by Vite, normally <http://127.0.0.1:5173>. No Python service, database, AI account, or environment file is needed for demo mode. Dependencies must be installed once; runtime uses system fonts and no external assets.

```powershell
npm run build
npm run lint
npm test
npm run preview
```

`build` typechecks strict TypeScript and writes `dist/`. Deployments must serve `index.html` for unknown application routes so React Router deep links work. Build-time variables beginning with `VITE_` are public: never place secrets there.

## Features

- Responsive dark layout, mobile navigation, keyboard focus indicators, skip link, semantic tables and labeled form controls.
- Overview statistics, compact stacked severity bar and OWASP category chart (Recharts), priority review ordered by reported severity then CVSS.
- Scan history with status/progress, scan context, chronological timeline, and findings scoped to each scan.
- Searchable findings with severity, OWASP, target and data-source filters, including CVSS / EPSS sorting, pagination and detail views for evidence, requests, responses, remediation, vector, score and EPSS.
- Local JSON import for P4 reports, Zod validation and actionable errors. Rejected imports do not alter existing results. HTML in evidence is rendered as inert text.
- P3 adapter with editable JSON mapping and nested field paths. This is provisional until P3 supplies its format.
- React Flow topology renderer when an API supplies nodes and edges; an explicit unavailable state otherwise. No invented network connections.
- Functional read-only AI assistant through the separate P5 local API: general questions, selected P4-import finding labels, cited answer sections, uncertainty, cancellation and explicit error states. Risk prioritization and anomaly detection remain unavailable.
- TanStack Query loading, retry, refresh and failure handling, plus separate mock/HTTP implementations of `DashboardApi`.

Demo mode has four static scan fixtures with explicit source labels. They do not launch scans or progress in real time. Overview totals include all loaded scans and imported snapshots; the same vulnerability in two scans counts twice. Imported snapshots remain labeled `p4` or `p3` and are distinguishable from demo results.

## Import P4 JSON

Choose **Report imports → P4 → Choose a JSON report**. A real fixture generated directly from the current `ReportBuilder` is committed at `src/test/fixtures/p4-report.json`; use it immediately or generate a report from the repository root:

```powershell
python -m reporting.demo
```

Then select `reports/demo.json`. This Python command needs the repository's dependencies; the frontend itself does not. Import is limited to 10 MB and 20,000 findings per file. Files are read in the browser, not uploaded or saved to localStorage. Imports are in memory and disappear on refresh. Each import receives a UI-local scan key; `meta.scan_id` and original finding IDs remain intact, including when separate reports contain the same finding ID.

The adapter accepts `meta`, `summary`, `findings` from `reporting/report.py`. It validates required contract fields, scores in 0–10, EPSS in 0–1 or null, offset-aware ISO timestamps, enum severities, unique IDs within a report, summary counts and posture. Optional Python fields get the dataclass defaults if absent. Unknown extension fields are ignored by Zod; they are not displayed. It does not parse or recalculate CVSS vectors: P4 currently accepts empty strings and the existing tests include a shortened example vector.

## P3 configuration

Choose P3 in the import form. Edit `itemsPath`, `fields`, and `severityMap`. Paths are dot-separated and read own object properties only. Required fields are `id`, `title`, `category`, `severity`, `evidence`, `recommendation`, and `timestamp`; map optional `target`, `plugin`, `request`, `response`, `cvss_vector`, `cvss_score`, `epss` if available. IDs and timestamps are never fabricated for findings. Unknown or invalid severities fail validation. No P3 schema has been assumed to be final.

The upload filename becomes the provisional report ID; report generation time is the import time, not a scan or finding timestamp. Missing target remains blank until supplied by finding data or the eventual backend.

## API integration

See [INTEGRATION.md](./INTEGRATION.md) for actual inspected contracts, missing fields and the P1 checklist. To select the prepared HTTP implementation, copy `.env.example` to `.env.local`, set `VITE_DATA_SOURCE=api`, set `VITE_API_BASE_URL`, and restart Vite. A backend failure is shown explicitly; it never silently switches to mock data. The HTTP implementation is an integration proposal and is not claimed to match an existing FastAPI service.

Only read operations are implemented. No scan launch, shared backend endpoints, authorization gate, database access or scoring changes are included. The existing `Context.ethics_gate` remains P1's responsibility. The P5-owned local assistant API is separate from P1's backend architecture; see [local assistant setup](../p5_rag/LOCAL_API.md).

## Source map

| Location                                  | Purpose                                                                     |
| ----------------------------------------- | --------------------------------------------------------------------------- |
| `src/data/schema.ts`                      | Frontend-owned Zod schemas and inferred types                               |
| `src/data/adapters.ts`                    | P4/P3 conversion and finding selection                                      |
| `src/data/api.ts`, `mock.ts`, `store.tsx` | Transport boundary, fixtures, query and import state                        |
| `src/pages/`                              | Overview, scan history/detail, findings/detail, reports, assistant, network |
| `src/components/`                         | Reusable states, findings table, shadcn-style source components             |
| `src/test/`                               | Adapter/API and user workflow tests, real P4 export fixture                 |
| `src/styles.css`                          | Tailwind v4 entry, theme and responsive layout                              |

Button and Input are locally owned shadcn/ui source components using Radix Slot, CVA, clsx and tailwind-merge; `components.json` and the `@/` alias support further shadcn additions. Upstream attribution is in `THIRD_PARTY_NOTICES.md`. Setup references: [Vite](https://vite.dev/guide/), [Tailwind Vite integration](https://tailwindcss.com/docs/installation/using-vite), [shadcn Button](https://ui.shadcn.com/docs/components/radix/button).

Git workflow: current local feature branch `rag`. No push, PR, merge, or remote write is authorized by this document.

## Original dashboard verification

Validated locally on 22 November 2026:

- `npm run build`: passed, including strict TypeScript. Rollup emitted two upstream Zod comment-annotation warnings; output was generated successfully.
- `npm run lint`: passed with zero errors and zero warnings.
- `npm test`: 34 tests passed (22 adapter/API cases, 12 dashboard workflows). Includes actual P4 export compatibility, invalid reports, nested P3 mappings, filtering/sorting, import recovery, inert HTML evidence, disabled AI, API errors, mobile keyboard navigation, source-scoped chart consistency, target filters and pagination.
- From repository root, `frontend/.venv/Scripts/python.exe -m pytest -q`: all 23 existing Python tests passed. This ignored local virtual environment contains only test dependencies; no Python source or dependency files were changed.
- Browser review at desktop and 390 × 844 mobile dimensions: checked overview, charts, mobile menu, and page width. Fixed overflow from hidden table headings and mobile chart sizing. Desktop viewport restored afterward.
- `git diff --exit-code HEAD -- core plugins reporting scoring tests requirements.txt pytest.ini`: passed, confirming teammates' tracked source and tests are unchanged.

Current limitations: imported history is in memory; API paths remain a documented proposal; demo progress is static; topology and the assistant require their respective services. The assistant is general guidance and does not confirm findings.

## Analyst workstation redesign

The overview now puts priority findings above compact charts and operational metrics. The charcoal / teal visual system is shared by all routes, with compact headers, an understated sidebar, 4px radii and monospace technical fields. Finding tables show severity, vulnerability, target, CVSS, EPSS, plugin plus data provenance, and observation time. The overview source selector scopes metrics, charts, priority findings and recent scans to the same loaded reports.

The existing Finding schema has no CWE field, so a CWE filter is not exposed. No missing vulnerability metadata is fabricated.

## Local assistant integration

See [LOCAL_API.md](../p5_rag/LOCAL_API.md) for the complete setup, P5 transport
schemas, size/time limits, local-origin configuration, tests and limitations.
Start the API from the repository root with `python -m p5_rag.dev_api --model
qwen2.5:7b`; then start Vite on `http://127.0.0.1:5173`. If Vite selects a different
port, pass that exact origin to `--frontend-origin`. No request is sent until you
press **Ask assistant**. A stopped API is shown as unavailable; no AI mock fallback
is used. Browser imports remain in memory. Only the selected finding's ID, title,
category and plugin are posted to the local API on explicit submission; whole
reports, evidence, HTTP data and scores stay in the browser.

`VITE_ASSISTANT_API_URL` is an independent full endpoint (or same-origin relative
route) so P1 can later supply a route without changing the UI. It must not point
to Ollama. `VITE_ASSISTANT_TIMEOUT_MS` defaults to 55000. These public build-time
variables contain no credentials. See the adapter in `src/data/assistant-api.ts`.
The UI renders validated plain text and approved source URLs; it never renders
raw model Markdown/HTML or new CVSS, EPSS or CWE assignments.

Milestone verification: all 52 regular frontend tests, build and lint passed;
see LOCAL_API.md for the complete Python/API and evaluation results. A separate
opt-in live React integration test uses real HTTP/Ollama and the P4 fixture:

```powershell
$env:P5_LIVE_API = 'http://127.0.0.1:8765/p5/assistant'
npx vitest run src/test/assistant.live.test.tsx
Remove-Item Env:P5_LIVE_API
```

The normal suite skips this live test and needs no model. Live streaming test results are
written to `p5_rag/evaluation/stream-chat-e2e-2026-11-22.json`; the earlier JSON
artifact is retained. A separate native Edge
check verified the general-question flow and displayed citations; the native
file-upload flow could not be completed by the automation helper, so imported
finding end-to-end verification is explicitly a React/jsdom test with real network.

## Streaming chat

The assistant now keeps an in-memory session of up to 20 independent turns, with
an auto-resizing composer, Enter/Shift+Enter controls, Stop, Retry and New Chat.
Numbered citations open collapsible official references. Source-backed canonical
sections progressively appear after server validation; raw Ollama tokens never
reach the browser. A terminal event and clean EOF are required for completion.
Failed/cancelled streams discard previews. Scrolling upward pauses auto-follow.

Set `VITE_ASSISTANT_STREAM_URL` to override the full POST SSE route. By default,
`/stream` is appended to `VITE_ASSISTANT_API_URL`; the legacy JSON adapter stays
available. Independent questions never include chat history in the request.
Only imported finding ID/title/category/plugin metadata may accompany a question.
No evidence, scores or full reports are posted. No history is persisted.

Streaming tests add malformed/truncated/duplicate/contradictory event checks,
real incremental chunks, progress, chat history isolation, keyboard/composer,
citation references, cancellation, retry, clearing, navigation and scroll behavior.
The ordinary suite has 77 passing tests; the separate opt-in live test now writes
`p5_rag/evaluation/stream-chat-e2e-2026-11-22.json`. It uses React/jsdom with a
real local streaming API and Ollama. See [LOCAL_API.md](../p5_rag/LOCAL_API.md)
for protocol schemas, startup commands, cancellation limitations and full results.

## Conversational Markdown responses

Sentinel renders approved `answer_markdown` with `react-markdown`/GFM,
syntax highlighting and sanitization. It uses flowing paragraphs/lists rather
than compulsory report headings, with inline source markers, copy response,
compact references and contextual limitations. Raw HTML/images and arbitrary or
dangerous links are blocked. Markdown dependencies load only when needed.

The P5 service deterministically composes the Markdown from already validated
canonical claims, tailored to the question's focus/detail. Original section and
source metadata are retained; no unrestricted Ollama prose, invented code or new
scan claims are accepted. Approved Markdown events augment the existing POST SSE
protocol; completed legacy JSON/section responses still have a safe fallback.

See [LOCAL_API.md](../p5_rag/LOCAL_API.md#canonical-conversational-markdown) for
schemas, limits, provenance, validation and limitations. Startup commands and
frontend configuration are unchanged. The normal suite has 104 passing tests;
the opt-in live test now writes `p5_rag/evaluation/markdown-chat-e2e-2026-11-22.json`
and checks actual rendered Markdown and copying from a real local Ollama answer.

## Current chat polish and response depth

The assistant now has a compact header/composer, one transcript scroll region,
plain assistant messages, subtle user bubbles, and a compact copy/references/details
row. General context labels, success ticks and repeated input disclaimers are
removed; imported findings still carry an explicit guidance-only note. Code
blocks have copy controls; raw HTML/images and unsafe links remain blocked.

`canonical-markdown-v2` keeps ordinary remediation answers substantive by
including the explanation, rationale, practical steps and verification. It still
accepts v1/legacy response fixtures. SQL injection, IDOR, SSRF and XSS entries were
expanded from reviewed OWASP/MITRE material, with two short attributed examples;
no unrestricted model prose or invented code was introduced.

Current checks: 107 frontend tests, 134 P5 Python tests, 23 shared Python tests,
all 27 retrieval and 14 original assistant evaluations, lint and build pass.
The new 10-case quality rubric passed with both canonical fixtures and real
`qwen2.5:7b`. The separate real imported-IDOR React/SSE/Ollama integration passed.
See [LOCAL_API.md](../p5_rag/LOCAL_API.md#chat-polish-and-response-depth-milestone-current)
for actual measurements, provenance and limits. Refresh or open a fresh browser
tab after protocol edits during Vite hot reload; chats are intentionally not persisted.
