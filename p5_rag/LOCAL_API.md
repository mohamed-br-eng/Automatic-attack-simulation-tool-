# P5 dashboard assistant — local development API

This is a P5-owned development transport around the existing hardened
`AssistantService`, retrieval, redaction, validators and replaceable Ollama
provider. It adds no shared backend endpoints and does not change P1's FastAPI
architecture, shared Finding/report models, scanners or scoring. The browser
never connects directly to Ollama. No database is used.

## Start locally

Run Python from the **repository root**, not your home directory:

```powershell
Set-Location -LiteralPath 'C:\Users\Simo\ACCESS DENIED\ISEP\Sécurité Logicielle\Automatic-attack-simulation-tool-'
python -m p5_rag.dev_api --model qwen2.5:7b --frontend-origin http://127.0.0.1:5173
```

In another terminal:

```powershell
Set-Location -LiteralPath 'C:\Users\Simo\ACCESS DENIED\ISEP\Sécurité Logicielle\Automatic-attack-simulation-tool-\frontend'
npm run dev -- --port 5173 --strictPort
```

Open `http://127.0.0.1:5173/assistant`. Ollama must already be running with the
selected local model installed; see [ASSISTANT.md](ASSISTANT.md) for installation
and local-only server configuration. The client does not install or start Ollama.
`P5_OLLAMA_MODEL` can supply the model instead of `--model`. The existing
`P5_OLLAMA_URL` loopback restriction is preserved.

API defaults: bind `127.0.0.1:8765`, one allowed origin
`http://127.0.0.1:5173`, model timeout 45 seconds. `--port`, `--frontend-origin`
and `--timeout` configure these. Timeout must be positive and at most 45 seconds.
If Vite uses port **5174**, restart the API with
`--frontend-origin http://127.0.0.1:5174` and open that exact address. `localhost`
and `127.0.0.1` are distinct browser origins; no wildcard is accepted.

Optional public frontend build variables (restart Vite after changing them):

```dotenv
VITE_ASSISTANT_API_URL=http://127.0.0.1:8765/p5/assistant
VITE_ASSISTANT_TIMEOUT_MS=55000
```

The assistant endpoint is independent of scan `VITE_DATA_SOURCE`. Mock scan mode
does not mock AI answers. Missing/unavailable services produce explicit states.
Never put tokens in `VITE_` variables or point the assistant URL at Ollama.

## Dashboard workflow

Ask a general vulnerability question, or import a P4 report through **Report
imports**, open **AI assistant**, and select one of its finding references.
Only P4 imports appear in the selector; demo fixtures and P3/API scans are not
silently treated as imported P4 results. Report-local finding references use both
the UI scan key and original finding ID, so duplicate IDs in separate reports
do not select the wrong row.

On submission only the question and the selected finding's **ID, title, category
and plugin** are posted to the local API. The whole file, evidence, raw HTTP,
recommendations, targets, CVSS/EPSS and arbitrary extensions are excluded. Titles
can themselves contain credentials in existing P4 output; the API calls the
existing redactor before constructing any model prompt. Do not include secrets
in questions or finding IDs; heuristic redaction is not infallible.

Evidence exclusion is stated explicitly in the transport uncertainty message.
The assistant does not claim evidence is missing from the original report simply
because this request omits it. Returned finding IDs are context references, not
verified diagnoses or authenticated database records.

The answer displays explanation, remediation, verification, canonical citation
links, uncertainty, verification requirements and model information. Any bounded
completion by the knowledge base is disclosed. Loading, cancellation,
clarification, abstention, timeout, model missing, service unavailable and rejected
response states are distinct. The chat keeps previous turns in memory; context
changes affect the next independent request. No conversation, report or answer
is persisted by the runtime service or UI.

## P5 transport schemas

Python validation lives in `http_contract.py`; the matching frontend-owned Zod
schemas and HTTP adapter live in `frontend/src/data/assistant-api.ts`. These are
P5 development schemas, not changes to the shared Finding contract. Both reject
unknown fields. The committed response fixtures are validated in both languages.

`POST /p5/assistant` accepts UTF-8 JSON:

```json
{"context":"general","question":"How do I fix SQL injection?"}
```

or selected imported metadata:

```json
{
  "context":"finding",
  "question":"How can I verify the fix?",
  "finding":{"id":"original-finding-id","title":"Likely IDOR","category":"A01:2025 Broken Access Control","plugin":"access_control"}
}
```

Question: nonblank, at most 1000 characters. Finding context requires nonblank
`id` (ASCII slug, at most 120) and `title` (at most 400). Category/plugin are
optional strings of at most 400. General context cannot contain a finding.
Missing selected metadata is rejected rather than becoming a general question.
IDs need not be looked up server-side because reports are browser-local; this is
not an authorization or finding-existence API.

Response fields: `schema_version`, `status`, `answer_text`, named `sections`
(`description`, `remediation`, `verification`), `citations` (`id`, `title`, `url`),
`referenced_finding_ids`, `uncertainty`, `requires_verification: true`,
`finding_cwe_assignments: []`, `abstained`, model metadata and recovery metadata.
Answered sections must all contain valid, uniquely referenced claims, every
source ID must resolve, and citation links must use approved official HTTPS
OWASP/MITRE hosts. All other outcomes have empty sections/citations. No raw model
text is returned or rendered as Markdown/HTML. Source CWE titles are related
knowledge references, never new CWE assignments for a finding.

The adapter ignores `answer_text` for claim rendering and uses validated section
text with source labels. React escapes all text. It rejects mismatched finding
references, unknown fields, fabricated score/CWE-assignment fields, unsupported
links, missing sections and malformed/oversized JSON. It cannot independently
prove semantic source entailment; the existing canonical-claim service and
reviewed local corpus remain the grounding boundary.

HTTP status mapping: 200 answered/clarify/abstain; 400 invalid request/input;
413 body too large; 415 wrong media type; 403 bad origin/host; 408 request-body
timeout; 503 Ollama/model unavailable; 504 model timeout; 502 rejected model
output/provider error; 500 blocked context/internal response failure. Transport
errors use only fixed `{ "error": { "code": "...", "message": "..." } }`
messages; request contents and exception text are never reflected. The UI maps
these and network failures to fixed safe copy, without displaying error bodies.

`GET /health` reports that the API process is ready, **not** that Ollama has loaded
or successfully answered. OPTIONS preflight permits only POST and Content-Type.
No credentialed CORS, cookies, redirects or wildcard origins are used.

## Limits and local security boundary

- Server binds IPv4 loopback only, validates Host and exact configured Origin,
  and rejects other origins including `null`. CLI clients with no Origin may
  call it locally. CORS is not authentication; trusted local processes can call
  the service. Do not publish this development server or use it for shared users.
- Maximum request body 16,384 bytes; explicit single Content-Length required;
  chunked bodies rejected. Header/body socket timeout 5 seconds. Four bounded
  handler threads and two inference slots bound concurrency; excess handlers
  close and busy inference requests receive a fixed 503. There is no distributed rate limiter.
- Existing Ollama timeouts are retained (45 seconds by default here); the
  browser aborts after 55 seconds by default. Responses are capped at 128,000
  bytes for the JSON API; SSE is capped at 256,000 bytes. Socket timeouts are not a strict wall-clock guarantee
  against every slow-trickling-header peer. Use a production server later.
- Cancel/unmount aborts the browser fetch. It does not forcibly cancel inference
  already running in Ollama; that work ends or times out under the server limit.
- Access logging and worker tracebacks are disabled. Startup messages include
  only the local listening URL; errors contain no raw evidence, questions,
  credentials or model generations. Cache-Control is no-store.
- The existing eight-topic catalog, lexical matching, heuristic redaction and
  causal-question abstention limits remain. This milestone adds no analysis,
  attacks, scans, automatic fixes, risk model or anomaly model.

For future P1 integration, point `VITE_ASSISTANT_API_URL` at its approved route
(including a same-origin relative path). Keep the transport adapter boundary;
P1 owns authentication, report authorization, production concurrency, deployment
and any final shared endpoint design. The current fetch deliberately omits
credentials; an authenticated P1 transport will require an approved adapter
change. No such backend route is implemented here.

## Verification

```powershell
python -m unittest discover -s p5_rag/tests -v
python -m p5_rag check
python -m p5_rag evaluate
python -m p5_rag evaluate-assistant
```

From `frontend/`: `npm test`, `npm run build`, `npm run lint`.
The normal suite skips the opt-in live test and requires no running model.
With API/Ollama running, from `frontend/`:

```powershell
$env:P5_LIVE_API = 'http://127.0.0.1:8765/p5/assistant'
npx vitest run src/test/assistant.live.test.tsx
Remove-Item Env:P5_LIVE_API
```

The live test imports the original P4 fixture through React, selects its
weak-credentials finding, asks a matching question, uses the real API/Ollama
without a mocked AI response, and verifies sections, references, model identity,
unchanged report data and exclusion of evidence/scores from the actual request.
Its current streaming artifact is `evaluation/stream-chat-e2e-2026-11-22.json`;
the earlier JSON test artifact `evaluation/dev-api-e2e-2026-11-22.json` is retained. It uses jsdom for the UI;
it is not presented as a native browser file-upload test. An initial SQL question
about that weak-credentials finding correctly abstained; the test scenario was
corrected to ask about the selected topic rather than relaxing grounding.

A separate native Edge flow on `http://127.0.0.1:5174/assistant` verified browser
CORS, loading, the real SQL-injection answer, approved citations and verification
requirements. The file-upload helper required an extension permission and native
picker automation could not target the dialog, so full native import verification
remains a manual check. No extension/security settings were changed.

Earlier JSON API milestone verification on 22 November 2026:

- 105 P5 Python tests passed (all original 92 preserved plus 13 transport/schema tests).
- 27/27 retrieval evaluations, 14/14 assistant evaluations and catalog validation passed.
- 23/23 existing Python regression tests passed.
- Frontend: 52/52 regular tests passed; the one opt-in live test is skipped by default.
- The opt-in live React/import/HTTP/Ollama test passed separately with `qwen2.5:7b`.
- Production build and lint passed. Build emits upstream Zod annotation warnings
  and a bundle-size advisory above 500 KB; neither is hidden or a failed build.
- Git whitespace and protected-module checks passed. No P1–P4 or shared contract changes.

These are integration checks, not a claim of universal model reliability or security.

## Earlier JSON API milestone file manifest

Modified:

- `frontend/.env.example`
- `frontend/README.md`
- `frontend/src/App.tsx`
- `frontend/src/pages/assistant.tsx`
- `frontend/src/styles.css`
- `frontend/src/test/dashboard.test.tsx` (replaces the obsolete disabled-placeholder assertion)
- `p5_rag/ASSISTANT.md`
- `p5_rag/README.md`

Added:

- `frontend/src/data/assistant-api.ts`
- `frontend/src/test/assistant.test.tsx`
- `frontend/src/test/assistant.live.test.tsx`
- `frontend/src/test/fixtures/assistant-response.json`
- `frontend/src/test/fixtures/assistant-finding-response.json`
- `p5_rag/dev_api.py`
- `p5_rag/http_contract.py`
- `p5_rag/tests/test_dev_api.py`
- `p5_rag/LOCAL_API.md`
- `p5_rag/evaluation/dev-api-e2e-2026-11-22.json`

## Secure streaming chat (SSE v1)

The dashboard now uses `POST /p5/assistant/stream`. The existing JSON
`POST /p5/assistant` remains available and uses the same assistant/DTO validators.
Start commands above are unchanged. For the current local Vite port:

```powershell
# Repository root, with Ollama already running:
python -m p5_rag.dev_api --model qwen2.5:7b --frontend-origin http://127.0.0.1:5174
# Separate terminal, frontend/:
npm run dev -- --port 5174 --strictPort
```

`VITE_ASSISTANT_STREAM_URL` overrides the full streaming route for P1's later
integration. Otherwise the client appends `/stream` to `VITE_ASSISTANT_API_URL`
(or its localhost default). `VITE_ASSISTANT_TIMEOUT_MS` also applies to streams.
No browser request goes to Ollama.

### Versioned event envelope and ordering

Requests use the identical strict metadata-only JSON schema described above.
Invalid requests return fixed JSON errors before opening SSE. Accepted streams
use HTTP 200; application outcomes are in events, not a later HTTP status change.
Headers include `Content-Type: text/event-stream; charset=utf-8`,
`Cache-Control: no-store, no-transform`, `X-Accel-Buffering: no`, exact-origin
CORS, `nosniff`, and connection close. Comment heartbeats detect closed clients.

Each event has `id: <request UUID>:<sequence>` and a JSON `data` envelope:
`{version:"1.0", request_id:<UUID>, sequence:<positive integer>, ...payload}`.
Sequence starts at 1, increases by 1, and one UUID is used throughout a response.
No resume/replay or EventSource is implemented. The browser uses POST fetch.

| Event | Payload | Rules |
| --- | --- | --- |
| `status` | `phase` | `accepted`, then applicable `retrieving`, `generating`, `validating`, `preparing`, in increasing order. Genuine lifecycle checkpoints; phases can be skipped for early abstention/errors. |
| `citation` | `citation:{id,title,url}` | Answered results only; approved official URLs, unique IDs; before sections. |
| `section` | `name`, `claims:[{claim_id,text,source_ids}]` | Exactly `description`, `remediation`, `verification` in that order; every source must already exist. |
| `clarification` | `status:"clarification_required",message` | Exclusive with answer sections and other outcomes. |
| `abstention` | `status:"abstained",message` | Exclusive with answer sections and other outcomes. |
| `error` | `status,message` | Validated safe failure, with no answer sections. |
| `uncertainty` | `uncertainty:[string],requires_verification:true,finding_cwe_assignments:[]` | Exactly once for a normal validated response. |
| `complete` | `status,response:<full validated JSON DTO>` | Exactly once, last event; streamed content must exactly match the final DTO. |

A transport deadline/unexpected worker failure uses `error` followed by `complete`
without a DTO, with matching `timeout` or `provider_error` status. There is no
uncertainty event for this exceptional transport-only outcome. The client treats
it as a failure, never a completed answer.

Progress can arrive while retrieval/inference is running. **No raw model tokens
are streamed.** The provider remains replaceable and uses whole-response model
selection. Existing redaction, deterministic retrieval, bounded canonical
completion, selection validation, citation validation and final DTO validation
finish before the first citation/answer-content event is emitted. Validated
sections then arrive without artificial token delays. `preparing` means those
checks have finished. Source grounding remains a reviewed-corpus property, not
independent proof that a vulnerability exists or a fix succeeded.

### Client behavior, cancellation and limits

The client validates UTF-8/frame structure, strict event fields, IDs, monotonic
phases, event order, unique claims/citations, approved source URLs, claim/source
relationships, final DTO agreement and referenced finding ID. It rejects unknown,
duplicate, contradictory, oversized, truncated and unterminated streams. A valid
`complete` plus clean EOF is required before showing completion. Validated
section previews can appear while the stream is open; if it later fails, previews
are removed and replaced with an error. They never become a successful answer.

Stop, New Chat, navigation and the client deadline abort fetch. Stale callbacks
cannot repopulate a cleared/unmounted chat. The server notices disconnects through
writes/heartbeats and checks cancellation before retrieval, inference, selection
validation and delivery. **An already-running synchronous Ollama HTTP request is
not forcibly interrupted.** It can continue until its existing bounded timeout;
its result is discarded and its job slot stays occupied until it exits. There
are two inference slots and four HTTP-handler slots. Busy requests get a safe 503.
This is a local development service, not a production multi-user server.

The server keeps the 16,384-byte request and five-second header/body socket limits.
Inference defaults to 45 seconds, the stream to 50 seconds, browser to 55 seconds.
Streams are capped at 256,000 bytes; the client caps events at 64 and an unfinished
frame at 128,000 characters. The original JSON response cap is unchanged.
No raw input, model text or exception is logged. CORS/loopback are preserved;
local processes remain trusted and CORS is not authentication.

Chat history is React memory only, limited to the latest 20 question/answer turns.
New Chat clears it; leaving the route or refreshing clears it. No browser storage
or database persistence is added. Each question is a **new independent request**;
prior questions/answers are never sent to retrieval or the model. Retry submits
the failed question/context again as a new turn. Changing context affects future
questions only, and history labels retain their original imported/general context.
The selector contains only original scan/category/finding-ID labels, never raw
report evidence. The UI displays canonical claims as plain escaped text with
numbered source links, collapsible references, uncertainty and model details.

### Streaming milestone verification — 2026-11-22

- `python -m unittest discover -s p5_rag/tests -q`: 115 passed, including the
  previous 105 and 10 streaming-specific tests.
- Python repository regressions: 23 passed. Pinned pytest/respx/httpx test tools
  were loaded from an isolated temporary directory; no shared dependency file changed.
- Retrieval evaluations: 27/27; assistant fixture evaluations: 14/14; corpus check:
  8 entries / 17 sources valid. These are deterministic/synthetic evaluations.
- Frontend ordinary suite: 77 passed; opt-in live test skipped by default.
- The opt-in live test imports the synthetic P4 fixture in React/jsdom, submits
  finding metadata through real fetch/SSE to the real local API and installed
  `qwen2.5:7b`, validates the final response and checks rendered sections/model/ID.
  It passed in about 3.8 seconds. Artifact:
  `evaluation/stream-chat-e2e-2026-11-22.json`. The previous nonstream artifact is retained.
- Native Edge additionally exercised a second general SSRF question through real
  Ollama and reviewed desktop/mobile chat rendering; this is separate from the
  React/jsdom imported-finding check. No mocked run is counted as real inference.

Run the existing live command below with the **JSON base URL** (the test derives
`/stream`); the normal test suite requires neither API nor Ollama:

```powershell
$env:P5_LIVE_API = 'http://127.0.0.1:8765/p5/assistant'
npx vitest run src/test/assistant.live.test.tsx
Remove-Item Env:P5_LIVE_API
```

The eight-topic corpus, heuristic redaction, lack of safe conversational memory,
and lack of evidence assessment remain deliberate limitations. Neither streaming
nor the chat presentation expands the assistant's diagnostic capabilities.

## Initial canonical conversational Markdown (v1)

The current user-facing response is `answer_markdown`; the old `answer_text`,
three `sections`, complete `citations`, uncertainty, finding references and model
metadata remain available for compatibility/audit. These are P5 development DTO
extensions, not shared Finding/report contract changes. The frontend accepts
legacy DTOs without either new field and composes a safe canonical fallback.

`presentation` is a strict object:
`{version:"canonical-markdown-v1", focus:"definition"|"remediation"|"verification"|"overview", detail:"concise"|"standard"|"detailed", code_requested:boolean}`.
The server derives it deterministically from the redacted question, without
copying any question/finding text into the answer. Simple definitions use one
cited paragraph; fix questions favor steps and verification; explicit detail or
long complex questions include more of the already approved canonical claims.
This lexical presentation selector is not a new retrieval or AI implementation.
It cannot add knowledge or guarantee perfect intent classification.

There are no obligatory visible headings. The composer selects exact validated
claim text, retains exact supported inline-code spans and balanced fenced blocks,
escapes regular text, and adds only presentation punctuation, lists and numeric
source links. No code/command is generated: when code is requested but absent from
the selected approved guidance, a fixed limitation is shown. The current corpus
contains no reviewed runnable code examples. Renderer code fixtures are explicitly
synthetic formatting tests; they are not remediation knowledge or scan results.

`validate_response` recomposes the entire Markdown and requires exact equality.
The frontend repeats that deterministic presentation check. Adding an invented
claim with a real citation is rejected. These checks validate presentation
integrity; semantic grounding still belongs to the existing reviewed corpus,
retrieval/context boundary and model-selection validator. No unrestricted model
prose or second LLM is introduced, and model abstention remains authoritative.

### Markdown over the existing SSE route

Status, citation, section, outcome, uncertainty and complete events retain their
meaning. Section events carry structured audit data; the new UI does not display
those as report sections. After complete server validation, new `markdown` events
carry `{index:<zero-based contiguous integer>,text:<approved fragment>,presentation}`
inside the existing version/request-ID/sequence envelope. They follow all answer
sections (or the non-answer outcome), and precede uncertainty and complete.
A response has at most 12 Markdown events, each at most 4,000 Python Unicode
codepoints (8,000 JS UTF-16 units); the chunk size starts at 768 codepoints and
increases for large answers. Existing stream byte/event limits remain unchanged.

Every fragment must extend an exact prefix of the expected canonical Markdown.
The final DTO must contain the same complete Markdown and presentation metadata.
Unicode, multiline fences and arbitrary byte boundaries are handled by the
existing fatal UTF-8 streaming decoder. No raw model tokens are emitted. Formatting
can be incomplete while an approved fragment is in flight, but React Markdown
reparses the full accumulated text; clean completion requires an exact complete
representation. Truncation/cancellation removes previews as before. Legacy
streams without Markdown remain accepted; their canonical fallback is rendered
only after successful completion.

### Markdown rendering and contextual safety

The renderer uses `react-markdown`, `remark-gfm`, `rehype-highlight` and
`rehype-sanitize`. Raw HTML is skipped; scripts, images, embeds and unapproved
elements are not rendered. Links are allowed only to supplied official source
URLs or known citation anchors. Unsafe schemes, credentials, query strings and
arbitrary external/relative URLs are blocked. Code is displayed, never executed;
language auto-detection is disabled. The renderer is lazy-loaded so other routes
do not download its formatting/highlighting code immediately.

Typography covers paragraphs, restrained headings, emphasis, lists, inline/fenced
code, quotes and horizontally scrollable GFM tables. Source markers open the
correct reference. Copy copies approved Markdown, with a safe clipboard-error
state. Only references used in the displayed answer are shown in the compact
source disclosure; original complete citation metadata is retained internally.
General/imported context is indicated briefly. Uncertainty and technical metadata
are under **About this answer**, not repeated as long visible report sections.
New Chat, Stop, retry, finding selection, independent questions and memory-only
history are unchanged.

Implementation guidance: [React Markdown security](https://github.com/remarkjs/react-markdown#security)
and [rehype-highlight options](https://github.com/rehypejs/rehype-highlight#options).

### Markdown milestone verification

- P5 Python: 128 passing (all previous 115 retained plus 13 Markdown tests).
- Frontend: 104 passing; one opt-in live test skipped ordinarily.
- Shared Python regressions: 23 passing; no P1–P4/shared files modified.
- Catalog: 8 entries / 17 sources valid; retrieval 27/27 and mocked-provider
  assistant evaluations 14/14 passing.
- Lint and production build pass. Existing upstream Zod annotation and >500 KB
  entry-bundle advisories remain; Markdown/highlighting has a separate lazy chunk.
- Real React/jsdom P4 import → local SSE API → `qwen2.5:7b` → rendered Markdown
  passed separately. New artifact: `evaluation/markdown-chat-e2e-2026-11-22.json`.
  Previous JSON and section-chat artifacts are retained unchanged.
- `npm audit --omit=dev`: zero production advisories. Full audit flags the existing
  Vitest/@vitest-mocker/tinypool development chain (1 moderate, 2 critical package
  findings). No automatic force/major upgrade was applied. Review that tooling
  separately; no dev server should be publicly exposed.

The source-backed phrasing remains canonical rather than free-form ChatGPT prose.
Coverage and evidence assessment are unchanged; even an in-corpus question can
still lead to model abstention. A native browser “What is SQL injection?” request
abstained while the SQL remediation request answered. Presentation must not
silently override abstention to make the chat look more helpful. Code examples
require separately reviewed corpus content, not a model-generated substitute.

## Chat polish and response-depth milestone (current)

The current presentation version is **canonical-markdown-v2**. The frontend/server
continue to validate v1 DTOs, and legacy responses without Markdown remain valid.
V2 ordinary remediation answers include the explanation, practical measures and
verification, rather than omitting the introduction. Explicit brief definitions
remain a short paragraph; verification-first questions focus on checks. Detailed
and example requests can include additional approved source material. Examples
are not inserted into ordinary answers automatically. No fixed headings are
required. The claim-selection prompt v4 asks for appropriate relevant coverage;
the strict selection validator, bounded missing-section completion and provider
filters are unchanged. Model abstention is never converted into an answer.

### Why answers were short, and what changed

There were three constraints: most original claims were one terse sentence; the
model often selected a minimal description/remediation/verification set; and the
first Markdown composer omitted the description for normal fix questions.

Four existing entries were expanded in place: SQL injection, IDOR, SSRF and XSS.
They now explain mechanisms, why controls work, implementation boundaries and
review/authorized-regression checks. SQL has an added least-privilege claim and
a short attributed JDBC example; XSS has an attributed ordinary-element
`textContent` example with its limitations. Source IDs, topic IDs, mapping
relationships and the shared Finding/report schemas are unchanged. There remain
8 topics and 17 source records. Other four topics retain their earlier scope.
Source sections/review notes and [DATA_NOTICES.md](DATA_NOTICES.md) record the
review and CC BY-SA attribution. No source publication dates were guessed.

The catalog still passes the original redaction/suspicious-instruction boundary.
Two new draft passages were adjusted to pass it (an authorization-like colon and
a credential-like SQL column), rather than relaxing those checks. The SQL excerpt
therefore assumes an existing parameterized query, connection and value; it is
not a complete drop-in application. Code is displayed/copyable, never executed.

### Cleaner conversation

A centered column uses the available dashboard height with one independently
scrollable transcript and a bottom composer. Successful answers contain flowing
Markdown and a compact copy/references/details row. Success ticks, repeated general
context labels, general-request labels in bubbles, and the long text under the
input are removed. The finding selector is compact; imported finding guidance
still explicitly says it does not confirm a vulnerability. Sources, raw URLs,
uncertainty and model/recovery metadata remain intact behind accessible collapsed
panels. A single **About Sentinel** disclosure explains coverage, independent
requests and safety. The placeholder is “Ask Sentinel anything about cybersecurity...”;
this does not introduce general-purpose routing or capabilities outside the corpus.

Code blocks have copy controls. Tables/code can scroll horizontally only when
needed. Stop, Retry, New Chat, keyboard handling, error/abstention states,
metadata-only finding requests and near-bottom auto-follow are preserved.

After development changes to the presentation protocol, open a fresh preview or
refresh the dashboard: Vite hot reload may retain an older adapter in React state.
Refreshing clears the intentionally memory-only chat; use a new tab to preserve
an existing development conversation. This is separate from normal API errors.

### Quality evaluation and actual results

Run `python -m p5_rag.quality_evaluate` for a deterministic **synthetic fixture**
rubric. For a separate real model check:

```powershell
python -m p5_rag.quality_evaluate --live --model qwen2.5:7b --output p5_rag/evaluation/quality-live-2026-11-22.json
```

The ten labeled synthetic cases cover brief/fix/detailed/verification SQL questions,
IDOR, SSRF, XSS examples, unsupported/ambiguous questions and imported finding
metadata. Checks cover exact canonical claim identity/text/source membership,
canonical Markdown equality, valid citations, required substantive concepts,
focus/relevance, broad length ranges, duplicate claims, example support, finding
references and no new findings/scores/CWE assignments. Word count is one signal,
not the objective. Source entailment and universal model accuracy are
not independently proven by this lexical rubric. Abstention on an expected
supported question counts as a failed case; it is never hidden or overridden.

Fixture evaluation: **10/10 passed**. Installed local `qwen2.5:7b`: **10/10 passed**.
Actual live word counts (citation markers excluded): brief SQL 52; normal SQL
remediation 230; detailed SQL 263; SQL verification 46; IDOR definition 55; SSRF
prevention 238; XSS examples 232; imported IDOR 200. The unsupported case abstained
and the ambiguous case requested clarification.

Current regression results: **134 P5 Python tests**, **107 frontend tests**, **23
shared Python tests**, **27/27 retrieval** and **14/14 original assistant fixture
evaluations** pass. Lint and production build pass. Existing upstream Zod comment
and >500 KB entry-chunk advisories remain. The ordinary frontend suite skips its
one opt-in live test. The separate real React/jsdom P4 import → SSE → Ollama →
rendered/copied Markdown check passed with the imported IDOR finding in about
**4.2 seconds**; its artifact is `evaluation/quality-chat-e2e-2026-11-22.json`.
All earlier E2E artifacts remain available.

Remaining limitations: eight-topic coverage; four topics still have the earlier
shorter entries; lexical intent matching; heuristic redaction; model abstention
or selection variability outside the evaluated cases; manually reviewed source
entailment; no safe conversation memory or evidence validation. Stop may leave
bounded in-flight Ollama inference running until its existing timeout. The local
API has no production multi-user authentication. The existing development-only
Vitest dependency advisories remain; the production audit had zero findings.

Native browser confirmation for the current polish: a fresh Edge preview displayed
the expanded real SQL answer with the compact toolbar and no success labels.
Responsive geometry showed no page overflow at the mobile breakpoint or desktop:
page width equaled viewport width, page height equaled viewport height, and the
composer remained inside the viewport. The transcript alone scrolled for the
long mobile answer. The requested mobile override resulted in a reported CSS
width of 433 px; desktop reported 2124 px. Desktop settings were restored.
`evaluation/quality-browser-layout-2026-11-22.json` records the measurements.
Two CDP screenshot captures timed out; no final-layout screenshot is claimed.
The old hot-reloaded development tab showed a transport failure; a fresh tab and
real HTTP/SSE tests succeeded. Refresh stale tabs after protocol edits, preserving
an existing in-memory conversation by using a new tab if necessary.
