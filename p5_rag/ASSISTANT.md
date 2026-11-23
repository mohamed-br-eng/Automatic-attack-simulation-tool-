# P5 local model assistant

This milestone adds a standalone Python service interface and CLI. `AssistantService`
uses the existing `KnowledgeBase.retrieve` and `build_context`; there is no second
corpus, index, database, dashboard connection or P1 endpoint. Python 3.11+ standard
library is sufficient for the client and all tests.

## Install and configure Ollama

1. Install Ollama using the [official Windows installer instructions](https://docs.ollama.com/windows)
   or the installer for your operating system from [Ollama downloads](https://ollama.com/download).
   On Windows the application supplies the `ollama` CLI and normally runs in the background.
2. Choose a **local** text model compatible with structured JSON output and your
   available memory. The client has no default model and does not download one.
   Check the model's license and use the exact installed tag. In PowerShell:

   ```powershell
   $p5LocalModel = Read-Host 'Local model tag to install'
   ollama pull "$p5LocalModel"
   ollama list
   $env:P5_OLLAMA_MODEL = $p5LocalModel
   ```

3. Disable cloud features on the **Ollama server process**, following the
   [official local-only configuration](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features).
   Quit any existing tray/server instance before starting a separate local-only
   server in its own terminal:

   ```powershell
   $env:OLLAMA_NO_CLOUD = '1'
   ollama serve
   ```

   Setting this variable only in the client shell does not reconfigure an already
   running server. The official alternative is `disable_ollama_cloud` in Ollama's
   server configuration; restart after changing it. Use downloaded weights, not
   remote-backed aliases. The client rejects obvious `-cloud`/`:cloud` names, but
   cannot certify the internals of a custom model alias or server installation.

4. Run the Python CLI from the repository root in another terminal. Configure
   `P5_OLLAMA_MODEL` there too if it was set in a different shell:

   ```powershell
   $env:P5_OLLAMA_MODEL = Read-Host 'Exact installed local model tag'
   $env:P5_OLLAMA_URL = 'http://127.0.0.1:11434'
   $env:P5_OLLAMA_TIMEOUT = '60'
   python -m p5_rag ask --question 'How should IDOR be remediated and verified?'
   python -m p5_rag ask --title 'SQL injection' --question 'Explain remediation and safe verification.'
   python -m p5_rag ask --report path/to/sanitized-report.json --finding-id FINDING_ID --question 'Explain general remediation guidance.'
   ```

   `--model`, `--ollama-url` and `--timeout` override environment configuration.
   `--identifier CWE-89` accepts explicit query metadata without extending Finding.
   `--question-stdin` reads up to 1002 characters for bounded validation instead of
   a command-line question. Never paste secrets: shell history and the Ollama
   application have their own logging/storage behavior outside this module.

The provider uses [Ollama's chat API](https://docs.ollama.com/api/chat), `stream:false`
and a JSON Schema in `format`, as described in the
[structured output documentation](https://docs.ollama.com/capabilities/structured-outputs).
It sends no tools and requests temperature 0, seed 0, 8192 context tokens and at
most 1200 output tokens. Model behavior can still differ across tags, quantizations
and server versions. Choose a model that supports these request options.

## Service interface and data flow

```python
from p5_rag import AssistantService, KnowledgeBase
from p5_rag.providers import OllamaProvider

service = AssistantService(OllamaProvider.from_env(), KnowledgeBase())
response = service.answer(
    question="Explain remediation and verification.",
    finding={"id": "sanitized-finding-1", "title": "Likely IDOR"},
)
```

`ModelProvider` is a protocol with `name`, `model` and
`generate(messages, response_schema) -> ModelReply(text, model)`. Providers translate
transport failures to `ProviderError` codes. Another local implementation or a
mock can replace Ollama without modifying retrieval or the assistant. The service
is stateless and synchronous; a future async P1 endpoint should call it in an
appropriate worker, enforce request/concurrency limits, authorize report access,
and provide the selected sanitized finding. No shared backend contract is changed.

The request flow is:

1. Validate question (1–1000 characters), optional title/category/plugin (up to
   400 each), and an optional opaque finding ID (up to 120 ASCII slug characters).
   IDs are caller-sanitized references, not model output; missing IDs stay missing.
2. Normalize/redact question and labels before existing deterministic retrieval.
   Evidence, recommendations, targets, requests/responses, scores and arbitrary
   extensions are never sent to the model. Only evidence presence is recorded.
3. Return deterministic clarification/abstention without calling a provider when
   retrieval is ambiguous, unknown or unsupported.
4. Rebuild canonical context using the existing module. Project its cited
   description/remediation/verification claims into request-local claim options.
   Reject claims needing redaction or containing obvious instruction-injection
   patterns. All question and retrieved prose is JSON data in a user-role message;
   the system instruction is fixed and contains no supplied text.
5. Ask the model to generate a selection of exact claim IDs with their source IDs,
   or abstain. Require explanation, remediation and verification for an answer.
   Prompt version `p5-section-selection-v3` requires named description,
   remediation and verification arrays in the output schema, with claim IDs
   restricted by section. The schema is also included in the data payload.
6. Strictly validate JSON, reject unknown/duplicate claims, wrong/missing/extra
   citations, additional fields, model mismatch and oversized output. Render only
   canonical supported text and canonical source records. Invalid output is
   discarded and never exposed. A nonempty, otherwise valid selection missing
   sections can receive one deterministic completion pass from the same retrieved
   topic, adding at most two canonical claims. No model retry is performed.
   Completion is explicit in `recovery` metadata and the final strict validator
   runs again. Wrong citations or unsupported claims are never repaired.

This is **constrained answer generation**, not unrestricted model prose. It makes
claim support enforceable at the catalog boundary. The model chooses relevance and
ordering; it cannot introduce new wording, source URLs, CWE assignments, numerical
scores, observations, findings or verification outcomes. Semantically unsupported
or inaccurate catalog paraphrases still require human source review. No scanner,
shell, filesystem-write, browser or remediation capability is exposed to the model.

## Response and failures

All service outcomes are JSON-serializable dictionaries with:

| Field | Meaning |
| --- | --- |
| `status`, `abstained` | Outcome and whether supported guidance was withheld |
| `answer_text` | Canonical selected guidance with source-ID labels, or fixed status text |
| `claims` | Selected canonical text, section, claim ID and supporting source IDs |
| `citations` | Actual selected source records with URLs, metadata and license attribution |
| `referenced_finding_ids` | Validated caller reference, never an invented model reference |
| `uncertainty`, `requires_verification` | Fixed diagnosis limits and missing/unreviewed evidence state |
| `finding_cwe_assignments` | Always empty |
| `retrieval_status` | Existing retrieval outcome; null for invalid input |
| `redaction` | Replacement count and excluded field names; never original values |
| `recovery` | Whether bounded completion was applied, exact added claim IDs, strategy, and zero model retries |
| `model` | Provider/configured/reported model, attempted flag, prompt version, temperature and sanitized-payload SHA-256 |

Statuses: `answered`, `clarification_required`, `abstained`, `invalid_input`,
`unavailable`, `model_unavailable`, `timeout`, `invalid_response`, `provider_error`,
`blocked_context`. The hash fingerprints the sanitized question/claim payload;
it is not a model weight digest, server-version attestation or complete experiment ID.

Only loopback HTTP (`127.0.0.1`, `localhost`, `::1`) is accepted; `localhost` is
resolved directly to `127.0.0.1`. No environment proxy, redirect, remote endpoint,
model pull, auto-start, model retry or tool call is used. Requests are bounded to 64 KB,
HTTP responses to 128 KB, and generated selection text to 32 KB. Default timeout
is 60 seconds, configurable up to 300. Socket operations have timeouts and body
reads check the request deadline; this is not a strict cancellable wall-clock
budget against every possible trickling-header server. There is no connection pool.

CLI exit codes: 0 for answered/clarify/abstain, 1 for failed evaluations, 2 for
invalid input/configuration/file usage, 3 for model/transport/context failures.
Provider error bodies, raw generations and inputs are not logged or exposed.
Library input errors return a structured status; invalid provider configuration
raises `ValueError` before the request. Configuration errors use fixed validation
messages where possible; ordinary CLI file errors can contain a file path.

## Tests and limitations

```powershell
python -m unittest discover -s p5_rag/tests -v
python -m p5_rag check
python -m p5_rag evaluate
python -m p5_rag evaluate-assistant
```

All automated generation/HTTP tests use mocks. `evaluate-assistant` explicitly uses
`FixtureProvider`; `ask` always uses the configured Ollama provider. The 14 new
synthetic assistant cases cover citations, unsupported claims, insufficient
evidence, injection, redaction and provider failure. The original 38 tests and
27 retrieval cases remain unchanged. Passing fixtures is not measured live-model
accuracy, injection immunity or a substitute for analyst review.

Before matching secrets, NFKC normalization removes dangerous Unicode controls,
format characters and selected invisible marks. Known keys may contain whitespace,
underscores or hyphens between letters. Unicode-aware case matching preserves
ordinary prose while recognizing mixed-case/compatibility variants.
Redaction recognizes credential assignments, known P4 credential-title formats,
authorization/cookie headers including folded continuations, bearer/basic tokens,
JWTs, selected key formats, private keys, email addresses and user-supplied URLs.
It is deliberately conservative and can suppress useful text. It cannot detect
every unlabeled, encoded, fragmented or novel secret. Callers must still sanitize
inputs and opaque IDs. Do not treat redaction as an anonymization guarantee.

The eight-topic corpus, English claim text and lexical ambiguity limitations remain.
The service does not inspect evidence, reconcile contradictions, explain arbitrary
scores, generate code/payloads or conduct open-ended conversations. Injection may
still affect which allowed guidance is selected; suspicious-context heuristics
are incomplete. Catalog/source files are locally reviewed inputs, not authenticated
documents. Future live experiments must record the actual model tag/digest and
server version separately and assess relevance, abstention and citation entailment.

Ollama was initially unavailable during implementation. After the user installed
Ollama 0.40.17 and `qwen2.5:7b`, a live synthetic smoke run on 22 November 2026
passed 8 of 9 checks. See `evaluation/live-qwen2.5-7b-2026-11-22.json` for model
digest, prompt version, latency, validated responses and the failed case. Normal
SQL injection, IDOR, weak-password and SSRF guidance passed; unknown/ambiguous
topics and the injection/redaction checks behaved as expected. A narrower
remediation question omitted the required description claim and was rejected
with `invalid_response`. That historical failure is superseded by the focused hardening pass described
in [HARDENING.md](HARDENING.md); the original artifact is preserved unchanged.
Its results are not a general model-accuracy estimate. No model download or system configuration change was
performed by this module.

## Dashboard transport

See [LOCAL_API.md](LOCAL_API.md) for the P5 loopback development HTTP wrapper and
React integration. The assistant library and model-provider boundary remain
unchanged; the wrapper validates metadata-only requests and response projections.
