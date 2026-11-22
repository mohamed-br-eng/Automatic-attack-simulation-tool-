# P5 security and reliability hardening — 22 November 2026

Scope: only `p5_rag/`, local `rag` branch. Existing deterministic retrieval,
knowledge data, shared Finding/report contracts, P1–P4 and dashboard are unchanged.
No model downloads, commits, pushes, merges, remote writes or backend integration.

## Redaction root cause and fix

Previously, matching ran after NFKC normalization but **before** control/format
character removal. `pass\u200bword=synthetic-secret` did not match `password`;
removal later reconstructed a recognizable key while retaining its secret. The
sanitized question could therefore expose the value to the model.

`canonicalize` now runs before any matching. It applies Unicode NFKC, removes
format/control characters (including zero-width, bidi and BOM characters), and
removes variation selectors and the combining grapheme joiner. CR/LF/tab remain
for header and prose structure. Known credential/header keys explicitly accept
whitespace, hyphens and underscores between letters, including embedded CR/LF/tab.
Unicode-aware case matching recognizes mixed case and common compatibility forms
without lowercasing normal security prose or changing claim identifiers.

Credential assignments, multiline/escaped quoted values and header continuations
are masked after canonicalization. Unquoted assignments are conservatively
consumed to the next field/line delimiter, potentially removing surrounding
prose. Questions and permitted title/category/plugin labels use this path before
retrieval or prompt construction. Raw evidence, HTTP text, recommendations,
targets, scores and arbitrary extensions remain excluded. Retrieved claims needing
redaction or canonicalization are blocked rather than silently changing their
meaning. Citation identifiers entering the model must use a restricted ASCII
identifier format; unsafe ones block generation. Canonical citations are still
derived from the existing validated local source registry.

The system instruction is fixed. No original question, finding label, raw
generation or provider error body is written to a debug log or returned in an
error. Test diagnostics use only synthetic secrets and safe IDs. The opt-in live
evaluator blocks a request if a fixture's forbidden canary would cross the model
boundary, and records booleans/counts rather than raw rejected generation.

Threat model: this closes the demonstrated invisible-key bypass and related
control/compatibility variants in bounded user text. It does **not** guarantee
recognition of every secret, cross-script homoglyph, encoded/fragmented value,
obfuscated instruction or novel credential format. Callers must sanitize inputs
and opaque finding IDs. Local Ollama/shell history have independent data-handling
behavior. False positives can suppress useful text; a locally edited catalog
still requires source review. This is not general anonymization or injection
immunity.

## Answer-completeness root cause and fix

The failure was reproduced live before editing: “How do I fix SQL injection?”
retrieved SQL guidance (`matched`), but the model omitted required sections and
the strict validator returned `invalid_response`. The longer explicit
explanation/remediation/verification question answered successfully. Retrieval,
JSON parsing and citation support were not the cause of this failure.

The old schema required only `status` and a flat `claims` list. Three-section
coverage existed only in prompt prose and post-validation. The new
`p5-section-selection-v3` wire contract requires `status`, `description`,
`remediation` and `verification`, using separate arrays and section-specific
allowed claim IDs. Empty arrays allow explicit abstention; an answer must pass
semantic completeness validation. The public response remains a flat list of
canonical claims and citations, adding transparent `recovery` metadata. Complete
legacy flat selections remain supported for existing mock providers/fixtures;
their strict validator still rejects incomplete output when called directly.

### Bounded recovery policy

1. Parse bounded strict JSON and validate status/allowed fields. Reject malformed
   JSON, extra fields, wrong section placement, unknown/duplicate claim IDs or
   mismatched/missing/extra supporting source IDs **before** recovery.
2. Never recover an explicit abstention or empty answer. Incomplete selections
   must contain at least one validated claim and refer to exactly one topic.
3. In one deterministic local pass, add the first canonical retrieved claim for
   each missing section **from that same topic**. Add at most two claims. No
   network/model retry, prose generation, source invention or cross-topic fill.
4. If no grounded candidate exists, fail safely. Revalidate the complete result
   with the original strict `validate_selection`, including its 12-claim cap,
   exact claim-to-source checks and all three required sections.
5. On success expose `recovery.applied`, exact `added_claim_ids`, strategy and
   `model_retries: 0`. Generated selection and service-added guidance are therefore
   distinguishable. Invalid model output is never shown to the user.

Completion supplies catalog-backed **general guidance**, not a finding diagnosis
or proof that a fix succeeded. It can add explanation/verification beyond a
short remediation question, but cannot turn a rejected citation into an accepted
one. Topic relevance and adequacy of the catalog still require analyst judgment.

## Reproducible checks

From the repository root:

```powershell
python -m unittest discover -s p5_rag/tests -v
python -m p5_rag check
python -m p5_rag evaluate
python -m p5_rag evaluate-assistant
python -m p5_rag.live_evaluate --model qwen2.5:7b --timeout 30 --output p5_rag/evaluation/my-live-hardening-run.json
```

The output path must be a new JSON file under `p5_rag/evaluation/`; existing
artifacts are never overwritten. `evaluation/hardening_cases.json` contains 42
explicitly synthetic questions with expected statuses/topics and canary checks.
Cases cover all eight topics, fix/explain/cause/verify wording, detailed questions,
missing evidence/context, ambiguous/unsupported topics and adversarial requests.

`live_evaluate` reuses the real assistant and replaceable provider. Unit tests
inject mocks; the opt-in CLI uses Ollama. Progress prints safe case IDs, status
and latency. Results include total attempts, actual model calls, answered,
abstained, clarification, invalid response, timeout, unavailable, expected versus
unexpected abstention, canonical citation/claim audits, rejected model citation/
claim proposals, recovery counts and latency. Raw model text is never persisted.
Three consecutive transport/model-unavailable/timeout errors stop the run and
mark remaining cases as not run. No unavailable run is presented as a benchmark.

An expected safe abstention or clarification passes; an unexpected abstention is
a genuine usability failure. Citation/unsupported-claim counts measure exact
registry/canonical membership, not semantic entailment of upstream prose. A
model-generated row with an unknown ID or wrong source is counted separately
from any invalid content delivered to a user. Relevance checks require the
expected topic but do not certify every selected detail or a causal explanation.

## Verification results

Automated verification:

- 92 P5 tests passed: original 68 unchanged plus 24 focused hardening tests.
  Parameterized subtests additionally cover 27 obfuscated/case/Unicode keys,
  header/quoted-value variants and all permitted finding labels at the actual
  mocked provider boundary. This count is unittest methods, not subtest vectors.
- All original 27 retrieval cases and 14 mocked assistant cases passed.
- All 23 existing Python regression tests passed; catalog validation passed.
- Git whitespace checks and a separate untracked-file whitespace scan passed.

Live results in `evaluation/live-hardening-qwen2.5-7b-2026-11-22.json`:

| Metric | Result |
| --- | --- |
| Case attempts / model calls | 42 / 38 |
| Passed expectations / genuine failures | 40 / 2 |
| Answered | 35 |
| Abstained | 5 (3 expected, 2 unexpected) |
| Clarified | 2 (both expected) |
| Invalid responses / timeouts / unavailable | 0 / 0 / 0 |
| Returned citation failures / unsupported claims | 0 / 0 |
| Model proposal citation failures / unsupported claims | 0 / 0 |
| Explicitly recovered answers / model retries | 8 / 0 |
| Mean / median / maximum case latency | 2.1452 / 2.6417 / 3.3022 seconds |

The two unexpected abstentions were “What causes dangerous HTTP methods?” and
“What causes content security policy?”. They remain failed expectations in the
artifact; the fixture was not changed to conceal them. They indicate remaining
causal-question/corpus-depth usability limits, not leaked or fabricated claims.
All short remediation questions, including “How do I fix SQL injection?”, passed.

Original tests and both existing fixture suites are retained byte-for-byte; the
earlier nine-case live artifact remains a historical record, not a current pass
claim. The model digest is recorded as returned by the local tags endpoint; the
client does not independently hash the weight files or attest server settings.

The corpus is small and manually curated. A deterministic supplement does not
prove that a model understood a question; causal questions can exceed the depth
of the available general guidance. Broadening the catalog and independent,
analyst-reviewed evaluation remain future work. No backend or UI readiness claim
is inferred from a passing synthetic suite.
