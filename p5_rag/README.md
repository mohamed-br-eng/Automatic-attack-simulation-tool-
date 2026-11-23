# P5 offline remediation knowledge base

This standalone P5 module provides curated remediation knowledge, deterministic retrieval and synthetic evaluation cases, with an optional read-only local model assistant. It has **no Python runtime dependencies beyond Python 3.11+**, no database connection, no vector database and no embedding model. Baseline retrieval never uses the network; the optional Ollama provider connects only to a configured loopback HTTP service. It never runs scanners or fetches source URLs.

See [ASSISTANT.md](ASSISTANT.md) for Ollama installation, local-only configuration, the replaceable provider interface, constrained answer generation, redaction and failure states. The assistant reuses this corpus and retrieval unchanged.

The focused Unicode-redaction and answer-completeness fixes, regression results,
and 42-question live evaluation are documented in [HARDENING.md](HARDENING.md).

All work is local on `rag`, based on `c5a3ae4` (the latest fetched `origin/integration/frontend-backend` at inspection). P1–P4 modules, shared models and the dashboard are unchanged.

## Run

From the repository root:

```powershell
python -m p5_rag check
python -m p5_rag search --title "Likely IDOR" --category "A01:2025 Broken Access Control" --context
python -m p5_rag search --identifier CWE-89 --question "What should be reviewed?"
python -m p5_rag evaluate
python -m p5_rag evaluate-assistant
python -m unittest discover -s p5_rag/tests -v
```

Read a P4 report without modifying it:

```powershell
python -m p5_rag report path/to/report.json --finding-id FINDING_ID --context
```

The CLI returns JSON. Exit codes: 0 for successful use (including abstention), 1 for evaluation failures, 2 for invalid input/configuration/file errors, 3 for assistant provider/context failures. `no_match` is a valid retrieval outcome, not a CLI error. JSON files are limited to 2 MB by this module; this is independent from the dashboard's 10 MB import policy. No sample file is presented as a real scan.

## Repository inspection and available fields

Inspected `core/finding.py`, `core/plugin.py`, `core/context.py`, `reporting/report.py`, P4 plugins/README, P5 schemas/adapters/API abstraction and the existing report fixture. The shared Finding model remains a provisional P4 proposal owned by P1; no fields are changed here.

| Finding field | Baseline behavior |
| --- | --- |
| `title` | Main specific-topic lexical signal; bounded to 400 characters |
| `category` | Exact normalized category/alias signal; broad categories lead to clarification |
| `plugin` | Small supporting signal; not proof of a vulnerability |
| `severity`, `cvss_score`, `cvss_vector`, `epss` | Available as report metadata, but not used to decide knowledge relevance or recompute risk |
| `evidence`, `recommendation`, `request`, `response`, `target` | Excluded from ranking and curated context to reduce contamination and disclosure |
| `id`, `timestamp` | Available in source reports; not transformed into knowledge assertions |
| CWE | **Absent from the current model.** No CWE is inferred or written into a finding |

`known_identifiers=["CWE-89"]` is optional **query metadata**, separate from Finding. Only explicit CWE-N values are accepted. A missing identifier stays missing. An unsupported identifier means unsupported by this small corpus, not nonexistent globally. Arbitrary `cwe_id` extensions and CWE strings in evidence are ignored.

P4 reports use `meta`, `summary`, `findings`. The CLI reads the selected finding, checks IDs and container shape, and does not claim full report/scoring validation. P5's existing report adapter remains responsible for its own report validation. Null/omitted scores remain unavailable; the shared model's existing zero default is not reinterpreted.

## Architecture and data schema

| File | Responsibility |
| --- | --- |
| `data/sources.json` | 17 authoritative source records with official URL, title, publisher, reviewed sections, license and retrieval metadata |
| `data/entries.json` | 8 curated knowledge entries with cited description, remediation and verification claims |
| `validation.py` | Strict field/type/reference/date/URL/mapping validation; duplicate JSON key and nonfinite-constant rejection |
| `retrieval.py` | Offline deterministic ranking, uncertainty policy and canonical context projection |
| `evaluate.py` | Synthetic fixture validation and retrieval/context evaluation |
| `evaluation/cases.json` | 27 explicitly synthetic findings/questions with expected retrieval and future answer rubrics |
| `__main__.py` | JSON CLI for baseline retrieval and optional local-model `ask` |
| `assistant.py`, `providers.py`, `redaction.py` | Read-only assistant orchestration, replaceable model protocol and redaction |
| `assistant_evaluate.py`, `evaluation/assistant_cases.json` | Mocked-provider evaluation; 14 new synthetic cases |
| `tests/test_assistant.py`, `ASSISTANT.md` | Assistant/transport tests, setup and integration documentation |
| `tests/test_hardening.py`, `HARDENING.md` | Provider-boundary security/completeness regressions, root causes and remaining limits |
| `live_evaluate.py`, `evaluation/hardening_cases.json` | Opt-in live evaluation using 42 separate synthetic cases |
| `tests/test_knowledge.py` | Schema, source, ranking, missing-data, context-boundary, CLI and evaluation regression tests |
| `templates/pending-entry.json` | Ingestion starter, excluded from the live corpus |

Each entry has a stable `kb.*` ID, title/category, aliases, category aliases, plugin hints, cited description, cited remediation/verification steps, limitations, source IDs, reviewed date/status and scanner scope. Each mapping records an identifier, supporting source and `relation: "concept_reference"`. It describes the **knowledge topic**, not a diagnosis or a Finding assignment.

Each source includes an official HTTPS URL, source title, publisher, identifier(s) supported by that exact definition/category URL, section locators, review status, retrieval date and license metadata. Publication/update dates are null where a reliable page-level date was not established; retrieval dates are not presented as publication dates. No verbatim body excerpts, complete copied pages or fabricated revision hashes are stored.

Validation enforces citations for every description/remediation/verification claim, matching MITRE definition URL/identifier and OWASP edition/category URL, unique IDs, and mapping source membership. It cannot prove that prose accurately represents a source: that remains a manual review responsibility.

## Coverage and provenance

Implemented P4 scanner topics: weak password acceptance, authentication attempt throttling, object-level authorization/IDOR, SSRF and HTTP method restrictions. SQL injection, XSS and CSP entries are labeled `planned` because their P3 scanners are not implemented in this checkout; they support planned web work and existing dashboard fixtures without claiming scan coverage.

All 8 entries have verified sources. OWASP Cheat Sheets supply practical guidance; MITRE CWE definitions support the relevant concept identifiers. OWASP Top 10:2025 pages explicitly support category relationships where recorded. Broad HTTP-method hardening has no CWE mapping; missing CSP is not assigned CWE-79. A related CWE never becomes `finding_cwe_assignments`; that output remains empty.

Examples of cited sources: [OWASP Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html), [OWASP IDOR Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html), [OWASP SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [MITRE CWE-307](https://cwe.mitre.org/data/definitions/307.html), [MITRE CWE-639](https://cwe.mitre.org/data/definitions/639.html). Exact source IDs/URLs and review metadata are in `data/sources.json` and returned with retrieval results.

See [DATA_NOTICES.md](DATA_NOTICES.md) for attribution, licenses and the change notice. Verification steps are P5 operational adaptations of the cited guidance for controlled authorized testing; they are not quotes or observations from actual scans.

## Retrieval strategy

The baseline normalizes case/accents and matches bounded titles/questions to curated aliases. It uses no external index or generated embeddings.

- Explicit supported CWE reference: 100 ranking units per exact concept match.
- Title alias score: 3 × text score. Exact phrase scores 12 plus up to 4 meaningful tokens; partial matches need at least 2 meaningful terms and 75% alias coverage, scoring 2 per matching term.
- Question alias score: 1 × text score; questions are not copied into curated context.
- Exact normalized category: 5 units; plugin hint: 2 units.
- Stable tie-break: ascending knowledge ID. Scores are **not probabilities, confidence or priority**.
- Broad-only results, a top-score gap of at most 4 units, multiple different provided concepts or a conflicting identifier/title produce `ambiguous` / `clarify`.
- Unknown topics return `no_match` / `abstain`. Unsupported explicit IDs return `unsupported_identifier` / `abstain`, without silently substituting a CWE.
- A matched result returns only specific candidates scoring at least half the leader's score. All scores/decisions are calculated before applying the requested result limit.

Return values include ranked entries, cited source metadata, match reasons, status/policy, missing-field diagnostics and `requires_verification: true`. Missing evidence is reported as missing; supplied evidence remains unreviewed. Retrieval does not interpret contradictory HTTP excerpts or adjudicate scanner findings. The evaluation rubric requires later answers to acknowledge such contradictions.

## Retrieval context boundary

```python
from p5_rag import KnowledgeBase, build_context

kb = KnowledgeBase()
result = kb.retrieve(
    {"title": "Likely IDOR", "category": "A01:2025 Broken Access Control"},
    question="What should we review before confirming this?",
)
context = build_context(result, kb)
```

This interface is independent of FastAPI. `build_context` reconstructs knowledge text and citations from the validated local catalog by stable entry ID, rather than trusting mutable text/URLs in a result object. It rejects unknown/duplicate/unverified knowledge IDs and derives the answer policy itself. Raw title/category/plugin text, questions, targets, evidence, recommendations and HTTP data are not copied into this context.

The optional assistant uses an independently defined instruction layer, honors clarify/abstain results, and validates exact selections of source-backed claims before rendering canonical text. It does not expose unrestricted model prose or raw evidence. See [ASSISTANT.md](ASSISTANT.md). Human-reviewed evidence may later be supplied through a deliberately separate untrusted-data path with redaction and adversarial evaluation. Do not concatenate arbitrary report text into a system prompt or accept client-supplied result objects as authorization. There is no P1 HTTP endpoint, model tool execution, automatic remediation or full prompt-injection solution.

## Ingestion and updates

1. Select an official OWASP or MITRE source and read its relevant sections. Check publisher/URL, mapping definition, licensing and update context.
2. Add/update a source record with stable ID, actual retrieval date, exact title/URL, reviewed sections and attribution. Leave unknown publication/update dates null. If access/review fails, use `pending_verification`; do not invent the source's claims.
3. Use `templates/pending-entry.json` as a structure, not as guidance. Write short original paraphrases, attach source IDs per claim, and distinguish derived verification suggestions from observed results. Preserve IDs for the same topic; splits/new topics get new IDs.
4. Keep incomplete/new entries pending. Verified entries cannot cite pending sources; pending entries never participate in retrieval. A changed source requires re-review of dependent entries before marking them verified again.
5. Confirm every CWE and edition-specific OWASP reference against the authoritative page. Do not add a CWE just because its category seems close.
6. Add independent synthetic evaluation cases, positive/negative tests and answer requirements. Run `check`, `evaluate` and unit tests before treating the update as ready.

No automatic ingestion job marks entries verified. The catalog is manually curated; official content can change after the retrieval date. Review on upstream changes and before demonstrations/releases. Do not scrape or redistribute entire source pages as an update shortcut.

## Limits

Eight topics are not comprehensive vulnerability coverage. Aliases are mainly English with a few French legacy labels; lexical matching can miss paraphrases or match negated text (e.g. “no weak credentials found”). `guidance_only` never means a positive diagnosis. The system excludes raw evidence instead of trying to understand it, so it cannot resolve contradictory evidence automatically. Runtime source liveness and semantic citation entailment are not checked; manual source review remains essential. Synthetic live smoke/hardening runs are available, but do not establish general answer accuracy or model safety. See [EVALUATION.md](EVALUATION.md).

Only `p5_rag/` files are added. Shared contracts, scoring, P1–P4 code and dashboard files stay unchanged. No commits, pushes, merges or PRs are performed by this module.

## Local dashboard API

The optional P5-owned development API and React assistant integration are described
in [LOCAL_API.md](LOCAL_API.md). Run `python -m p5_rag.dev_api --model qwen2.5:7b`
from the repository root. This reuses the existing assistant and does not define
P1 backend routes or expose Ollama directly to the browser.
