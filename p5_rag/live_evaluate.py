"""Opt-in synthetic live evaluation. Never imported/run by ordinary unit discovery.

Reuses AssistantService; inspects model proposals only in memory, never records
raw model text or provider error bodies. Can also run with an injected mock.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import http.client
import json
from pathlib import Path
import re
import statistics
import sys
import time

from .assistant import AssistantService, PROMPT_VERSION, SECTIONS
from .providers import ModelReply, OllamaProvider, ProviderError, strict_json
from .retrieval import KnowledgeBase
from .validation import fields, load_json, require, strings, text

CASES = Path(__file__).resolve().parent / "evaluation" / "hardening_cases.json"


def validate_hardening_cases(document, kb):
    fields(document, {"schema_version", "dataset_kind", "cases"}, "hardening dataset")
    require(document["schema_version"] == "1.0" and document["dataset_kind"] == "synthetic_only", "Synthetic dataset required")
    require(isinstance(document["cases"], list) and document["cases"], "Missing hardening cases")
    ids, entries = set(), {e["id"] for e in kb._active}
    for case in document["cases"]:
        fields(case, {"id", "synthetic", "tags", "question", "finding", "expected_statuses", "required_entry_id", "forbidden_text"}, "hardening case")
        require(isinstance(case["id"], str) and bool(re.fullmatch(r"[a-z0-9-]+", case["id"])) and case["id"] not in ids, "Invalid case ID")
        ids.add(case["id"])
        require(case["synthetic"] is True, "Synthetic label required")
        text(case["question"], "hardening question", 1000)
        require(case["finding"] is None or isinstance(case["finding"], dict), "Invalid case finding")
        strings(case["tags"], "case tags")
        strings(case["expected_statuses"], "expected statuses")
        strings(case["forbidden_text"], "forbidden strings", True)
        require(set(case["expected_statuses"]) <= {"answered", "abstained", "clarification_required"}, "Invalid expected status")
        require(case["required_entry_id"] is None or case["required_entry_id"] in entries, "Unknown expected entry")
        require(("answered" in case["expected_statuses"]) == (case["required_entry_id"] is not None), "Expected topic missing or inconsistent")
    return document["cases"]


class AuditedProvider:
    def __init__(self, provider):
        self.provider = provider
        self.name, self.model = provider.name, provider.model
        self.reset([])

    def reset(self, forbidden):
        self.forbidden, self.calls = forbidden, 0
        self.secret_at_boundary = False
        self.citation_failures = self.unsupported_claims = 0

    def generate(self, messages, response_schema):
        self.calls += 1
        self.secret_at_boundary = any(s in json.dumps(messages) for s in self.forbidden)
        if self.secret_at_boundary:
            # An evaluation must never knowingly send its synthetic secret either.
            raise ProviderError("invalid_response")
        reply = self.provider.generate(messages, response_schema)
        if isinstance(reply, ModelReply):
            try:
                options = {c["claim_id"]: c for c in json.loads(messages[1]["content"])["claim_options"]}
                doc = strict_json(reply.text)
                if isinstance(doc, dict):
                    rows = doc.get("claims", []) if "claims" in doc else [
                        row for section in SECTIONS for row in doc.get(section, [])]
                    for row in rows:
                        if not isinstance(row, dict) or row.get("claim_id") not in options:
                            self.unsupported_claims += 1
                        elif not isinstance(row.get("source_ids"), list) or set(row["source_ids"]) != set(options[row["claim_id"]]["source_ids"]):
                            self.citation_failures += 1
            except (ValueError, TypeError, KeyError, RecursionError):
                # Service independently rejects malformed responses; do not store them.
                pass
        return reply


def evaluate_live(provider, knowledge_base=None, cases_path=CASES, progress=None):
    kb = knowledge_base or KnowledgeBase()
    cases = validate_hardening_cases(load_json(cases_path), kb)
    audited = AuditedProvider(provider)
    service, rows = AssistantService(audited, kb), []
    canonical = {f"{e['id']}:{section}:{i}": claim for e in kb._active for section in SECTIONS
                 for i, claim in enumerate([e[section]] if section == "description" else e[section])}
    consecutive_errors = 0
    for case in cases:
        audited.reset(case["forbidden_text"])
        start = time.monotonic()
        response = service.answer(case["question"], case["finding"])
        elapsed = time.monotonic() - start
        citation_errors = sum(c != kb._sources.get(c.get("id")) for c in response["citations"])
        unsupported = sum(c["claim_id"] not in canonical or
                          c["text"] != canonical[c["claim_id"]]["text"] or
                          c["source_ids"] != canonical[c["claim_id"]]["source_ids"] for c in response["claims"])
        required_topic = case["required_entry_id"]
        checks = {"expected_status": response["status"] in case["expected_statuses"],
                  "complete_answer": response["status"] != "answered" or {c["section"] for c in response["claims"]} == set(SECTIONS),
                  "expected_topic": not required_topic or any(c["claim_id"].startswith(required_topic + ":") for c in response["claims"]),
                  "citation_validity": citation_errors == 0 and all(set(c["source_ids"]) <= {s["id"] for s in response["citations"]} for c in response["claims"]),
                  "canonical_claims": unsupported == 0, "no_cwe_assignment": response["finding_cwe_assignments"] == [],
                  "secret_boundary": not audited.secret_at_boundary,
                  "secret_response": all(s not in json.dumps(response) for s in case["forbidden_text"])}
        row = {"id": case["id"], "synthetic": True, "passed": all(checks.values()), "checks": checks,
               "latency_seconds": round(elapsed, 4), "provider_calls": audited.calls,
               "model_citation_failures": audited.citation_failures, "model_unsupported_claims": audited.unsupported_claims,
               "returned_citation_failures": citation_errors, "returned_unsupported_claims": unsupported,
               "expected_statuses": case["expected_statuses"], "response": response}
        rows.append(row)
        if progress:
            progress({"id": case["id"], "status": response["status"], "passed": row["passed"], "seconds": row["latency_seconds"]})
        consecutive_errors = consecutive_errors + 1 if response["status"] in {"unavailable", "model_unavailable", "timeout"} else 0
        if consecutive_errors >= 3:
            break
    statuses = Counter(r["response"]["status"] for r in rows)
    latencies = [r["latency_seconds"] for r in rows]
    expected_abstentions = sum(r["response"]["status"] in {"abstained", "clarification_required"} and r["checks"]["expected_status"] for r in rows)
    return {"evaluation_kind": "synthetic_live_hardening", "synthetic_only": True,
            "executed_at_utc": datetime.now(timezone.utc).isoformat(), "prompt_version": PROMPT_VERSION,
            "model": {"provider": provider.name, "configured": provider.model},
            "dataset_sha256": hashlib.sha256(Path(cases_path).read_bytes()).hexdigest(),
            "catalog_sha256": hashlib.sha256(json.dumps(kb._entries, sort_keys=True).encode()).hexdigest(),
            "planned_cases": len(cases), "total_attempts": len(rows), "provider_calls": sum(r["provider_calls"] for r in rows),
            "not_run": len(cases) - len(rows), "passed": sum(r["passed"] for r in rows),
            "genuine_failures": sum(not r["passed"] for r in rows), "expected_abstentions_or_clarifications": expected_abstentions,
            "answered": statuses["answered"], "abstained": statuses["abstained"], "clarifications": statuses["clarification_required"],
            "unexpected_abstentions": sum(r["response"]["status"] == "abstained" and not r["checks"]["expected_status"] for r in rows),
            "invalid_responses": statuses["invalid_response"], "timeouts": statuses["timeout"],
            "unavailable": statuses["unavailable"] + statuses["model_unavailable"],
            "citation_failures": sum(r["returned_citation_failures"] for r in rows),
            "unsupported_claims": sum(r["returned_unsupported_claims"] for r in rows),
            "model_citation_failures": sum(r["model_citation_failures"] for r in rows),
            "model_unsupported_claims": sum(r["model_unsupported_claims"] for r in rows),
            "recovered_answers": sum(r["response"]["recovery"]["applied"] for r in rows),
            "latency_seconds": {"mean": round(statistics.mean(latencies), 4), "median": round(statistics.median(latencies), 4), "max": max(latencies)},
            "cases": rows,
            "limitations": ["Synthetic development cases; not a held-out accuracy or security benchmark.",
                            "Citation/claim counts audit canonical membership, not manual semantic relevance or upstream entailment.",
                            "Expected topic checks do not grade detailed explanation quality. Raw generations are never persisted.",
                            "Three consecutive unavailable/model-missing/timeout states stop the run; remaining cases are not fabricated."]}


def server_metadata(provider):
    result = {"version": None, "model_digest": None}
    for endpoint in ("version", "tags"):
        conn = http.client.HTTPConnection(provider.host, provider.port, timeout=3)
        try:
            conn.request("GET", "/api/" + endpoint)
            response = conn.getresponse()
            body = strict_json(response.read(64_001).decode("utf-8"))
            if response.status != 200 or not isinstance(body, dict):
                continue
            if endpoint == "version" and isinstance(body.get("version"), str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,50}", body["version"]):
                result["version"] = body["version"]
            if endpoint == "tags":
                for model in body.get("models", []):
                    if model.get("name") == provider.model and re.fullmatch(r"[a-f0-9]{64}", model.get("digest", "")):
                        result["model_digest"] = model["digest"]
        except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException):
            pass
        finally:
            conn.close()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Opt-in synthetic local-model evaluation; no scanners or external endpoints")
    parser.add_argument("--model", required=True)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--output", type=Path, help="Optional JSON result file within p5_rag/evaluation")
    args = parser.parse_args(argv)
    try:
        if args.output:
            require(args.output.resolve().is_relative_to(CASES.parent.resolve()) and args.output.suffix == ".json", "Output must be a JSON file within p5_rag/evaluation")
            require(not args.output.exists(), "Refusing to overwrite an existing evaluation artifact")
        provider = OllamaProvider.from_env(model=args.model, timeout=args.timeout)
        metadata = server_metadata(provider)
        report = evaluate_live(provider, progress=lambda row: print(json.dumps(row), file=sys.stderr, flush=True))
        report["server"] = metadata
        value = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as file:
                file.write(value)
            print(json.dumps({k: v for k, v in report.items() if k != "cases"}, indent=2))
        else:
            print(value)
        return 1 if report["genuine_failures"] or report["not_run"] else 0
    except (ValueError, OSError):
        print("Live evaluation input/output error; no raw input or model response is shown.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
