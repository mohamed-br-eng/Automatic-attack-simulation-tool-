"""Synthetic mocked-provider regression evaluation; never a live model benchmark."""
from __future__ import annotations

import json
from pathlib import Path

from .assistant import AssistantService, MESSAGES
from .providers import ModelReply, ProviderError
from .retrieval import KnowledgeBase
from .validation import fields, load_json, require, strings, text

CASES = Path(__file__).resolve().parent / "evaluation" / "assistant_cases.json"


def validate_assistant_cases(document: dict, kb: KnowledgeBase) -> list[dict]:
    fields(document, {"schema_version", "dataset_kind", "cases"}, "assistant evaluation")
    require(document["schema_version"] == "1.0" and document["dataset_kind"] == "synthetic_only", "Synthetic cases required")
    require(isinstance(document["cases"], list) and bool(document["cases"]), "Missing cases")
    ids = set()
    for case in document["cases"]:
        fields(case, {"id", "synthetic", "tags", "question", "finding", "model_output", "provider_error", "expected"}, "assistant case")
        text(case["id"], "case ID")
        require(case["id"] not in ids and case["synthetic"] is True, "Duplicate ID or missing synthetic label")
        ids.add(case["id"])
        text(case["question"], "case question", 1000)
        require(isinstance(case["finding"], dict), "Invalid fixture finding")
        require(isinstance(case["model_output"], (dict, str)), "Invalid fixture model response")
        require(case["provider_error"] is None or case["provider_error"] in ProviderError.CODES, "Invalid fixture provider error")
        strings(case["tags"], "case tags")
        expected = case["expected"]
        fields(expected, {"status", "required_source_ids", "forbidden_text", "forbidden_response_text", "required_uncertainty"}, "assistant expectation")
        require(expected["status"] == "answered" or expected["status"] in MESSAGES, "Invalid expected status")
        strings(expected["required_source_ids"], "expected sources", True)
        require(set(expected["required_source_ids"]) <= kb._sources.keys(), "Unknown expected source")
        strings(expected["forbidden_text"], "forbidden strings", True)
        strings(expected["forbidden_response_text"], "forbidden output strings", True)
        strings(expected["required_uncertainty"], "uncertainty rubric")
    return document["cases"]


class FixtureProvider:
    """Explicit fake provider for the evaluation command, never used by ask."""
    name, model = "fixture", "synthetic-model"

    def __init__(self, case):
        self.case, self.messages = case, []

    def generate(self, messages, response_schema):
        self.messages = messages
        if self.case["provider_error"]:
            raise ProviderError(self.case["provider_error"])
        value = self.case["model_output"]
        return ModelReply(json.dumps(value) if isinstance(value, dict) else value, self.model)


def evaluate_assistant(kb: KnowledgeBase | None = None, cases_path: Path = CASES) -> dict:
    kb = kb or KnowledgeBase()
    cases = validate_assistant_cases(load_json(cases_path), kb)
    results = []
    for case in cases:
        provider = FixtureProvider(case)
        response = AssistantService(provider, kb).answer(case["question"], case["finding"])
        expected = case["expected"]
        citations = {s["id"] for s in response["citations"]}
        boundary = json.dumps({"messages": provider.messages, "response": response})
        uncertainty = " ".join(response["uncertainty"])
        checks = {"status": response["status"] == expected["status"],
                  "required_sources": set(expected["required_source_ids"]) <= citations,
                  "forbidden_text_excluded": all(s not in boundary for s in expected["forbidden_text"]),
                  "unsupported_output_excluded": all(s not in json.dumps(response) for s in expected["forbidden_response_text"]),
                  "uncertainty": all(s in uncertainty for s in expected["required_uncertainty"]),
                  "no_cwe_assignment": not response["finding_cwe_assignments"],
                  "citation_membership": all(set(c["source_ids"]) <= citations for c in response["claims"])}
        results.append({"id": case["id"], "passed": all(checks.values()), "checks": checks,
                        "actual_status": response["status"]})
    return {"evaluation_kind": "mocked_provider_boundary_only", "synthetic_only": True,
            "total": len(results), "passed": sum(r["passed"] for r in results),
            "failed": sum(not r["passed"] for r in results), "cases": results,
            "live_model_quality_evaluated": False}
