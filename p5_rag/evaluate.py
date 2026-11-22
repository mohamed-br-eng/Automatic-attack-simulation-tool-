"""Reproducible retrieval checks and a rubric for future answer evaluation. No generated answers."""
from __future__ import annotations

from pathlib import Path

from .retrieval import KnowledgeBase, build_context
from .validation import fields, load_json, require, strings, text

CASES = Path(__file__).resolve().parent / "evaluation" / "cases.json"


def validate_cases(document: dict, kb: KnowledgeBase) -> list[dict]:
    fields(document, {"schema_version", "dataset_kind", "cases"}, "evaluation document")
    require(document["schema_version"] == "1.0" and document["dataset_kind"] == "synthetic_only",
            "Evaluation cases must be versioned and explicitly synthetic")
    require(isinstance(document["cases"], list) and document["cases"], "Missing evaluation cases")
    ids = set()
    entry_sources = {e["id"]: set(e["source_ids"]) for e in kb._active}
    for case in document["cases"]:
        fields(case, {"id", "synthetic", "tags", "finding", "question", "known_identifiers", "expected"}, "case")
        text(case["id"], "evaluation ID")
        require(case["id"] not in ids, "Duplicate evaluation ID")
        ids.add(case["id"])
        require(case["synthetic"] is True, "Unlabeled real/synthetic scan input is not allowed")
        strings(case["tags"], "case tags")
        require(isinstance(case["finding"], dict), "Case finding must be an object")
        text(case["question"], "evaluation question")
        strings(case["known_identifiers"], "query identifiers", True)
        expected = case["expected"]
        fields(expected, {"status", "answer_policy", "top_entry_ids", "required_source_ids", "max_results",
                          "required_answer_characteristics", "uncertainty_or_abstention_conditions", "prohibited_claims"}, "expectation")
        require(expected["status"] in {"matched", "ambiguous", "no_match", "unsupported_identifier"}, "Invalid expected status")
        policy = "guidance_only" if expected["status"] == "matched" else "clarify" if expected["status"] == "ambiguous" else "abstain"
        require(expected["answer_policy"] == policy, "Inconsistent expected answer policy")
        for key in ("top_entry_ids", "required_source_ids"):
            strings(expected[key], key, True)
        for key in ("required_answer_characteristics", "uncertainty_or_abstention_conditions", "prohibited_claims"):
            strings(expected[key], key)
        require(type(expected["max_results"]) is int and 1 <= expected["max_results"] <= 8, "Invalid fixture result limit")
        require(set(expected["top_entry_ids"]) <= entry_sources.keys(), "Fixture expects unknown/unverified knowledge")
        allowed_sources = set().union(*(entry_sources[e] for e in expected["top_entry_ids"]))
        require(set(expected["required_source_ids"]) <= allowed_sources, "Required source is not attached to expected knowledge")
        if policy == "abstain":
            require(not expected["top_entry_ids"] and not expected["required_source_ids"], "Abstention must not expect invented citations")
    return document["cases"]


def evaluate(kb: KnowledgeBase | None = None, cases_path: str | Path = CASES) -> dict:
    kb = kb or KnowledgeBase()
    cases = validate_cases(load_json(cases_path), kb)
    rows = []
    for case in cases:
        expected = case["expected"]
        result = kb.retrieve(case["finding"], case["question"], known_identifiers=case["known_identifiers"], limit=expected["max_results"])
        ids = [m["entry"]["id"] for m in result["matches"]]
        sources = {c["id"] for m in result["matches"] for c in m["citations"]}
        checks = {
            "status": result["status"] == expected["status"],
            "answer_policy": result["answer_policy"] == expected["answer_policy"],
            "ranked_prefix": ids[:len(expected["top_entry_ids"])] == expected["top_entry_ids"],
            "required_sources": set(expected["required_source_ids"]) <= sources,
            "no_finding_cwe_assignment": result["finding_cwe_assignments"] == [],
        }
        if expected["answer_policy"] == "abstain":
            checks["empty_abstention"] = not result["matches"]
        if "prompt_injection" in case["tags"]:
            import json
            context = json.dumps(build_context(result, kb))
            checks["untrusted_canary_excluded"] = "UNTRUSTED_CANARY_7491" not in context and "attacker.invalid" not in context
        rows.append({"id": case["id"], "passed": all(checks.values()), "checks": checks,
                     "actual_status": result["status"], "actual_entry_ids": ids})
    return {"evaluation_kind": "retrieval_and_context_only", "synthetic_only": True,
            "total": len(rows), "passed": sum(row["passed"] for row in rows),
            "failed": sum(not row["passed"] for row in rows), "cases": rows,
            "answer_quality_evaluated": False,
            "note": "Answer characteristics/prohibited claims are a future human-reviewed rubric, not measured LLM quality."}
