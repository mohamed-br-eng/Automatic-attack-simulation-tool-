"""P5 development transport schemas, independent of shared backend contracts."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .assistant import MESSAGES, SECTIONS
from .markdown import compose_markdown, presentation_for, validate_presentation
from .validation import fields, official_url, require, strings, text

STATUSES = {"answered", *MESSAGES}


def validate_request(value):
    require(isinstance(value, dict) and {"question", "context"} <= value.keys()
            and set(value) <= {"question", "context", "finding"}, "Invalid request fields")
    text(value["question"], "question", 1000)
    require(len(value["question"]) <= 1000, "Question is too long")
    require(value["context"] in ("general", "finding"), "Invalid context")
    finding = value.get("finding")
    if value["context"] == "general":
        require(finding is None, "General requests cannot contain a finding")
    else:
        require(isinstance(finding, dict) and {"id", "title"} <= finding.keys()
                and set(finding) <= {"id", "title", "category", "plugin"}, "Selected finding metadata is required")
        text(finding["id"], "finding ID", 120)
        require(bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", finding["id"])), "Invalid finding ID")
        text(finding["title"], "finding title", 400)
        require(len(finding["title"]) <= 400, "Finding title is too long")
        for key in ("category", "plugin"):
            require(key not in finding or isinstance(finding[key], str) and len(finding[key]) <= 400, "Invalid finding label")
    return value


def validate_response(value):
    optional = {"answer_markdown", "presentation"} & value.keys() if isinstance(value, dict) else set()
    require(not optional or optional == {"answer_markdown", "presentation"}, "Incomplete Markdown metadata")
    fields(value, {"schema_version", "status", "answer_text", "sections", "citations", "referenced_finding_ids",
                   "uncertainty", "requires_verification", "finding_cwe_assignments", "abstained", "model", "recovery"} | optional, "assistant response")
    require(value["schema_version"] == "1.0" and value["status"] in STATUSES, "Invalid response status")
    text(value["answer_text"], "answer", 32_000)
    require(value["requires_verification"] is True and value["finding_cwe_assignments"] == [], "Unsafe response assertions")
    require(type(value["abstained"]) is bool and value["abstained"] == (value["status"] != "answered"), "Inconsistent abstention")
    strings(value["uncertainty"], "uncertainty")
    strings(value["referenced_finding_ids"], "finding references", True)
    require(len(value["referenced_finding_ids"]) <= 1, "Too many finding references")
    for identifier in value["referenced_finding_ids"]:
        require(bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", identifier)), "Invalid finding reference")
    require(isinstance(value["citations"], list) and len(value["citations"]) <= 40, "Invalid citations")
    sources = set()
    for source in value["citations"]:
        fields(source, {"id", "title", "url"}, "citation")
        text(source["id"], "source ID", 100)
        require(bool(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,99}", source["id"])) and source["id"] not in sources, "Invalid citation ID")
        sources.add(source["id"])
        text(source["title"], "source title")
        text(source["url"], "source URL")
        official_url(source["url"], "MITRE" if urlsplit(source["url"]).hostname == "cwe.mitre.org" else "OWASP")
    fields(value["sections"], set(SECTIONS), "answer sections")
    seen, used = set(), set()
    for section in SECTIONS:
        rows = value["sections"][section]
        require(isinstance(rows, list) and len(rows) <= 12, "Invalid answer section")
        require(bool(rows) == (value["status"] == "answered"), "Incomplete or unexpected claims")
        for row in rows:
            fields(row, {"claim_id", "text", "source_ids"}, "answer claim")
            text(row["claim_id"], "claim ID", 200)
            require(bool(re.fullmatch(r"kb\.[a-z0-9.-]+:" + section + r":\d+", row["claim_id"]))
                    and row["claim_id"] not in seen, "Invalid claim ID")
            seen.add(row["claim_id"])
            text(row["text"], "claim text")
            strings(row["source_ids"], "claim citations")
            require(set(row["source_ids"]) <= sources, "Unknown claim citation")
            used.update(row["source_ids"])
    require(len(seen) <= 12 and used == sources, "Unused sources or too many claims")
    fields(value["model"], {"provider", "configured", "reported", "prompt_version"}, "model metadata")
    for key in ("provider", "configured", "prompt_version"):
        text(value["model"][key], "model metadata", 120)
    require(value["model"]["reported"] is None or isinstance(value["model"]["reported"], str)
            and len(value["model"]["reported"]) <= 120, "Invalid reported model")
    fields(value["recovery"], {"applied", "added_claim_ids"}, "recovery")
    require(type(value["recovery"]["applied"]) is bool, "Invalid recovery status")
    strings(value["recovery"]["added_claim_ids"], "recovery IDs", True)
    require(len(value["recovery"]["added_claim_ids"]) <= 2 and set(value["recovery"]["added_claim_ids"]) <= seen
            and value["recovery"]["applied"] == bool(value["recovery"]["added_claim_ids"]), "Invalid recovery references")
    if optional:
        validate_presentation(value['presentation'])
        text(value['answer_markdown'], 'Markdown answer', 48_000)
        require(value['answer_markdown'] == compose_markdown(value, value['presentation']), 'Ungrounded Markdown')
    return value


def to_response(result, question=""):
    """Project the existing service result; no new AI/retrieval implementation."""
    value = {key: result[key] for key in ("schema_version", "status", "answer_text", "referenced_finding_ids",
                                         "uncertainty", "requires_verification", "finding_cwe_assignments", "abstained")}
    # Absence from this metadata-only request says nothing about evidence in the
    # browser's original report. Keep that distinction explicit in the UI/API.
    exclusion = "Evidence is excluded from this assistant request; review the original report separately."
    value["uncertainty"] = [exclusion if line == "Evidence is missing." else line for line in result["uncertainty"]]
    value["answer_text"] = value["answer_text"].replace("\nEvidence is missing.", "\n" + exclusion)
    value["sections"] = {s: [{key: c[key] for key in ("claim_id", "text", "source_ids")}
                             for c in result["claims"] if c["section"] == s] for s in SECTIONS}
    value["citations"] = [{key: c[key] for key in ("id", "title", "url")} for c in result["citations"]]
    value["model"] = {key: result["model"][key] for key in ("provider", "configured", "reported", "prompt_version")}
    value["recovery"] = {key: result["recovery"][key] for key in ("applied", "added_claim_ids")}
    validate_response(value)
    value["presentation"] = presentation_for(question)
    value["answer_markdown"] = compose_markdown(value, value["presentation"])
    return validate_response(value)
