"""Finite SSE v1: progress first; answer events only from a fully validated DTO."""
from __future__ import annotations

import json
import re

from .http_contract import validate_response
from .assistant import SECTIONS
from .validation import require

PHASES = ("accepted", "retrieving", "generating", "validating", "preparing")
MAX_STREAM_BYTES = 256_000


def result_events(response):
    # Validate the whole result BEFORE yielding even the first content event.
    validate_response(response)
    if response["status"] == "answered":
        for citation in response["citations"]:
            yield "citation", {"citation": citation}
        for section in SECTIONS:
            yield "section", {"name": section, "claims": response["sections"][section]}
    else:
        kind = {"clarification_required": "clarification", "abstained": "abstention"}.get(response["status"], "error")
        yield kind, {"status": response["status"], "message": response["answer_text"]}
    if "answer_markdown" in response:
        # Whole Markdown is validated before any chunk is exposed. No model tokens.
        markdown = response["answer_markdown"]
        chunk_size = max(768, (len(markdown) + 11) // 12)  # At most 12 Markdown events.
        for index, offset in enumerate(range(0, len(markdown), chunk_size)):
            yield "markdown", {"index": index, "text": markdown[offset:offset + chunk_size], "presentation": response["presentation"]}
    yield "uncertainty", {key: response[key] for key in ("uncertainty", "requires_verification", "finding_cwe_assignments")}
    yield "complete", {"status": response["status"], "response": response}


def encode_event(request_id, sequence, event, payload):
    require(bool(re.fullmatch(r"[a-f0-9-]{36}", request_id)) and type(sequence) is int and sequence > 0, "Invalid event identity")
    require(event in {"status", "citation", "section", "uncertainty", "clarification", "abstention", "error", "complete", "markdown"}, "Invalid event kind")
    if event == "status":
        require(payload.get("phase") in PHASES, "Invalid progress phase")
    data = {"version": "1.0", "request_id": request_id, "sequence": sequence, **payload}
    return (f"id: {request_id}:{sequence}\nevent: {event}\ndata: "
            + json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n\n").encode("utf-8")
