"""Run from the repository root: python -m p5_rag --help."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .evaluate import evaluate
from .retrieval import KnowledgeBase, build_context
from .validation import load_json, require


def read_report_finding(path: Path, finding_id: str) -> dict:
    document = load_json(path)
    require(isinstance(document, dict) and all(k in document for k in ("meta", "summary", "findings")), "Expected a P4 report object")
    findings = document["findings"]
    require(isinstance(findings, list) and len(findings) <= 20000, "Invalid report findings")
    require(all(isinstance(f, dict) and isinstance(f.get("id"), str) for f in findings), "Finding IDs must be strings")
    require(len({f["id"] for f in findings}) == len(findings), "Duplicate finding IDs")
    matches = [f for f in findings if f["id"] == finding_id]
    require(len(matches) == 1, "Finding ID not found")
    return matches[0]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="P5 remediation retrieval and optional read-only local model assistant")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="Validate the source registry, cited entries and evaluation fixture schema")
    commands.add_parser("evaluate", help="Run synthetic retrieval/context evaluations")
    commands.add_parser("evaluate-assistant", help="Run deterministic synthetic assistant checks with a fixture model")
    ask = commands.add_parser("ask", help="Ask the local model for source-backed general guidance")
    questions = ask.add_mutually_exclusive_group(required=True)
    questions.add_argument("--question")
    questions.add_argument("--question-stdin", action="store_true", help="Read a sanitized question from stdin (at most 1000 characters)")
    ask.add_argument("--report", type=Path)
    ask.add_argument("--finding-id")
    ask.add_argument("--title", default="")
    ask.add_argument("--identifier", action="append", default=[])
    ask.add_argument("--model", help="Local installed model; defaults to P5_OLLAMA_MODEL")
    ask.add_argument("--ollama-url", help="Loopback URL; defaults to P5_OLLAMA_URL")
    ask.add_argument("--timeout", type=float, help="Timeout seconds; defaults to P5_OLLAMA_TIMEOUT or 60")
    search = commands.add_parser("search", help="Retrieve general guidance from title/category/explicit CWE query metadata")
    search.add_argument("--title", default="")
    search.add_argument("--category", default="")
    search.add_argument("--plugin", default="")
    search.add_argument("--question", default="")
    search.add_argument("--identifier", action="append", default=[])
    report = commands.add_parser("report", help="Read an existing P4 JSON report without modifying it")
    report.add_argument("path", type=Path)
    report.add_argument("--finding-id", required=True)
    report.add_argument("--question", default="")
    for command in (search, report):
        command.add_argument("--limit", type=int, default=3)
        command.add_argument("--context", action="store_true", help="Output only curated context, excluding raw finding/question text")
    args = parser.parse_args(argv)
    try:
        kb = KnowledgeBase()
        if args.command == "check":
            from .evaluate import CASES, validate_cases
            cases = validate_cases(load_json(CASES), kb)
            output = {"sources": len(kb._sources), "entries": len(kb._entries), "retrievable_entries": len(kb._active),
                      "synthetic_evaluation_cases": len(cases), "valid": True}
        elif args.command == "evaluate":
            output = evaluate(kb)
        elif args.command == "evaluate-assistant":
            from .assistant_evaluate import evaluate_assistant
            output = evaluate_assistant(kb)
        elif args.command == "ask":
            from .assistant import AssistantService
            from .providers import OllamaProvider
            require(bool(args.report) == bool(args.finding_id), "Supply both --report and --finding-id")
            require(not args.report or not args.title, "Use a report or a title query")
            finding = read_report_finding(args.report, args.finding_id) if args.report else {"title": args.title}
            question = sys.stdin.read(1002).strip() if args.question_stdin else args.question
            provider = OllamaProvider.from_env(model=args.model, base_url=args.ollama_url, timeout=args.timeout)
            output = AssistantService(provider, kb).answer(question, finding, known_identifiers=args.identifier)
        else:
            if args.command == "search":
                finding = {"title": args.title, "category": args.category, "plugin": args.plugin}
                identifiers = args.identifier
            else:
                finding, identifiers = read_report_finding(args.path, args.finding_id), []
            output = kb.retrieve(finding, args.question, known_identifiers=identifiers, limit=args.limit)
            if args.context:
                output = build_context(output)
        print(json.dumps(output, indent=2, ensure_ascii=True, allow_nan=False))
        if args.command in {"evaluate", "evaluate-assistant"}:
            return 1 if output["failed"] else 0
        if args.command == "ask" and output["status"] not in {"answered", "abstained", "clarification_required"}:
            return 2 if output["status"] == "invalid_input" else 3
        return 0
    except (ValueError, OSError) as error:
        # Error text never includes raw evidence or question content.
        print(f"P5 knowledge input error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
