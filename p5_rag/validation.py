"""Strict data validation without third-party runtime dependencies."""
from __future__ import annotations

from datetime import date
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

MAX_JSON_BYTES = 2_000_000
PUBLISHER_HOSTS = {
    "OWASP": {"cheatsheetseries.owasp.org", "top10.owasp.org", "owasp.org"},
    "MITRE": {"cwe.mitre.org"},
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def text(value, name: str, maximum: int = 2000) -> None:
    require(isinstance(value, str) and 0 < len(value.strip()) <= maximum, f"Invalid {name}")


def fields(value, names: set[str], name: str) -> None:
    require(isinstance(value, dict) and set(value) == names, f"Unexpected or missing fields in {name}")


def strings(value, name: str, allow_empty: bool = False) -> None:
    require(isinstance(value, list) and (allow_empty or len(value) > 0), f"Invalid {name}")
    for item in value:
        text(item, name)
    require(len(value) == len(set(value)), f"Duplicate {name}")


def iso_date(value, name: str, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    require(isinstance(value, str) and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)), f"Invalid {name}")
    date.fromisoformat(value)


def official_url(value, publisher: str) -> None:
    text(value, "source URL")
    url = urlsplit(value)
    require(url.scheme == "https" and url.hostname in PUBLISHER_HOSTS[publisher]
            and not url.username and not url.password and url.port in (None, 443)
            and not url.query, "Source URL must use an approved official HTTPS host without credentials/query")


def load_json(path: str | Path):
    path = Path(path)
    require(path.stat().st_size <= MAX_JSON_BYTES, "JSON file exceeds the 2 MB local-module limit")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, f"Duplicate JSON key: {key}")
            result[key] = value
        return result
    def constant(value):
        raise ValueError(f"Non-JSON numeric constant: {value}")
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=pairs, parse_constant=constant)


def validate_sources(document: dict) -> dict[str, dict]:
    fields(document, {"schema_version", "sources"}, "source registry")
    require(document["schema_version"] == "1.0", "Unsupported source schema version")
    require(isinstance(document["sources"], list) and document["sources"], "Sources must be a nonempty array")
    result = {}
    for source in document["sources"]:
        fields(source, {"id", "title", "publisher", "url", "identifiers", "sections", "retrieved_on",
                        "published_on", "last_updated_on", "review_status", "review_notes", "license"}, "source")
        text(source["id"], "source ID", 100)
        require(source["id"] not in result, "Duplicate source ID")
        text(source["publisher"], "publisher")
        require(source["publisher"] in PUBLISHER_HOSTS, "Unapproved publisher")
        official_url(source["url"], source["publisher"])
        text(source["title"], "source title")
        text(source["review_notes"], "review notes")
        strings(source["identifiers"], "source identifiers", True)
        path = urlsplit(source["url"]).path
        if source["publisher"] == "MITRE":
            match = re.fullmatch(r"/data/definitions/([1-9]\d*)(?:\.html)?", path)
            require(bool(match) and source["identifiers"] == ["CWE-" + match[1]],
                    "MITRE identifier must match the official definition URL")
        elif urlsplit(source["url"]).hostname == "top10.owasp.org":
            match = re.match(r"/2025/A(\d{2})_2025-", path)
            require(bool(match) and source["identifiers"] == ["A" + match[1] + ":2025"],
                    "OWASP category identifier must match its edition/URL")
        else:
            require(source["identifiers"] == [], "Do not assign weakness IDs to general cheat sheets")
        strings(source["sections"], "source sections")
        text(source["review_status"], "source review status")
        require(source["review_status"] in {"verified", "pending_verification"}, "Invalid source review status")
        iso_date(source["retrieved_on"], "retrieval date", source["review_status"] != "verified")
        iso_date(source["published_on"], "publication date", True)
        iso_date(source["last_updated_on"], "update date", True)
        fields(source["license"], {"label", "url"}, "source license")
        text(source["license"]["label"], "license label")
        text(source["license"]["url"], "license URL")
        license_url = urlsplit(source["license"]["url"])
        require(license_url.scheme == "https" and license_url.hostname in
                {"creativecommons.org", "cwe.mitre.org", "github.com"}
                and not license_url.username and not license_url.password, "Invalid license URL")
        result[source["id"]] = source
    return result


def validate_entries(document: dict, sources: dict[str, dict]) -> list[dict]:
    fields(document, {"schema_version", "entries"}, "knowledge document")
    require(document["schema_version"] == "1.0", "Unsupported knowledge schema version")
    require(isinstance(document["entries"], list), "Entries must be an array")
    seen = set()
    for entry in document["entries"]:
        fields(entry, {"id", "title", "category", "description", "aliases", "category_aliases", "plugins",
                       "cwe_mappings", "owasp_mappings", "remediation", "verification", "limitations",
                       "source_ids", "review_status", "reviewed_on", "scanner_scope"}, "knowledge entry")
        for key in ("id", "title", "category"):
            text(entry[key], key)
        require(bool(re.fullmatch(r"kb\.[a-z0-9.-]+", entry["id"])), "Invalid stable knowledge ID")
        require(entry["id"] not in seen, "Duplicate knowledge ID")
        seen.add(entry["id"])
        text(entry["review_status"], "entry review status")
        require(entry["review_status"] in {"verified", "pending_verification"}, "Invalid entry status")
        iso_date(entry["reviewed_on"], "entry review date", entry["review_status"] != "verified")
        text(entry["scanner_scope"], "scanner scope")
        require(entry["scanner_scope"] in {"implemented", "planned"}, "Invalid scanner scope")
        for key in ("aliases", "category_aliases", "plugins", "limitations"):
            strings(entry[key], key, key == "plugins")
        strings(entry["source_ids"], "entry source IDs")
        require(set(entry["source_ids"]) <= sources.keys(), "Unknown citation source")
        if entry["review_status"] == "verified":
            require(all(sources[s]["review_status"] == "verified" for s in entry["source_ids"]),
                    "Verified entry cites an unverified source")
        claims = [entry["description"]]
        for key in ("remediation", "verification"):
            require(isinstance(entry[key], list) and len(entry[key]) > 0, f"Missing {key}")
            claims.extend(entry[key])
        for claim in claims:
            fields(claim, {"text", "source_ids"}, "cited claim")
            text(claim["text"], "claim text")
            strings(claim["source_ids"], "claim sources")
            require(set(claim["source_ids"]) <= set(entry["source_ids"]), "Claim cites an undeclared source")
        for kind, pattern, publisher in (("cwe", r"CWE-[1-9]\d*", "MITRE"),
                                          ("owasp", r"A\d{2}:2025", "OWASP")):
            mappings = entry[kind + "_mappings"]
            require(isinstance(mappings, list), "Mappings must be an array")
            mapped = set()
            for mapping in mappings:
                fields(mapping, {"id", "source_id", "relation"}, "mapping")
                text(mapping["id"], "mapping ID")
                require(bool(re.fullmatch(pattern, mapping["id"])), "Invalid mapping identifier")
                require(mapping["id"] not in mapped, "Duplicate mapping")
                mapped.add(mapping["id"])
                require(mapping["relation"] == "concept_reference", "Mappings cannot assign a CWE to a finding")
                require(mapping["source_id"] in entry["source_ids"], "Mapping lacks declared source")
                source = sources[mapping["source_id"]]
                require(source["publisher"] == publisher and mapping["id"] in source["identifiers"],
                        "Mapping is not supported by its cited authoritative identifier")
    return document["entries"]
