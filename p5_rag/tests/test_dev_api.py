from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import http.client
import io
import json
from pathlib import Path
import threading
import unittest

from p5_rag import AssistantService
from p5_rag.dev_api import DevelopmentServer, MAX_REQUEST_BYTES
from p5_rag.http_contract import to_response, validate_request, validate_response
from p5_rag.providers import ModelReply, ProviderError


class Provider:
    name, model = "fixture", "synthetic-only"
    def __init__(self): self.calls, self.error = [], None
    def generate(self, messages, response_schema):
        self.calls.append(messages)
        if self.error: raise ProviderError(self.error)
        options = json.loads(messages[1]["content"])["claim_options"]
        claims = [{"claim_id": c["claim_id"], "source_ids": c["source_ids"]} for section in ("description", "remediation", "verification")
                  for c in [next(c for c in options if c["section"] == section)]]
        return ModelReply(json.dumps({"status": "answer", "claims": claims}), self.model)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.provider = Provider()
        self.service = AssistantService(self.provider)
        self.server = DevelopmentServer(("127.0.0.1", 0), self.service)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(2)

    def request(self, value=None, *, raw=None, method="POST", path="/p5/assistant", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        try:
            body = raw if raw is not None else json.dumps(value or {"context": "general", "question": "Explain IDOR."})
            conn.request(method, path, body=body.encode("utf-8") if method == "POST" else None,
                         headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:5173", **(headers or {})})
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), json.loads(response.read())
        finally: conn.close()

    def test_general_request_and_validated_answer_contract(self):
        status, headers, value = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(value["status"], "answered")
        self.assertEqual(validate_response(value), value)
        self.assertEqual(value["referenced_finding_ids"], [])
        self.assertEqual(headers["Access-Control-Allow-Origin"], "http://127.0.0.1:5173")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Credentials", headers)

    def test_selected_finding_projection_read_only_and_redaction(self):
        request = {"context": "finding", "question": "Explain IDOR. pass\u200bword=synthetic-secret", "finding": {
            "id": "synthetic-p4", "title": "IDOR token=synthetic-token", "category": "Broken access control", "plugin": "access_control"}}
        before = deepcopy(request)
        status, _, response = self.request(request)
        self.assertEqual(status, 200)
        self.assertEqual(response["referenced_finding_ids"], ["synthetic-p4"])
        self.assertTrue(any("Evidence is excluded" in line for line in response["uncertainty"]))
        self.assertNotIn("Evidence is missing.", response["uncertainty"])
        self.assertEqual(request, before)
        self.assertNotIn("synthetic-secret", json.dumps(self.provider.calls))
        self.assertNotIn("synthetic-token", json.dumps(self.provider.calls))
        self.assertNotIn("synthetic-secret", json.dumps(response))

    def test_bad_shapes_missing_findings_and_extra_sensitive_fields(self):
        values = [[], {}, {"context": "finding", "question": "Explain IDOR."},
                  {"context": "finding", "question": "Explain IDOR.", "finding": {}},
                  {"context": "general", "question": ""}, {"context": "general", "question": "x" * 1001},
                  {"context": "general", "question": "Explain IDOR.", "evidence": "synthetic-secret"},
                  {"context": "general", "question": "Explain IDOR.", "finding": {"id": "x"}},
                  {"context": "finding", "question": "Explain IDOR.", "finding": {"id": "x", "title": "IDOR", "request": "synthetic-secret"}}]
        for value in values:
            with self.subTest(value=value):
                status, _, response = self.request(raw=json.dumps(value))
                self.assertEqual(status, 400)
                self.assertNotIn("synthetic-secret", json.dumps(response))
        self.assertEqual(self.provider.calls, [])

    def test_malformed_duplicate_nonfinite_and_non_utf8_body(self):
        for raw in ('{', '{"context":"general","context":"finding","question":"IDOR"}', '{"question":NaN,"context":"general"}'):
            self.assertEqual(self.request(raw=raw)[0], 400)

    def test_size_media_type_and_length_restrictions(self):
        self.assertEqual(self.request(raw="x" * (MAX_REQUEST_BYTES + 1))[0], 413)
        self.assertEqual(self.request(headers={"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.request(headers={"Transfer-Encoding": "chunked"})[0], 400)
        self.assertEqual(self.provider.calls, [])

    def test_exact_cors_preflight_origin_and_host_protection(self):
        status, headers, _ = self.request(method="OPTIONS", headers={"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"})
        self.assertEqual(status, 200)
        self.assertEqual(headers["Access-Control-Allow-Methods"], "POST")
        for origin in ("https://attacker.invalid", "null", "http://127.0.0.1:5174"):
            status, headers, _ = self.request(headers={"Origin": origin})
            self.assertEqual(status, 403)
            self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual(self.request(headers={"Host": "attacker.invalid"})[0], 403)
        self.assertEqual(self.request(method="OPTIONS", headers={"Access-Control-Request-Method": "DELETE"})[0], 403)

    def test_unavailable_timeout_and_invalid_model_response_states(self):
        for error, status in (("unavailable", 503), ("model_unavailable", 503), ("timeout", 504), ("invalid_response", 502)):
            self.provider.error = error
            code, _, response = self.request()
            self.assertEqual(code, status)
            self.assertEqual(response["status"], error)
            validate_response(response)

    def test_health_does_not_claim_ollama_health_and_unknown_routes(self):
        status, _, response = self.request(method="GET", path="/health")
        self.assertEqual(status, 200)
        self.assertEqual(response["service"], "p5-local-assistant")
        self.assertEqual(self.provider.calls, [])
        self.assertEqual(self.request(path="/scans")[0], 404)
        self.assertEqual(self.request(method="DELETE")[0], 501)

    def test_internal_exceptions_and_http_errors_never_log_or_echo_payload(self):
        class Broken:
            def answer(self, *args): raise RuntimeError("synthetic-secret")
        self.server.service = Broken()
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status, _, response = self.request()
        self.assertEqual(status, 500)
        self.assertNotIn("synthetic-secret", json.dumps(response) + stdout.getvalue() + stderr.getvalue())

    def test_incomplete_body_times_out(self):
        self.server.read_timeout = .05
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        try:
            conn.request("POST", "/p5/assistant", body=b"{", headers={"Content-Type": "application/json", "Content-Length": "20"})
            response = conn.getresponse()
            self.assertEqual(response.status, 408)
            self.assertNotIn("{", json.loads(response.read())["error"]["message"])
        finally: conn.close()

    def test_response_validator_rejects_extra_scores_bad_sources_and_missing_sections(self):
        value = to_response(self.service.answer("Explain IDOR."))
        for change in ("score", "source", "section", "cwe", "citation"):
            bad = deepcopy(value)
            if change == "score": bad["cvss_score"] = 10
            if change == "source": bad["citations"][0]["url"] = "https://attacker.invalid"
            if change == "section": bad["sections"]["verification"] = []
            if change == "cwe": bad["finding_cwe_assignments"] = ["CWE-99999"]
            if change == "citation": bad["sections"]["description"][0]["source_ids"] = ["fake"]
            with self.subTest(change=change), self.assertRaises(ValueError): validate_response(bad)

    def test_configuration_rejects_remote_binding_or_wildcard_origins(self):
        for address, origin in ((("0.0.0.0", 0), "http://127.0.0.1:5173"), (("127.0.0.1", 0), "*"),
                                (("127.0.0.1", 0), "https://attacker.invalid")):
            with self.assertRaises(ValueError): DevelopmentServer(address, self.service, origin)

    def test_frontend_wire_fixtures_match_python_response_validation(self):
        folder = Path(__file__).resolve().parents[2] / "frontend/src/test/fixtures"
        for name in ("assistant-response.json", "assistant-finding-response.json"):
            value = json.loads((folder / name).read_text(encoding="utf-8"))
            self.assertEqual(validate_response(value), value)


if __name__ == "__main__": unittest.main()
