"""Mocked provider, real P5 retrieval/validation and P1 HTTP transport."""
import asyncio
import json
import threading

import pytest
from httpx import ASGITransport, AsyncClient

from backend.app import create_app
from p5_rag import AssistantService
from p5_rag.http_contract import validate_response
from p5_rag.providers import ModelReply, ProviderError


class Provider:
    name, model = "fixture", "synthetic-only"

    def __init__(self):
        self.calls, self.error, self.malformed = [], None, False

    def generate(self, messages, response_schema):
        self.calls.append(messages)
        if self.error:
            raise ProviderError(self.error)
        if self.malformed:
            return ModelReply("RAW_UNVALIDATED_CANARY", self.model)
        options = json.loads(messages[1]["content"])["claim_options"]
        claims = [{"claim_id": c["claim_id"], "source_ids": c["source_ids"]}
                  for section in ("description", "remediation", "verification")
                  for c in [next(c for c in options if c["section"] == section)]]
        return ModelReply(json.dumps({"status": "answer", "claims": claims}), self.model)


@pytest.fixture
def assistant():
    provider = Provider()
    app = create_app(assistant_service=AssistantService(provider))
    return app, provider


def client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://127.0.0.1")


def frames(text):
    return [(part.split("event: ")[1].splitlines()[0], json.loads(part.split("data: ")[1]))
            for part in text.split("\n\n") if "data: " in part]


@pytest.mark.asyncio
async def test_json_and_stream_use_existing_validated_response(assistant):
    app, provider = assistant
    value = {"context": "finding", "question": "Explain SQL injection password=SECRET_CANARY",
             "finding": {"id": "synthetic-1", "title": "SQL injection"}}
    async with client(app) as http:
        response = await http.post("/p5/assistant", json=value)
        assert response.status_code == 200
        dto = validate_response(response.json())
        stream = await http.post("/p5/assistant/stream", json=value)
    events = frames(stream.text)
    terminal = validate_response(events[-1][1]["response"])
    assert terminal["answer_markdown"] == dto["answer_markdown"]
    assert terminal["referenced_finding_ids"] == ["synthetic-1"]
    assert terminal["finding_cwe_assignments"] == []
    assert "SECRET_CANARY" not in json.dumps(provider.calls) + stream.text
    assert [p["phase"] for e, p in events if e == "status"] == [
        "accepted", "retrieving", "generating", "validating", "preparing"]
    assert [p["sequence"] for _, p in events] == list(range(1, len(events) + 1))


@pytest.mark.asyncio
@pytest.mark.parametrize("body,status", [
    ({"context": "finding", "question": "SQL injection"}, 400),
    ({"context": "general", "question": "SQL injection", "evidence": "PRIVATE"}, 400),
    ({"context": "general", "question": "x" * 17000}, 413),
])
async def test_invalid_inputs_do_not_reach_provider(assistant, body, status):
    app, provider = assistant
    async with client(app) as http:
        response = await http.post("/p5/assistant", json=body)
    assert response.status_code == status
    assert provider.calls == []
    assert "PRIVATE" not in response.text


@pytest.mark.asyncio
async def test_malformed_body_host_origin_and_busy(assistant):
    app, provider = assistant
    value = {"context": "general", "question": "SQL injection"}
    async with client(app) as http:
        assert (await http.post("/p5/assistant", content="{", headers={"Content-Type": "application/json"})).status_code == 400
        assert (await http.post("/p5/assistant", json=value, headers={"Origin": "https://evil.example"})).status_code == 403
        assert (await http.post("/p5/assistant", json=value, headers={"Host": "evil.example"})).status_code == 403
        app.state.assistant.slots.acquire()
        app.state.assistant.slots.acquire()
        try:
            assert (await http.post("/p5/assistant", json=value)).status_code == 503
        finally:
            app.state.assistant.slots.release()
            app.state.assistant.slots.release()
    assert not provider.calls


@pytest.mark.asyncio
@pytest.mark.parametrize("status,code", [(503, "unavailable"), (504, "timeout"), (502, "invalid_response")])
async def test_provider_errors_are_safe(assistant, status, code):
    app, provider = assistant
    provider.error = code
    async with client(app) as http:
        response = await http.post("/p5/assistant", json={"context": "general", "question": "SQL injection"})
    assert response.status_code == status
    assert validate_response(response.json())["status"] == code


@pytest.mark.asyncio
async def test_unvalidated_tokens_never_stream(assistant):
    app, provider = assistant
    provider.malformed = True
    async with client(app) as http:
        response = await http.post("/p5/assistant/stream", json={"context": "general", "question": "SQL injection"})
    assert "RAW_UNVALIDATED_CANARY" not in response.text
    assert "event: section" not in response.text
    assert frames(response.text)[-1][1]["status"] == "invalid_response"


@pytest.mark.asyncio
@pytest.mark.parametrize("question", ["Explain quantum banana vulnerability", "What should I fix?"])
async def test_abstention_and_clarification(assistant, question):
    app, provider = assistant
    async with client(app) as http:
        response = await http.post("/p5/assistant/stream", json={"context": "general", "question": question})
    assert frames(response.text)[-1][1]["status"] in {"abstained", "clarification_required"}
    assert not provider.calls


@pytest.mark.asyncio
async def test_unconfigured_ollama_explicitly_unavailable(monkeypatch):
    monkeypatch.delenv("P5_OLLAMA_MODEL", raising=False)
    async with client(create_app()) as http:
        response = await http.post("/p5/assistant", json={"context": "general", "question": "SQL injection"})
        assert response.status_code == 503
        assert (await http.get("/capabilities")).json()["ai_remediation"] is False


@pytest.mark.asyncio
async def test_stream_deadline_does_not_release_blocked_inference_slot(assistant):
    app, provider = assistant
    entered, release = threading.Event(), threading.Event()
    original = provider.generate

    def blocked(*args):
        entered.set()
        release.wait(3)
        return original(*args)

    provider.generate = blocked
    app.state.assistant.timeout = 0.02
    try:
        async with client(app) as http:
            response = await http.post("/p5/assistant/stream", json={"context": "general", "question": "SQL injection"})
        assert entered.is_set()
        assert frames(response.text)[-1][1]["status"] == "timeout"
        assert app.state.assistant.slots.acquire(blocking=False)
        try:
            assert not app.state.assistant.slots.acquire(blocking=False)
        finally:
            app.state.assistant.slots.release()
    finally:
        release.set()
        await asyncio.sleep(0.05)


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["/p5/assistant", "/p5/assistant/stream"])
async def test_cancelled_request_retains_capacity_until_provider_exits(assistant, route):
    app, provider = assistant
    entered, release = threading.Event(), threading.Event()
    original = provider.generate

    def blocked(*args):
        entered.set()
        release.wait(3)
        return original(*args)

    provider.generate = blocked
    try:
        async with client(app) as http:
            task = asyncio.create_task(http.post(route, json={"context": "general", "question": "SQL injection"}))
            async with asyncio.timeout(2):
                while not entered.is_set():
                    await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert app.state.assistant.slots.acquire(blocking=False)
            try:
                assert not app.state.assistant.slots.acquire(blocking=False)
            finally:
                app.state.assistant.slots.release()
    finally:
        release.set()
        await asyncio.sleep(0.05)
