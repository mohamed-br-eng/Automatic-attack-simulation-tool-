"""Real loopback HTTP -> unchanged P5 adapter/Zod, with synthetic stored data."""
import json
from pathlib import Path
import socket
import subprocess
import threading
import time

import uvicorn

from backend.app import create_app
from backend.store import ScanStore
from core.finding import Finding, Severity
from p5_rag import AssistantService
from tests.test_p1_assistant import Provider


def test_frontend_adapter_reads_real_backend_over_http(monkeypatch):
    root = Path(__file__).resolve().parents[1]
    origin = "http://127.0.0.1:5174"
    monkeypatch.setenv("AAST_FRONTEND_ORIGINS", origin)
    store = ScanStore()
    observation = Finding(
        category="Synthetic test category", title="Synthetic observation",
        severity=Severity.INFO, evidence="Synthetic fixture; not a scan result",
        recommendation="No action: integration test fixture", plugin="synthetic",
    )
    store.register_completed_scan([observation], "http://127.0.0.1", scan_id="synthetic-complete")
    failed = store.register_completed_scan([], "http://127.0.0.1", scan_id="synthetic-failed")
    failed.status = "failed"
    failed.error = "Synthetic failure for contract verification"

    # Reserve an ephemeral loopback port; no scanning or external network access.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        base = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(
            create_app(store, assistant_service=AssistantService(Provider())), log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started, "Loopback test server failed to start"
            script = r"""
import assert from 'node:assert/strict';
import { createServer } from 'vite';
const base = process.argv[1];
const origin = process.argv[2];
const vite = await createServer({ server: { middlewareMode: true }, appType: 'custom' });
try {
  const { createHttpApi } = await vite.ssrLoadModule('/src/data/api.ts');
  const api = createHttpApi(base);
  const scans = await api.listScans();
  assert.equal(scans.length, 2);
  const complete = scans.find(s => s.id === 'synthetic-complete');
  const failed = scans.find(s => s.id === 'synthetic-failed');
  assert.equal(complete.source, 'api');
  assert.equal(complete.report.findings[0].title, 'Synthetic observation');
  assert.equal(complete.report.summary.total, 1);
  assert.equal('error' in complete, false);
  assert.equal(failed.status, 'failed');
  assert.equal(typeof failed.error, 'string');
  assert.equal(await api.getTopology(), null);
  const { createAssistantApi, findingMetadata } = await vite.ssrLoadModule('/src/data/assistant-api.ts');
  const { createAssistantStreamApi } = await vite.ssrLoadModule('/src/data/assistant-stream.ts');
  const question = { context: 'finding', question: 'Explain SQL injection.',
    finding: findingMetadata(complete.report.findings[0]) };
  const before = JSON.stringify(complete.report);
  const answer = await createAssistantApi(base + '/p5/assistant').ask(question);
  assert.equal(answer.status, 'answered');
  const streamed = await createAssistantStreamApi(base + '/p5/assistant/stream').stream(question, { onUpdate() {} });
  assert.equal(streamed.answer_markdown, answer.answer_markdown);
  assert.deepEqual(streamed.referenced_finding_ids, [question.finding.id]);
  assert.equal(JSON.stringify(complete.report), before);
  const preflight = await fetch(base + '/scans', { method: 'OPTIONS', headers: {
    Origin: origin, 'Access-Control-Request-Method': 'GET'
  }});
  assert.equal(preflight.status, 200);
  assert.equal(preflight.headers.get('access-control-allow-origin'), origin);
  const missing = await fetch(base + '/scans/missing');
  assert.equal(missing.status, 404);
  assert.equal((await missing.json()).error.code, 'SCAN_NOT_FOUND');
  const cancelled = new AbortController(); cancelled.abort();
  await assert.rejects(api.listScans(cancelled.signal), { name: 'AbortError' });
  console.log(JSON.stringify({ scans: scans.length, adapter: 'real P5', result: 'passed' }));
} finally { await vite.close(); }
"""
            result = subprocess.run(
                ["node", "--input-type=module", "-e", script, base, origin],
                cwd=root / "frontend", capture_output=True, text=True, timeout=40,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            assert json.loads(result.stdout.strip().splitlines()[-1])["result"] == "passed"
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive(), "Loopback server did not stop"
