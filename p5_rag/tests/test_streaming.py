"""Synthetic HTTP streaming tests; never require Ollama."""
import http.client
import json
import socket
import struct
import threading
import unittest
from p5_rag import AssistantService
from p5_rag.dev_api import DevelopmentServer, MAX_REQUEST_BYTES
from p5_rag.http_contract import validate_response
from p5_rag.providers import ModelReply
from p5_rag.streaming import result_events
from test_dev_api import Provider

class StreamTests(unittest.TestCase):
    def setUp(self):
        self.provider = Provider()
        self.server = DevelopmentServer(('127.0.0.1', 0), AssistantService(self.provider))
        self.server.heartbeat_interval = .01
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(2)
    def open(self, value=None, raw=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        conn.request('POST', '/p5/assistant/stream', body=raw if raw is not None else json.dumps(value or {'context':'general','question':'Explain SQL injection.'}), headers={'Content-Type':'application/json', 'Origin':'http://127.0.0.1:5173', **(headers or {})})
        return conn, conn.getresponse()
    def get(self, **kwargs):
        conn, response = self.open(**kwargs)
        try: return response.status, dict(response.getheaders()), response.read().decode()
        finally: conn.close()
    def frames(self, text):
        rows = []
        for frame in text.split('\n\n'):
            fields = dict(line.split(': ', 1) for line in frame.splitlines() if ': ' in line and not line.startswith(':'))
            if fields: rows.append((fields['event'], json.loads(fields['data']), fields['id']))
        return rows
    def test_complete_order_citations_and_legacy_route(self):
        status, headers, text = self.get()
        self.assertEqual(status, 200)
        self.assertEqual(headers['Content-Type'], 'text/event-stream; charset=utf-8')
        self.assertEqual(headers['Access-Control-Allow-Origin'], 'http://127.0.0.1:5173')
        self.assertEqual(headers['X-Accel-Buffering'], 'no')
        frames = self.frames(text)
        self.assertEqual([v['phase'] for e,v,_ in frames if e == 'status'], ['accepted','retrieving','generating','validating','preparing'])
        self.assertEqual([v['name'] for e,v,_ in frames if e == 'section'], ['description','remediation','verification'])
        self.assertEqual(frames[-1][0], 'complete')
        dto = validate_response(frames[-1][1]['response'])
        self.assertEqual(dto['status'], 'answered')
        self.assertEqual([v['citation'] for e,v,_ in frames if e=='citation'], dto['citations'])
        for i, (_, value, identifier) in enumerate(frames, 1):
            self.assertEqual(value['sequence'], i)
            self.assertEqual(identifier, f"{frames[0][1]['request_id']}:{i}")
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=2)
        conn.request('POST', '/p5/assistant', json.dumps({'context':'general','question':'Explain IDOR.'}), {'Content-Type':'application/json'})
        response=conn.getresponse(); self.assertEqual(validate_response(json.loads(response.read()))['status'],'answered'); conn.close()
    def test_invalid_missing_sensitive_oversize_and_cors(self):
        for value in ({'context':'finding','question':'IDOR'}, {'context':'general','question':'IDOR','evidence':'secret'}, {}):
            # Explicit raw avoids the convenience default for an empty mapping.
            self.assertEqual(self.get(raw=json.dumps(value))[0], 400)
        self.assertEqual(self.get(raw='x'*(MAX_REQUEST_BYTES+1))[0],413)
        self.assertEqual(self.get(raw='{')[0],400)
        self.assertEqual(self.get(headers={'Origin':'https://evil.example'})[0],403)
        self.assertEqual(self.provider.calls, [])
    def test_redaction_before_model_and_no_raw_prose(self):
        _,_,text=self.get(value={'context':'general','question':'Explain SQL injection password=CANARY-SECRET'})
        self.assertNotIn('CANARY-SECRET', text+json.dumps(self.provider.calls))
        self.assertNotIn('claim_options',text)
    def test_clarification_and_unknown_abstention_without_model(self):
        observed=[]
        for question in ('What should I fix?', 'Explain quantum banana vulnerability.'):
            _,_,text=self.get(value={'context':'general','question':question})
            frames=self.frames(text); outcome=frames[-1][1]['status']; observed.append(outcome)
            self.assertIn(outcome, ('clarification_required','abstained'))
            self.assertFalse(any(e in ('section','citation') for e,_,_ in frames))
        self.assertEqual(self.provider.calls, [])
    def test_provider_errors_have_no_sections(self):
        for code in ('unavailable','timeout','invalid_response','provider_error'):
            self.provider.error=code
            _,_,text=self.get(); frames=self.frames(text)
            self.assertEqual(frames[-1][1]['status'],code)
            self.assertFalse(any(e in ('section','citation') for e,_,_ in frames))
    def test_malformed_model_text_never_reaches_client(self):
        self.provider.generate=lambda *args: ModelReply('UNVALIDATED-CANARY', self.provider.model)
        _,_,text=self.get()
        self.assertNotIn('UNVALIDATED-CANARY',text)
        self.assertNotIn('event: section',text)
        self.assertEqual(self.frames(text)[-1][1]['status'],'invalid_response')
    def blocked(self):
        entered, release, done=threading.Event(), threading.Event(), threading.Event()
        original=self.provider.generate
        def generate(*args):
            entered.set(); release.wait(2)
            try: return original(*args)
            finally: done.set()
        self.provider.generate=generate
        return entered,release,done
    def test_progress_before_inference_and_no_early_claims(self):
        entered,release,done=self.blocked(); conn,response=self.open()
        try:
            self.assertTrue(entered.wait(1)); prefix=''
            while '"phase":"generating"' not in prefix: prefix+=response.readline().decode()
            self.assertNotIn('event: section',prefix); self.assertNotIn('event: citation',prefix)
            release.set(); rest=response.read().decode(); self.assertIn('event: section',rest)
        finally: release.set(); done.wait(1); conn.close()
    def test_stream_timeout_retains_inference_capacity_until_worker_exits(self):
        entered,release,done=self.blocked(); self.server.stream_timeout=.04
        try:
            _,_,text=self.get(); self.assertTrue(entered.is_set())
            self.assertEqual(self.frames(text)[-1][1]['status'],'timeout')
            self.assertNotIn('event: section',text)
            self.assertTrue(self.server.model_jobs.acquire(False)); self.assertFalse(self.server.model_jobs.acquire(False)); self.server.model_jobs.release()
        finally: release.set(); self.assertTrue(done.wait(1))
    def test_disconnect_cancels_before_selection_validation(self):
        entered,release,done=self.blocked()
        original=self.server.service.answer
        cancelled_seen=threading.Event()
        def observe(*args, **kwargs):
            callback=kwargs['cancelled']
            def cancelled():
                value=callback()
                if value: cancelled_seen.set()
                return value
            kwargs['cancelled']=cancelled
            return original(*args, **kwargs)
        self.server.service.answer=observe
        client=socket.create_connection(('127.0.0.1',self.server.server_port),timeout=2)
        body=json.dumps({'context':'general','question':'Explain SQL injection.'}).encode()
        client.sendall((f'POST /p5/assistant/stream HTTP/1.1\r\nHost: 127.0.0.1:{self.server.server_port}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n').encode()+body)
        self.assertTrue(entered.wait(1))
        client.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('hh',1,0)); client.close()
        # Wait for the handler to detect the closed transport, then let inference finish.
        deadline=threading.Event()
        for _ in range(100):
            acquired=[]
            for _ in range(4): acquired.append(self.server.workers.acquire(False))
            for item in acquired:
                if item: self.server.workers.release()
            if all(acquired): break
            deadline.wait(.005)
        release.set(); self.assertTrue(done.wait(1)); self.assertTrue(cancelled_seen.wait(1))
    def test_result_generator_validates_whole_dto_before_content(self):
        from p5_rag.http_contract import to_response
        dto=to_response(AssistantService(Provider()).answer('Explain IDOR.'))
        dto['sections']['verification'][0]['source_ids']=['invented']
        with self.assertRaises(ValueError): next(result_events(dto))

if __name__=='__main__': unittest.main()
