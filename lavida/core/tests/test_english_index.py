from datetime import datetime, timezone
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_service
from aiap_core import english_index
from aiap_core.client import proposal
from aiap_core.contracts import Fault
from aiap_core.service import save_private


class EnglishIndexTests(unittest.TestCase):
    def setUp(self):
        test_service.ServiceTests.setUp(self)
        self.now = datetime.now(timezone.utc)
        self.owner = self.s.issue_grant(['space:work'], 'owner-index', 'local', role='owner')['token']
        self.work = self.s.issue_grant(['space:work'], 'work-task', 'test-work')['token']

    tearDown = test_service.ServiceTests.tearDown
    add = test_service.ServiceTests.add
    draft = test_service.ServiceTests.draft

    def test_cli_index_valid_only_for_exact_authorized_source_revision(self):
        text = '财务报销：keep receipts；提出期限は月末です。'
        mid = self.add(text)
        record = self.s.memory_for_update(self.work, 'space:work', mid, 1)
        avatar = self.s.session(self.work)['avatar_id']
        translated = 'Keep receipts for reimbursement and submit them by the end of the month.'
        credential = Path(self.tmp.name)/'index-owner.json'
        save_private(credential, json.dumps({'token': self.owner}).encode())
        command = [sys.executable, '-m', 'aiap_core', '--data-dir', self.tmp.name, 'index-english',
                   '--memory-id', mid, '--space', 'space:work', '--revision', '1', '--translator', 'fixture-1',
                   '--rules-version', 'policy-2', '--credential-file', str(credential)]
        output = subprocess.run(command, input=translated, text=True, capture_output=True)
        self.assertEqual(output.returncode, 0, output.stderr)
        receipt = json.loads(output.stdout)
        self.assertEqual((receipt['translator'], receipt['rules_version']), ('fixture-1', 'policy-2'))
        self.assertNotIn(translated, output.stdout)
        self.assertEqual(self.s.memory_for_update(self.work, 'space:work', mid, 1)['content'], text)
        command = [sys.executable, '-m', 'aiap_core', '--data-dir', self.tmp.name, 'english-index-status',
                   '--memory-id', mid, '--space', 'space:work', '--revision', '1', '--credential-file', str(credential)]
        inspected = json.loads(subprocess.check_output(command, text=True))
        self.assertEqual((inspected['status'], inspected['translator'], inspected['rules_version']),
                         ('current', 'fixture-1', 'policy-2'))
        current = english_index.current
        self.assertEqual(current(self.s, avatar, 'space:work', [record]), {mid: translated})
        self.assertEqual(current(self.s, avatar, 'space:life', [record]), {})
        self.assertEqual(current(self.s, avatar, 'space:work', [{**record, 'content': 'different'}]), {})
        self.assertEqual(current(self.s, avatar, 'space:work', []), {})
        other = proposal(self.s.session(self.work), 'space:work', 'Different deadline.', old=record)
        self.s.decide(self.owner, self.s.propose(self.work, other)['delta_id'], True)
        revised = self.s.memory_for_update(self.work, 'space:work', mid, 2)
        self.assertEqual(current(self.s, avatar, 'space:work', [revised]), {})
        for grant, revision, expected in [(self.work, 2, 'E_DENIED'), (self.owner, 1, 'E_VERSION_CONFLICT')]:
            with self.assertRaises(Fault) as error:
                english_index.store(self.s, grant, 'space:work', mid, revision, translated,
                                    translator='fixture', rules_version='2')
            self.assertEqual(error.exception.code, expected)

    def test_owner_can_inspect_rule_version_without_returning_english_text(self):
        source = self.add('設計資料')
        def inspect(token, revision):
            return english_index.status(self.s, token, 'space:work', source, revision)
        self.assertEqual(inspect(self.owner, 1)['status'], 'missing')
        english_index.store(self.s, self.owner, 'space:work', source, 1, 'Design files',
                            translator='fixture@1', rules_version='v3')
        result = inspect(self.owner, 1)
        self.assertEqual((result['status'], result['translator'], result['rules_version']), ('current', 'fixture@1', 'v3'))
        self.assertNotIn('Design files', json.dumps(result))
        with self.assertRaises(Fault):
            inspect(self.work, 1)
        old = self.s.memory_for_update(self.work, 'space:work', source, 1)
        change = self.draft('改訂された設計資料', old=old)
        self.s.decide(self.owner, self.s.propose(self.work, change)['delta_id'], True)
        result = inspect(self.owner, 2)
        self.assertEqual((result['status'], result['indexed_revision']), ('stale', 1))

    def test_english_text_is_purged_with_memory_and_deletion_rolls_back_together(self):
        mid = self.add('记录只保留七天')
        avatar = self.s.session(self.work)['avatar_id']
        record = self.s.memory_for_update(self.work, 'space:work', mid, 1)
        english_index.store(self.s, self.owner, 'space:work', mid, 1, 'Keep records for seven days.',
                            translator='fixture', rules_version='1')
        deletion = dict(memory_id=mid, space_ref='space:work', base_revision=1)
        with patch.object(self.s, '_rebuild_core', side_effect=RuntimeError('injected failure')):
            with self.assertRaises(RuntimeError):
                self.s.delete(self.owner, deletion)
        self.assertIn(mid, english_index.current(self.s, avatar, 'space:work', [record]))
        self.s.delete(self.owner, deletion)
        self.assertEqual(english_index.current(self.s, avatar, 'space:work', [record]), {})

    def test_loopback_generation_authorization_and_stale_output(self):
        text = '設計チームの資料は毎週金曜日に保存する。'
        mid = self.add(text)
        source = self.s.memory_for_update(self.work, 'space:work', mid, 1)
        avatar = self.s.session(self.work)['avatar_id']
        model = 'translator-test-rev-1'
        received = []
        on_request = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(handler):
                request = json.loads(handler.rfile.read(int(handler.headers['content-length'])))
                received.append((handler.path, request))
                for callback in on_request:
                    callback()
                raw = json.dumps({'model': model, 'choices': [{'finish_reason': 'stop', 'message': {
                    'content': json.dumps({'english': 'The design team saves its files every Friday.'})}}]}).encode()
                handler.send_response(200)
                handler.send_header('Content-Length', str(len(raw)))
                handler.end_headers()
                handler.wfile.write(raw)

        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                kwargs = dict(model=model, port=server.server_port)
                with self.assertRaises(Fault):
                    english_index.generate(self.s, self.work, 'space:work', mid, 1, **kwargs)
                self.assertFalse(received)
                result = english_index.generate(self.s, self.owner, 'space:work', mid, 1, **kwargs)
                self.assertEqual(result['translator'], model)
                self.assertEqual(result['rules_version'], 'source-to-english-v2')
                path, request = received[0]
                self.assertEqual(path, '/v1/chat/completions')
                self.assertEqual(json.loads(request['messages'][1]['content']), text)
                self.assertNotIn(self.owner, json.dumps(request))
                translated = english_index.current(self.s, avatar, 'space:work', [source])
                self.assertEqual(translated[mid], 'The design team saves its files every Friday.')
                def revise_source():
                    draft = proposal(self.s.session(self.work), 'space:work', '改为每周一备份。', old=source)
                    self.s.decide(self.owner, self.s.propose(self.work, draft)['delta_id'], True)
                on_request.append(revise_source)
                with self.assertRaises(Fault) as error:
                    english_index.generate(self.s, self.owner, 'space:work', mid, 1, **kwargs)
                self.assertEqual(error.exception.code, 'E_VERSION_CONFLICT')
                latest = self.s.memory_for_update(self.work, 'space:work', mid, 2)
                self.assertEqual(english_index.current(self.s, avatar, 'space:work', [latest]), {})
            finally:
                server.shutdown()
                thread.join()
