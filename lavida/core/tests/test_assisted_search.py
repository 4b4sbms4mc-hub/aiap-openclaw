import unittest
from unittest.mock import patch

from aiap_core import english_index
from aiap_core.semantic import ProviderUnavailable, Semantic
import test_service


class AssistedSearchTests(unittest.TestCase):
    setUp = test_service.ServiceTests.setUp
    tearDown = test_service.ServiceTests.tearDown
    draft = test_service.ServiceTests.draft
    add = test_service.ServiceTests.add
    fault = test_service.ServiceTests.fault

    def search(self, query, **options):
        return self.s.search(self.work, dict(query=query, purpose='work-task', space_refs=['space:work'], **options))

    def test_pivot_returns_original_with_embedding_off_and_after_transport_failure(self):
        mid = self.add('通話記録は七日間保存。', level='M1')
        english_index.store(self.s, self.owner, 'space:work', mid, 1, 'keep recordings seven days',
                            translator='fixture', rules_version='1')
        self.assertFalse(self.search('录音')['items'])
        for offline in (True, False):
            if not offline:
                self.s.semantic = Semantic('http://127.0.0.1:1', ['space:work'])
                self.s.semantic.embed = lambda *_: self.unavailable()
            result = self.search('录音', english_query='recordings', relation_assist=True)
            self.assertEqual(result['degraded'], not offline)
            self.assertEqual(result['english_index_count'], 1)
            self.assertEqual(result['relation_adjusted_count'], 0)
            self.assertEqual([(item['memory_id'], item['content']) for item in result['items']],
                             [(mid, '通話記録は七日間保存。')])

    @staticmethod
    def unavailable():
        raise ProviderUnavailable('E_EMBED_UNAVAILABLE')

    def test_withdraw_during_final_english_check_removes_relation_support(self):
        from aiap_core.relation_store import confirm, set_sharing

        anchor, other, linked = [self.add(text, level='M1') for text in
                                 ('orchid river backup', 'orchid river', 'backup')]
        args = ('space:work', 'related', anchor, 1, linked, 1)
        key = self.s.preview_relation(self.owner, *args)['preview_sha256']
        confirm(self.s, self.owner, *args, key)
        grant = self.s.session(self.work)['auth_evidence_ref']
        def share(value):
            set_sharing(self.s, self.owner, 'space:work', key, grant, share=value)
        share(True)
        query = dict(english_query='orchid river backup', relation_assist=True)
        self.assertEqual(self.search('归档', **query)['relation_adjusted_count'], 1)
        current = english_index.current
        reads = 0
        def withdraw_after_recheck(*args):
            nonlocal reads
            copies = current(*args)
            reads += 1
            if reads == 2:
                share(False)
            return copies
        with patch.object(english_index, 'current', side_effect=withdraw_after_recheck):
            page = self.search('归档', **query)
        self.assertGreaterEqual(reads, 2)
        self.assertEqual(page['relation_adjusted_count'], 0)
        self.assertEqual([r['memory_id'] for r in page['items']], [anchor, other, linked])
        self.assertTrue(all('relation_support' not in r for r in page['items']))

    def test_checks_before_read_and_after_index_change(self):
        self.add('通話記録')
        with patch.object(english_index, 'current') as read:
            for options in ({'english_query': None}, {'english_query': ' '}, {'relation_assist': 1}):
                self.fault('E_SCHEMA', lambda: self.search('记录', **options))
            self.fault('E_DENIED', lambda: self.s.search(self.life, dict(query='记录', english_query='recordings',
                                                                         purpose='work-task', space_refs=['space:work'])))
            read.assert_not_called()
        with patch.object(english_index, 'current', side_effect=[{}, {'changed': 'new translation'}]):
            self.fault('E_SEARCH_STATE_CHANGED', lambda: self.search('记录', english_query='recordings'))
