import unittest
import test_service
from aiap_core.relation_store import confirm, rerank_one_hop, set_sharing, withdraw


class OneHopRankingTests(unittest.TestCase):
    setUp = test_service.ServiceTests.setUp
    tearDown = test_service.ServiceTests.tearDown
    draft = test_service.ServiceTests.draft
    add = test_service.ServiceTests.add
    fault = test_service.ServiceTests.fault
    space = 'space:work'

    def record(self, text, level='M1'):
        mid = self.add(text, level=level)
        return self.s.memory_for_update(self.work, self.space, mid, 1)

    def edge(self, left, right, kind='related', shared=True):
        args = (self.space, kind, left['memory_id'], left['revision'], right['memory_id'], right['revision'])
        key = self.s.preview_relation(self.owner, *args)['preview_sha256']
        confirm(self.s, self.owner, *args, key)
        if shared:
            grant = self.s.session(self.work)['auth_evidence_ref']
            set_sharing(self.s, self.owner, self.space, key, grant, share=True)
        return key

    def rank(self, records, **kwargs):
        return rerank_one_hop(self.s, self.work, self.space, 'work-task', records, **kwargs)

    def test_shared_one_hop_only_existing_text_candidates(self):
        anchor = self.record('design team', 'M2')
        other = self.record('operations backup')
        child = self.record('design backup')
        extra = self.record('other approved memory')
        original = [anchor, other, child]
        key = self.edge(anchor, child, kind='contains', shared=False)
        self.assertEqual(self.rank(original), (original, {}))
        grant = self.s.session(self.work)['auth_evidence_ref']
        set_sharing(self.s, self.owner, self.space, key, grant, share=True)
        self.edge(child, other)
        self.edge(anchor, extra)
        expected = ([anchor, child, other], {child['memory_id']: anchor['memory_id']})
        self.assertEqual(self.rank(original), expected)
        self.assertEqual(self.rank(original, protected_ids={other['memory_id']}), (original, {}))
        different = self.s.issue_grant([self.space], 'work-task', 'other')['token']
        self.assertEqual(rerank_one_hop(self.s, different, self.space, 'work-task', original), (original, {}))
        self.fault('E_DENIED', lambda: rerank_one_hop(self.s, self.work, self.space, 'other', original))
        self.fault('E_DENIED', lambda: rerank_one_hop(self.s, self.life, self.space, 'life-task', original))
        withdraw(self.s, self.owner, self.space, key)
        self.assertEqual(self.rank(original), (original, {}))

    def test_bounds_and_endpoint_revisions(self):
        anchor = self.record('known anchor')
        base = self.record('alternate result')
        child = self.record('another matching item')
        last = self.record('lower-ranked independent text hit')
        self.edge(anchor, child)
        self.edge(anchor, last)
        ranking = [anchor, base, child, last]
        self.assertEqual(self.rank(ranking)[0], [anchor, child, base, last])
        fillers = [{'memory_id': f'memory:unused-{i}', 'revision': 1} for i in range(19)]
        beyond = [anchor, *fillers, child]
        self.assertEqual(self.rank(beyond), (beyond, {}))
        updated = self.draft('revised item', old=child)
        self.s.decide(self.owner, self.s.propose(self.work, updated)['delta_id'], True)
        self.s.set_memory_validity(self.owner, self.space, last['memory_id'], 1, expires_at=self.now.isoformat())
        self.assertEqual(self.rank(ranking), (ranking, {}))
        ranking[2] = self.s.memory_for_update(self.work, self.space, child['memory_id'], 2)
        self.assertEqual(self.rank(ranking), (ranking, {}))
