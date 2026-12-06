import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from aiap_core.service import Service
from aiap_core.client import proposal
from graph import Graph


class MultiuserTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.now = datetime.now(timezone.utc)
        self.graph = Graph(self.root / "groups", lambda: self.now)
        self.alex, self.bo, self.chen = [self.graph.register() for _ in range(3)]
        self.family = self.call(self.bo, "create_group", name="家庭 A", kind="family")
        self.other = self.call(self.chen, "create_group", name="家庭 B", kind="family")
        self.company = self.call(self.alex, "create_group", name="企业 C", kind="enterprise")
        self.joint = self.call(self.chen, "create_group", name="联合照护组", kind="joint",
                               ends=int(self.now.timestamp()) + 3600)
        self.a = self.join(self.bo, self.family, self.alex)
        self.b = self.join(self.chen, self.other, self.alex)
        self.link = self.link_to_joint(self.bo, self.family)
        self.other_link = self.link_to_joint(self.chen, self.other)
        self.delegated = self.join(self.bo, self.joint, self.alex, parent=self.a, link=self.link)

    def call(self, who, op, **params):
        return self.graph.call(who["token"], op, **params)

    def join(self, admin, grp, person, **params):
        invite = self.call(admin, "invite", grp=grp, person=person["person"], **params)
        return self.call(person, "accept", edge=invite)

    def link_to_joint(self, admin, grp):
        link = self.call(admin, "offer_link", source=grp, target=self.joint)
        self.call(self.chen, "accept_link", link=link)
        return link

    def search(self, group):
        return self.call(self.alex, "search", grp=group, query="")["items"]

    def test_end_to_end_with_private_core_and_old_session(self):
        private = Service(self.root / "personal", enable_semantic=False)
        private.initialize()
        key = json.loads((private.directory / "owner-credentials.json").read_text())["token"]
        session = private.session(key)
        pending = private.propose(key, proposal(session, "space:general", "仅自己可见"))
        private.decide(key, pending["delta_id"], True)

        delta = self.call(self.alex, "propose", grp=self.joint, text="周五陪诊")
        self.assertEqual(self.search(self.joint), [])
        preview = self.call(self.chen, "review", grp=self.joint, delta=delta)
        self.assertTrue(preview["changes"])
        self.call(self.chen, "decide", grp=self.joint, delta=delta, approve=True)
        self.assertEqual(len(self.search(self.joint)), 1)
        self.call(self.bo, "withdraw_link", grp=self.family, link=self.link)
        for op, params in [("search", {"query": ""}), ("propose", {"text": "旧会话"})]:
            with self.assertRaises(ValueError):
                self.call(self.alex, op, grp=self.joint, **params)
        self.assertEqual(self.search(self.family), [])
        self.assertEqual(self.search(self.other), [])
        self.assertEqual(self.search(self.company), [])
        self.assertEqual(len(private.search(key, {"space_refs":["space:general"],
                         "purpose":session["purpose"], "query":""})["items"]), 1)
        with self.assertRaises(ValueError):
            self.search(str(private.directory))

    def test_independent_paths_and_expiry(self):
        self.join(self.chen, self.joint, self.alex, parent=self.b, link=self.other_link)
        self.call(self.bo, "remove", grp=self.family, person=self.alex["person"])
        self.search(self.joint)
        self.now += timedelta(hours=1)
        with self.assertRaises(ValueError):
            self.search(self.joint)
        self.search(self.company)

    def test_new_membership_does_not_restore_old_delegation(self):
        self.call(self.bo, "remove", grp=self.family, person=self.alex["person"])
        self.join(self.bo, self.family, self.alex)
        with self.assertRaises(ValueError):
            self.search(self.joint)

    def test_access_roles_and_expired_invitation(self):
        with self.assertRaises(ValueError):
            self.call(self.alex, "remove", grp=self.company, person=self.alex["person"])
        with self.assertRaises(ValueError):
            self.call(self.alex, "invite", grp=self.other, person=self.bo["person"])
        edge = self.call(self.alex, "invite", grp=self.company, person=self.bo["person"],
                         ends=int(self.now.timestamp())+10)
        with self.assertRaises(ValueError):
            self.call(self.chen, "accept", edge=edge)
        self.now += timedelta(seconds=10)
        with self.assertRaises(ValueError):
            self.call(self.bo, "accept", edge=edge)

    def test_revoked_author_and_separate_reviewer(self):
        delta = self.call(self.alex, "propose", grp=self.joint, text="本周安排")
        with self.assertRaises(ValueError):
            self.call(self.alex, "decide", grp=self.joint, delta=delta, approve=True)
        self.call(self.bo, "withdraw_link", grp=self.family, link=self.link)
        self.link_to_joint(self.bo, self.family)
        with self.assertRaises(ValueError):
            self.call(self.chen, "decide", grp=self.joint, delta=delta, approve=True)
        self.call(self.chen, "decide", grp=self.joint, delta=delta, approve=False)

    def test_stdio_restart_and_invalid_actor(self):
        req = {"token":self.alex["token"], "operation":"memberships"}
        out = subprocess.run([sys.executable, str(Path(__file__).with_name("local.py")),
                              str(self.graph.root), "serve"], input=json.dumps(req)+"\n"+
                             json.dumps(dict(req,token="wrong"))+"\n", text=True,
                             capture_output=True, check=True)
        valid, denied = map(json.loads, out.stdout.splitlines())
        self.assertEqual({x["grp"] for x in valid["result"]},
                         {self.company, self.family, self.other, self.joint})
        self.assertFalse(denied["ok"])

    def test_no_implicit_access_and_no_self_approval(self):
        with self.assertRaises(ValueError):
            self.call(self.bo, "search", grp=self.joint, query="")
        self.join(self.chen, self.joint, self.alex, role="reviewer")
        delta = self.call(self.alex, "propose", grp=self.joint, text="接送安排")
        with self.assertRaises(ValueError):
            self.call(self.alex, "decide", grp=self.joint, delta=delta, approve=True)
        self.assertEqual(self.call(self.chen, "pending", grp=self.joint)["proposals"][0]["delta_id"], delta)
        self.call(self.chen, "decide", grp=self.joint, delta=delta, approve=True)
        self.assertFalse(self.call(self.chen, "pending", grp=self.joint)["proposals"])

    def test_one_live_stdio_session_across_external_revocation(self):
        proc = subprocess.Popen([sys.executable, str(Path(__file__).with_name("local.py")),
                                 str(self.graph.root), "serve"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        def send(group):
            payload = dict(token=self.alex["token"], operation="search", params=dict(grp=group,query=""))
            proc.stdin.write(json.dumps(payload)+"\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())["ok"]
        try:
            self.assertTrue(send(self.joint))
            self.call(self.bo, "withdraw_link", grp=self.family, link=self.link)
            self.assertFalse(send(self.joint))
            self.assertTrue(send(self.other))
            self.assertTrue(send(self.company))
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)
            proc.stdout.close()

    def test_member_and_company_admin_views(self):
        self.join(self.chen, self.joint, self.bo)
        delta = self.call(self.alex, "propose", grp=self.joint, text="周五下午陪诊")
        self.call(self.chen, "decide", grp=self.joint, delta=delta, approve=True)
        shared = self.call(self.bo, "search", grp=self.joint, query="周五下午陪诊")
        self.assertEqual(shared["group"], self.joint)
        self.assertEqual(len(shared["items"]), 1)
        self.assertEqual(self.search(self.company), [])
        with self.assertRaises(ValueError):
            self.call(self.alex, "review", grp=self.joint, delta=delta)
        visible = self.call(self.bo, "memberships")
        self.assertNotIn(self.company, {r["grp"] for r in visible})

    def test_offer_requires_both_groups_and_source_nomination(self):
        target = self.call(self.bo, "create_group", kind="joint", name="新照护组")
        link = self.call(self.chen, "offer_link", source=self.other, target=target)
        with self.assertRaises(ValueError):
            self.call(self.chen, "accept_link", link=link)
        with self.assertRaises(ValueError):
            self.join(self.chen, target, self.alex, parent=self.b, link=link)
        self.call(self.bo, "accept_link", link=link)
        with self.assertRaises(ValueError):
            self.join(self.bo, target, self.alex, parent=self.b, link=link)
        self.join(self.chen, target, self.alex, parent=self.b, link=link)
        self.search(target)

    def test_handover_preserves_membership_and_requires_recipient(self):
        invitation = self.call(self.bo, "invite", grp=self.family, person=self.chen["person"])
        offer = self.call(self.bo, "offer_handover", grp=self.family, recipient=self.a)
        with self.assertRaises(ValueError):
            self.call(self.chen, "accept_handover", handover=offer)
        self.call(self.alex, "accept_handover", handover=offer)
        self.assertEqual(self.call(self.alex, "accept_handover", handover=offer)["status"], "accepted")
        self.call(self.alex, "pending", grp=self.family)
        self.call(self.bo, "search", grp=self.family, query="")
        with self.assertRaises(ValueError):
            self.call(self.bo, "pending", grp=self.family)
        with self.assertRaises(ValueError):
            self.call(self.chen, "accept", edge=invitation)
        self.search(self.joint)

    def test_cancel_replace_and_removed_recipient(self):
        offer = self.call(self.bo, "offer_handover", grp=self.family, recipient=self.a)
        replacement = self.call(self.bo, "offer_handover", grp=self.family, recipient=self.a)
        with self.assertRaises(ValueError):
            self.call(self.alex, "accept_handover", handover=offer)
        self.call(self.bo, "cancel_handover", handover=replacement)
        with self.assertRaises(ValueError):
            self.call(self.alex, "accept_handover", handover=replacement)
        last = self.call(self.bo, "offer_handover", grp=self.family, recipient=self.a)
        self.call(self.bo, "remove", grp=self.family, person=self.alex["person"])
        self.join(self.bo, self.family, self.alex)
        with self.assertRaises(ValueError):
            self.call(self.alex, "accept_handover", handover=last)

    def test_archive_preserves_core_and_revokes_derived_access(self):
        delta = self.call(self.alex, "propose", grp=self.family, text="共同日程")
        self.call(self.bo, "decide", grp=self.family, delta=delta, approve=True)
        database = self.graph.root / self.family / "core.sqlite3"
        before = database.read_bytes()
        with self.assertRaises(ValueError):
            self.call(self.alex, "archive_group", grp=self.family)
        for _ in range(2):
            self.assertEqual(self.call(self.bo, "archive_group", grp=self.family)["status"], "archived")
        self.assertEqual(database.read_bytes(), before)
        self.graph = Graph(self.graph.root, lambda: self.now)
        for grp in (self.family, self.joint):
            with self.assertRaises(ValueError):
                self.search(grp)
        self.search(self.other)
        self.search(self.company)
        with self.assertRaises(ValueError):
            self.call(self.bo, "propose", grp=self.family, text="新日程")

    def test_archived_target_rejects_invites_and_handover(self):
        target = self.join(self.chen, self.joint, self.bo)
        handover = self.call(self.chen, "offer_handover", grp=self.joint, recipient=target)
        waiting = self.call(self.chen, "invite", grp=self.joint, person=self.alex["person"])
        self.call(self.chen, "archive_group", grp=self.joint)
        with self.assertRaises(ValueError):
            self.call(self.bo, "accept_handover", handover=handover)
        with self.assertRaises(ValueError):
            self.call(self.alex, "accept", edge=waiting)
        with self.assertRaises(ValueError):
            self.call(self.alex, "offer_link", source=self.company, target=self.joint)

    def test_archive_one_of_two_paths(self):
        self.join(self.chen, self.joint, self.alex, parent=self.b, link=self.other_link)
        self.call(self.bo, "archive_group", grp=self.family)
        self.search(self.joint)
