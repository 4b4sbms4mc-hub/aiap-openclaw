import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from aiap_core.contracts import Fault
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

    def test_member_credentials_rotate_and_revoke_without_changing_membership(self):
        member = self.alex["person"]
        original = self.call(self.alex, "memberships")
        laptop = self.graph.issue_credential(member, "laptop")
        with self.assertRaises(sqlite3.IntegrityError):
            self.graph.issue_credential(member, "laptop")
        with self.assertRaises(ValueError):
            self.graph.rotate_credential(self.bo["person"], laptop["credential_id"])
        for op in ("issue_credential", "rotate_credential", "revoke_credentials", "list_credentials"):
            with self.assertRaises(ValueError):
                self.graph.call(laptop["token"], op)
        rotated = self.graph.rotate_credential(member, self.alex["credential_id"])
        self.assertNotEqual(rotated["credential_id"], self.alex["credential_id"])
        with self.assertRaises(ValueError):
            self.call(self.alex, "memberships")
        self.assertEqual(self.call(rotated, "memberships"), original)
        self.assertEqual(self.call(laptop, "memberships"), original)
        self.graph.revoke_credentials(member, credential_id=laptop["credential_id"])
        self.assertEqual(self.graph.revoke_credentials(member, credential_id=laptop["credential_id"])["revoked_count"], 0)
        with self.assertRaises(ValueError):
            self.call(laptop, "memberships")
        with self.assertRaises(ValueError):
            self.graph.rotate_credential(member, self.alex["credential_id"])
        listed = self.graph.list_credentials(member)["credentials"]
        self.assertEqual({r["credential_id"] for r in listed if r["status"] == "active"}, {rotated["credential_id"]})
        self.assertTrue(all("token" not in r and "token_hash" not in r for r in listed))
        self.assertEqual(next(r for r in listed if r["credential_id"] == rotated["credential_id"])["replaces"],
                         self.alex["credential_id"])
        self.graph.issue_credential(member, "laptop")
        self.assertEqual(self.graph.revoke_credentials(member, all_credentials=True)["revoked_count"], 2)
        self.assertTrue(self.call(self.bo, "memberships"))
        self.assertEqual(self.call(self.graph.issue_credential(member, "primary"), "memberships"), original)

    def test_legacy_member_cutoff_survives_restart(self):
        directory = self.root / "old-host"
        directory.mkdir()
        legacy_token = "synthetic-legacy-token"
        with sqlite3.connect(directory / "memberships.sqlite") as db:
            db.execute("CREATE TABLE people(id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL)")
            db.execute("INSERT INTO people VALUES(?,?)", ("legacy-person", hashlib.sha256(legacy_token.encode()).hexdigest()))
        graph = Graph(directory, lambda: self.now)
        grp = graph.call(legacy_token, "create_group", name="原成员的企业", kind="enterprise")
        first = graph.list_credentials("legacy-person")["credentials"][0]
        self.assertEqual((first["source"], first["expires_at"] - first["issued_at"]), ("legacy", 900))
        with graph.transaction() as db:
            self.assertEqual([r["name"] for r in db.execute("PRAGMA table_info(people)")], ["id"])
            self.assertFalse(list(db.execute("PRAGMA foreign_key_check")))
        self.now += timedelta(seconds=899)
        graph = Graph(directory, lambda: self.now)
        self.assertEqual(graph.call(legacy_token, "memberships")[0]["grp"], grp)
        self.now += timedelta(seconds=1)
        with self.assertRaises(ValueError):
            graph.call(legacy_token, "memberships")
        old = graph.list_credentials("legacy-person")["credentials"]
        self.assertEqual(len(old), 1)
        self.assertEqual((old[0]["status"], old[0]["expires_at"]), ("expired", first["expires_at"]))
        fresh = graph.rotate_credential("legacy-person", first["credential_id"])
        self.assertEqual(graph.call(fresh["token"], "memberships")[0]["grp"], grp)
        with self.assertRaises(ValueError):
            graph.call(legacy_token, "memberships")

    def test_parallel_rotation_and_failed_issuance(self):
        member, predecessor = self.alex["person"], self.alex["credential_id"]
        with self.graph.transaction() as db:
            db.execute("""CREATE TRIGGER refuse_issue BEFORE INSERT ON member_credentials
                BEGIN SELECT RAISE(ABORT,'storage unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.graph.rotate_credential(member, predecessor)
        self.assertTrue(self.call(self.alex, "memberships"))
        with self.graph.transaction() as db:
            db.execute("DROP TRIGGER refuse_issue")
        def rotate():
            try:
                return self.graph.rotate_credential(member, predecessor)
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as workers:
            attempts = [workers.submit(rotate) for _ in range(2)]
        succeeded = [a.result() for a in attempts if a.result() is not None]
        self.assertEqual(len(succeeded), 1)
        self.assertTrue(self.call(succeeded[0], "memberships"))

    def test_credential_operator_cli_and_open_stdio_process(self):
        cli = [sys.executable, str(Path(__file__).with_name("local.py")), str(self.graph.root)]
        member = self.alex["person"]
        def operator(*args):
            return json.loads(subprocess.run(cli + list(args), capture_output=True, text=True, check=True).stdout)
        with subprocess.Popen(cli + ["serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as host:
            try:
                def send(bearer):
                    host.stdin.write(json.dumps(dict(token=bearer, operation="memberships")) + "\n")
                    host.stdin.flush()
                    return json.loads(host.stdout.readline())["ok"]
                self.assertTrue(send(self.alex["token"]))
                rotated = operator("rotate-credential", "--person", member, "--credential", self.alex["credential_id"])
                self.assertFalse(send(self.alex["token"]))
                self.assertTrue(send(rotated["token"]))
                other = operator("issue-credential", "--person", member, "--slot", "desktop")
                operator("revoke-credential", "--person", member, "--credential", rotated["credential_id"])
                self.assertFalse(send(rotated["token"]))
                self.assertTrue(send(other["token"]))
                operator("revoke-credential", "--person", member, "--all")
                self.assertFalse(send(other["token"]))
                self.assertTrue(send(self.bo["token"]))
            finally:
                host.stdin.close()
        rows = operator("list-credentials", "--person", member)["credentials"]
        self.assertTrue(all(r["status"] == "revoked" for r in rows))

    def test_upgrade_preview_does_not_start_grace_or_create_store(self):
        directory = self.root / "preview-only"
        db_file = directory / "memberships.sqlite"
        cli = [sys.executable, str(Path(__file__).with_name("local.py")), str(directory), "preview-credential-upgrade"]
        self.assertNotEqual(subprocess.run(cli, capture_output=True).returncode, 0)
        self.assertFalse(directory.exists())
        directory.mkdir()
        with sqlite3.connect(db_file) as db:
            db.execute("CREATE TABLE people(id TEXT PRIMARY KEY,token_hash TEXT UNIQUE NOT NULL)")
            db.execute("INSERT INTO people VALUES('old',?)", (hashlib.sha256(b"synthetic").hexdigest(),))
        before = db_file.read_bytes()
        result = json.loads(subprocess.run(cli, capture_output=True, text=True, check=True).stdout)
        self.assertEqual(result, {"schema": "legacy", "member_count": 1, "tokens_to_migrate": 1,
                                  "grace_seconds": 900, "legacy_expires_at": None})
        self.assertEqual(db_file.read_bytes(), before)
        graph = Graph(directory, lambda: self.now)
        cutoff = graph.list_credentials("old")["credentials"][0]["expires_at"]
        status = graph.preview_credential_upgrade(directory)
        self.assertEqual((status["schema"], status["tokens_to_migrate"], status["legacy_expires_at"]),
                         ("current", 0, cutoff))

    def test_failed_legacy_migration_keeps_original_identity_and_retries_once(self):
        directory = self.root / "legacy-retry"
        directory.mkdir()
        with sqlite3.connect(directory / "memberships.sqlite") as db:
            db.execute("CREATE TABLE people(id TEXT PRIMARY KEY,token_hash TEXT UNIQUE NOT NULL)")
            db.execute("INSERT INTO people VALUES('old',?)", (hashlib.sha256(b"synthetic").hexdigest(),))
            db.execute("CREATE TABLE groups(id TEXT PRIMARY KEY, name TEXT, kind TEXT, ends INTEGER)")
            db.execute("INSERT INTO groups VALUES('grp','legacy','unclassified',NULL)")
        with self.assertRaises(ValueError):
            Graph(directory, lambda: self.now)
        with sqlite3.connect(directory / "memberships.sqlite") as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM member_credentials").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT token_hash FROM people").fetchone()[0], hashlib.sha256(b"synthetic").hexdigest())
            db.execute("UPDATE groups SET kind='team'")
        graph = Graph(directory, lambda: self.now)
        self.assertEqual(len(graph.list_credentials("old")["credentials"]), 1)
        self.assertEqual(graph.call("synthetic", "memberships"), [])

    def test_credential_rotation_preserves_accepted_handoff(self):
        params, _ = self.handoff_fixture()
        handoff = self.call(self.bo, "offer_workspace_handoff", **params)
        scope = dict(grp=self.company, handoff=handoff)
        self.call(self.alex, "confirm_workspace_handoff", **scope)
        self.call(self.chen, "accept_workspace_handoff", **scope)
        self.call(self.alex, "remove", grp=self.company, person=self.bo["person"])
        rotated = self.graph.rotate_credential(self.chen["person"], self.chen["credential_id"])
        read = dict(**scope, memory_id=params["records"][0]["memory_id"])
        with self.assertRaises(ValueError):
            self.call(self.chen, "read_workspace_handoff", **read)
        self.assertEqual(self.call(rotated, "read_workspace_handoff", **read)["content"], "交接指定的正式工作")

    def test_credential_inventory_pages_at_same_timestamp(self):
        person = self.chen["person"]
        ids = {self.chen["credential_id"]}
        for slot in ("laptop", "office"):
            ids.add(self.graph.issue_credential(person, slot)["credential_id"])
        page = self.graph.list_credentials(person, limit=2)
        remainder = self.graph.list_credentials(person, limit=2, after=page["next_after"])
        listed = [r["credential_id"] for r in page["credentials"] + remainder["credentials"]]
        self.assertEqual(listed, sorted(ids, reverse=True))
        self.assertIsNone(remainder["next_after"])
        with self.assertRaises(ValueError):
            self.graph.list_credentials(person, after=self.alex["credential_id"])

    def handoff_fixture(self):
        source = self.join(self.alex, self.company, self.bo)
        recipient = self.join(self.alex, self.company, self.chen)
        route = {"grp": self.company, "workspace": source}
        self.call(self.alex, "assign_workspace", grp=self.company, membership=source)
        founder = next(r["id"] for r in self.call(self.alex, "memberships") if r["grp"] == self.company)
        self.call(self.bo, "set_workspace_reviewer", **route, reviewer=founder)
        for text in ("交接指定的正式工作", "仅原工作区可读"):
            delta = self.call(self.bo, "propose", **route, text=text)
            self.call(self.alex, "decide", **route, delta=delta, approve=True)
        items = self.call(self.bo, "search", **route, query="")["items"]
        memories = {item["content"]: item for item in items}
        selected = memories["交接指定的正式工作"]
        params = dict(**route, recipient=recipient,
                      records=[{"memory_id": selected["memory_id"], "revision": selected["revision"]}],
                      ends=int(self.now.timestamp()) + 600, request_id="transition-17",
                      policy_version=self.call(self.bo, "workspace_handoff_policy", grp=self.company)["version"])
        return params, memories

    def test_policy_visible_before_joining_and_after_invite_withdrawal(self):
        incoming = self.graph.register()
        with self.assertRaises(ValueError):
            self.call(incoming, "workspace_handoff_policy", grp=self.company)
        self.call(self.alex, "invite", grp=self.company, person=incoming["person"])
        policy = self.call(incoming, "workspace_handoff_policy", grp=self.company)
        self.assertTrue(policy["accepted_survives_source_departure"])
        self.assertFalse(policy["survives_recipient_departure"])
        self.call(self.alex, "remove", grp=self.company, person=incoming["person"])
        with self.assertRaises(ValueError):
            self.call(incoming, "workspace_handoff_policy", grp=self.company)

    def test_handoff_lifecycle_is_read_only_and_bound_to_recipient_tenure(self):
        params, memories = self.handoff_fixture()
        handoff = self.call(self.bo, "offer_workspace_handoff", **params)
        self.assertEqual(self.call(self.bo, "offer_workspace_handoff", **params), handoff)
        with self.assertRaises(ValueError):
            self.call(self.bo, "offer_workspace_handoff", **dict(params, ends=params["ends"] + 1))
        scope = dict(grp=self.company, handoff=handoff)
        key = params["records"][0]["memory_id"]
        def read(who, memory=key):
            return self.call(who, "read_workspace_handoff", **scope, memory_id=memory)
        with self.assertRaises(ValueError):
            self.call(self.chen, "accept_workspace_handoff", **scope)
        self.call(self.alex, "confirm_workspace_handoff", **scope)
        with self.assertRaises(ValueError):
            read(self.chen)
        self.call(self.chen, "accept_workspace_handoff", **scope)
        self.assertEqual(read(self.chen), dict(params["records"][0], content="交接指定的正式工作"))
        with self.assertRaises(ValueError):
            read(self.alex)
        with self.assertRaises(ValueError):
            read(self.chen, memories["仅原工作区可读"]["memory_id"])
        self.assertEqual(self.call(self.chen, "search", grp=self.company, query="")["items"], [])
        self.call(self.alex, "remove", grp=self.company, person=self.bo["person"])
        self.graph = Graph(self.graph.root, lambda: self.now)
        self.assertEqual(read(self.chen)["content"], "交接指定的正式工作")
        self.call(self.alex, "remove", grp=self.company, person=self.chen["person"])
        self.join(self.alex, self.company, self.chen)
        with self.assertRaises(ValueError):
            read(self.chen)
        self.assertEqual(self.call(self.chen, "workspace_handoffs", grp=self.company)["items"], [])

    def test_handoff_revoke_expire_and_reject_other_workspace_and_pending(self):
        params, _ = self.handoff_fixture()
        key = params["records"][0]["memory_id"]
        route = dict(grp=self.company, workspace=params["workspace"])
        delta = self.call(self.bo, "propose", **route, text="尚在待审")
        pending_key = self.call(self.alex, "review", **route, delta=delta)["changes"][0]["memory_id"]
        for change in (dict(workspace=None), dict(recipient=self.a), dict(policy_version="unknown"),
                       dict(records=[{"memory_id": key, "revision": 2}]),
                       dict(records=[{"memory_id": pending_key, "revision": 1}])):
            with self.assertRaises((ValueError, Fault)):
                self.call(self.bo, "offer_workspace_handoff", **dict(params, **change))
        outsider = self.graph.register()
        self.join(self.alex, self.company, outsider)
        for n in (1, 2):
            args = dict(params, request_id=str(n))
            handoff = self.call(self.bo, "offer_workspace_handoff", **args)
            scope = dict(grp=self.company, handoff=handoff)
            self.assertEqual(self.call(outsider, "workspace_handoffs", grp=self.company)["items"], [])
            with self.assertRaises(ValueError):
                self.call(outsider, "confirm_workspace_handoff", **scope)
            self.call(self.alex, "confirm_workspace_handoff", **scope)
            self.call(self.chen, "accept_workspace_handoff", **scope)
            if n == 1:
                self.call(self.bo, "revoke_workspace_handoff", **scope)
                self.assertEqual(self.call(self.bo, "offer_workspace_handoff", **args), handoff)
            else:
                self.now += timedelta(seconds=600)
            with self.assertRaises(ValueError):
                self.call(self.chen, "read_workspace_handoff", **scope, memory_id=key)
            overview = self.call(self.chen, "workspace_handoffs", grp=self.company)["items"]
            entry = next(x for x in overview if x["id"] == handoff)
            self.assertEqual(entry["status"], "revoked" if n == 1 else "expired")

    def test_departure_preview_matches_removal_and_does_not_disclose_contents(self):
        params, _ = self.handoff_fixture()
        ids = {}
        for state in ("offered", "confirmed", "accepted"):
            key = self.call(self.bo, "offer_workspace_handoff", **dict(params, request_id=state))
            ids[state] = key
            scope = dict(grp=self.company, handoff=key)
            if state != "offered":
                self.call(self.alex, "confirm_workspace_handoff", **scope)
            if state == "accepted":
                self.call(self.chen, "accept_workspace_handoff", **scope)
        def preview(who, person, **page):
            return self.call(who, "workspace_departure_preview", grp=self.company, person=person["person"], **page)
        with self.assertRaises(ValueError):
            preview(self.chen, self.bo)
        page = preview(self.alex, self.bo, limit=2)
        rest = preview(self.alex, self.bo, after=page["next_after"], limit=2)
        self.assertIsNone(rest["next_after"])
        impacts = {x["id"]: x["effect"] for x in page["items"] + rest["items"]}
        self.assertEqual(impacts, {ids["offered"]: "cannot-activate", ids["confirmed"]: "cannot-activate",
                                   ids["accepted"]: "recipient-access-continues"})
        self.assertEqual(preview(self.alex, self.bo)["items"], preview(self.bo, self.bo)["items"])
        self.assertNotIn(params["records"][0]["memory_id"], json.dumps(page))
        self.assertEqual(preview(self.alex, self.alex)["items"][0]["effect"], "new-admin-confirmation-required")
        self.assertIn("recipient-access-ends", [x["effect"] for x in preview(self.chen, self.chen)["items"]])
        self.call(self.alex, "remove", grp=self.company, person=self.bo["person"])
        rows = self.call(self.chen, "workspace_handoffs", grp=self.company)["items"]
        self.assertEqual({x["id"]: x["status"] for x in rows},
                         {ids["confirmed"]: "source-inactive", ids["offered"]: "source-inactive",
                          ids["accepted"]: "accepted"})

    def test_handoff_expiring_record_does_not_hide_another_selected_record(self):
        params, memories = self.handoff_fixture()
        svc = Service(self.graph.root / self.company, clock=lambda: self.now, enable_semantic=False)
        with self.graph.transaction() as db:
            space = db.execute("SELECT space FROM member_workspaces WHERE membership=?",
                               (params["workspace"],)).fetchone()[0]
        token = svc.issue_grant([space], "maintenance", "host", "owner")["token"]
        changed = params["records"][0]
        expiry = (self.now + timedelta(seconds=30)).isoformat()
        svc.set_memory_validity(token, space, changed["memory_id"], changed["revision"], expires_at=expiry)
        other = memories["仅原工作区可读"]
        records = [dict(changed, revision=2), {"memory_id": other["memory_id"], "revision": other["revision"]}]
        handoff = self.call(self.bo, "offer_workspace_handoff", **dict(params, records=records))
        scope = dict(grp=self.company, handoff=handoff)
        self.call(self.alex, "confirm_workspace_handoff", **scope)
        self.call(self.chen, "accept_workspace_handoff", **scope)
        self.now += timedelta(seconds=30)
        with self.assertRaises(ValueError):
            self.call(self.chen, "read_workspace_handoff", **scope, memory_id=changed["memory_id"])
        self.assertEqual(self.call(self.chen, "read_workspace_handoff", **scope,
                                   memory_id=other["memory_id"])["content"], other["content"])

    def test_handoff_pending_at_source_departure_cannot_activate(self):
        params, _ = self.handoff_fixture()
        handoff = self.call(self.bo, "offer_workspace_handoff", **params)
        scope = dict(grp=self.company, handoff=handoff)
        self.call(self.alex, "confirm_workspace_handoff", **scope)
        self.call(self.alex, "remove", grp=self.company, person=self.bo["person"])
        self.join(self.alex, self.company, self.bo)
        with self.assertRaises(ValueError):
            self.call(self.chen, "accept_workspace_handoff", **scope)
        entry = self.call(self.chen, "workspace_handoffs", grp=self.company)["items"][0]
        self.assertEqual((entry["state"], entry["status"]), ("confirmed", "source-inactive"))

    def test_handoff_stdio_reads_without_mutating_core_or_copying_text(self):
        params, _ = self.handoff_fixture()
        handoff = self.call(self.bo, "offer_workspace_handoff", **params)
        scope = dict(grp=self.company, handoff=handoff)
        self.call(self.alex, "confirm_workspace_handoff", **scope)
        self.call(self.chen, "accept_workspace_handoff", **scope)
        core_file = self.graph.root / self.company / "core.sqlite3"
        before = core_file.read_bytes()
        request = dict(token=self.chen["token"], operation="read_workspace_handoff",
                       params=dict(**scope, memory_id=params["records"][0]["memory_id"]))
        with subprocess.Popen([sys.executable, str(Path(__file__).with_name("local.py")),
                               str(self.graph.root), "serve"], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as host:
            try:
                def send():
                    host.stdin.write(json.dumps(request) + "\n")
                    host.stdin.flush()
                    return json.loads(host.stdout.readline())
                self.assertEqual(send()["result"]["content"], "交接指定的正式工作")
                self.call(self.alex, "revoke_workspace_handoff", **scope)
                self.assertFalse(send()["ok"])
            finally:
                host.stdin.close()
        self.assertEqual(core_file.read_bytes(), before)
        with self.graph.transaction() as db:
            rows = list(db.execute("SELECT refs,binding FROM workspace_handoffs"))
            events = list(db.execute("SELECT payload FROM governance_events WHERE grp=?", (self.company,)))
        self.assertNotIn("交接指定的正式工作", repr([tuple(r) for r in rows + events]))

    def test_handoff_stops_serving_a_revised_record(self):
        params, _ = self.handoff_fixture()
        key = params["records"][0]["memory_id"]
        handoff = self.call(self.bo, "offer_workspace_handoff", **params)
        scope = dict(grp=self.company, handoff=handoff)
        self.call(self.alex, "confirm_workspace_handoff", **scope)
        self.call(self.chen, "accept_workspace_handoff", **scope)
        svc = Service(self.graph.root / self.company, clock=lambda: self.now, enable_semantic=False)
        with self.graph.transaction() as db:
            space = db.execute("SELECT space FROM member_workspaces WHERE membership=?",
                               (params["workspace"],)).fetchone()[0]
        owner = svc.issue_grant([space], "workspace-maintenance", "local-operator", "owner")["token"]
        old = svc.memory_for_update(owner, space, key, 1)
        changed = proposal(svc.session(owner), space, "改版的工作", memory_id=key, old=old)
        svc.decide(owner, svc.propose(owner, changed)["delta_id"], True)
        with self.assertRaises(ValueError):
            self.call(self.chen, "read_workspace_handoff", **scope, memory_id=key)

    def test_workspace_isolation_departure_and_explicit_rehire(self):
        employee = self.bo
        group_b = self.call(self.chen, "create_group", name="企业 B", kind="enterprise")
        routes = []
        for group, admin, content in ((self.company, self.alex, "甲工作区内容"),
                                      (group_b, self.chen, "乙工作区内容")):
            member = self.join(admin, group, employee)
            reviewer = next(r["id"] for r in self.call(admin, "memberships") if r["grp"] == group)
            route = {"grp": group, "workspace": member}
            self.call(admin, "assign_workspace", grp=group, membership=member)
            self.call(employee, "set_workspace_reviewer", **route, reviewer=reviewer)
            delta = self.call(employee, "propose", **route, text=content)
            self.assertEqual(self.call(admin, "pending", grp=group)["proposals"], [])
            with self.assertRaises(Fault):
                self.call(admin, "review", grp=group, delta=delta)
            with self.assertRaises(Fault):
                self.call(admin, "decide", grp=group, delta=delta, approve=True)
            self.assertEqual(self.call(admin, "review", **route, delta=delta)["changes"][0]["proposed_text"], content)
            self.call(admin, "decide", **route, delta=delta, approve=True)
            self.assertEqual(self.call(employee, "search", grp=group, query="")["items"], [])
            items = self.call(employee, "search", **route, query="")["items"]
            self.assertEqual([r["content"] for r in items], [content])
            routes.append(route)
        a, b = routes
        with self.assertRaises(ValueError):
            self.call(employee, "search", grp=group_b, workspace=a["workspace"], query="")
        pending = self.call(employee, "propose", **a, text="上次任职的提案")
        another_host = Graph(self.graph.root, lambda: self.now)
        another_host.call(self.alex["token"], "remove", grp=self.company, person=employee["person"])
        with self.assertRaises(ValueError):
            self.call(employee, "search", **a, query="")
        with self.assertRaises(ValueError):
            self.call(self.alex, "decide", **a, delta=pending, approve=True)
        self.assertEqual(len(self.call(employee, "search", **b, query="")["items"]), 1)
        new_edge = self.join(self.alex, self.company, employee)
        new_route = dict(a, workspace=new_edge)
        with self.assertRaises(ValueError):
            self.call(employee, "search", **new_route, query="")
        with self.assertRaises(ValueError):
            self.call(self.alex, "assign_workspace", grp=self.company, membership=new_edge)
        self.call(self.alex, "assign_workspace", grp=self.company, membership=new_edge, restore_existing=True)
        self.assertEqual(len(self.call(employee, "search", **new_route, query="")["items"]), 1)
        with self.assertRaises(ValueError):
            self.call(employee, "search", **a, query="")
        with self.assertRaises(ValueError):
            self.call(self.alex, "pending", **new_route)
        founder = next(r["id"] for r in self.call(self.alex, "memberships") if r["grp"] == self.company)
        self.call(employee, "set_workspace_reviewer", **new_route, reviewer=founder)
        with self.assertRaises(ValueError):
            self.call(self.alex, "decide", **new_route, delta=pending, approve=True)
        self.call(self.alex, "decide", **new_route, delta=pending, approve=False)

    def test_workspace_reviewer_is_named_and_separate(self):
        member = self.join(self.alex, self.company, self.bo)
        reviewer = self.join(self.alex, self.company, self.chen, role="reviewer")
        route = {"grp": self.company, "workspace": member}
        self.call(self.alex, "assign_workspace", grp=self.company, membership=member)
        delta = self.call(self.bo, "propose", **route, text="待确认的工作记录")
        for who in (self.bo, self.chen, self.alex):
            with self.assertRaises(ValueError):
                self.call(who, "pending", **route)
        with self.assertRaises(ValueError):
            self.call(self.alex, "set_workspace_reviewer", **route, reviewer=reviewer)
        self.call(self.bo, "set_workspace_reviewer", **route, reviewer=reviewer)
        self.assertEqual(self.call(self.chen, "pending", **route)["proposals"][0]["delta_id"], delta)
        second = self.join(self.alex, self.company, self.graph.register())
        self.call(self.alex, "assign_workspace", grp=self.company, membership=second)
        with self.assertRaises(ValueError):
            self.call(self.chen, "review", grp=self.company, workspace=second, delta=delta)
        with self.assertRaises(ValueError):
            self.call(self.chen, "search", **route, query="")
        self.call(self.bo, "set_workspace_reviewer", **route)
        with self.assertRaises(ValueError):
            self.call(self.chen, "review", **route, delta=delta)
        with self.assertRaises(ValueError):
            self.call(self.bo, "assign_workspace", grp=self.family, membership=self.a)

    def test_workspace_directory_expiry_and_scope_for_shared_reviewer(self):
        employee = self.graph.register()
        reviewer = self.join(self.alex, self.company, self.chen, role="reviewer")
        end = int(self.now.timestamp()) + 60
        routes = []
        for person in (self.bo, employee):
            edge = self.join(self.alex, self.company, person, ends=end if person == employee else None)
            route = dict(grp=self.company, workspace=edge)
            self.call(self.alex, "assign_workspace", grp=self.company, membership=edge)
            self.call(person, "set_workspace_reviewer", **route, reviewer=reviewer)
            delta = self.call(person, "propose", **route, text="自己的工作")
            routes.append((edge, delta))
        self.assertEqual(self.call(self.alex, "workspaces", grp=self.company)["items"], [])
        first = self.call(self.chen, "workspaces", grp=self.company, limit=1)
        second = self.call(self.chen, "workspaces", grp=self.company, after=first["next_after"], limit=1)
        self.assertEqual({r["workspace"] for r in first["items"] + second["items"]}, {e for e, _ in routes})
        self.assertIsNone(second["next_after"])
        with self.assertRaises(Fault):
            self.call(self.chen, "review", grp=self.company, workspace=routes[0][0], delta=routes[1][1])
        self.now += timedelta(seconds=60)
        remaining = self.call(self.chen, "workspaces", grp=self.company)["items"]
        self.assertEqual([r["workspace"] for r in remaining], [routes[0][0]])
        with self.assertRaises(ValueError):
            self.call(self.chen, "decide", grp=self.company, workspace=routes[1][0], delta=routes[1][1], approve=True)
        self.call(self.alex, "archive_group", grp=self.company)
        with self.assertRaises(ValueError):
            self.call(self.bo, "workspaces", grp=self.company)

    def test_group_profiles_migrate_once_and_preserve_authority(self):
        team = self.call(self.bo, "create_group", name="原有小组", kind="team")
        def snapshot(db):
            return {t: list(map(tuple, db.execute(f"SELECT * FROM {t} ORDER BY id")))
                    for t in ("groups", "memberships", "links")}

        with self.graph.transaction() as db:
            before = snapshot(db)
            db.execute("DROP TABLE group_profiles")  # Exact pre-upgrade groups layout.
        self.graph = Graph(self.graph.root, lambda: self.now)
        with self.graph.transaction() as db:
            self.assertEqual(snapshot(db), before)
            profiles = dict((r[0], tuple(r[1:])) for r in db.execute("SELECT * FROM group_profiles"))
        self.assertEqual(profiles[self.company], ("enterprise", "independent", 0))
        self.assertEqual(profiles[self.family], ("family", "independent", 0))
        self.assertEqual(profiles[self.joint], ("other", "joint", 1))
        self.assertEqual(profiles[team], ("other", "team", 1))
        with self.assertRaises(ValueError):
            self.call(self.alex, "confirm_organization_type", grp=self.joint, organization_type="enterprise")
        for _ in range(2):
            self.call(self.chen, "confirm_organization_type", grp=self.joint, organization_type="enterprise")
            self.graph = Graph(self.graph.root, lambda: self.now)
        row = next(r for r in self.call(self.alex, "memberships") if r["grp"] == self.joint)
        self.assertEqual((row["kind"], row["organization_type"], row["structure_kind"]),
                         ("joint", "enterprise", "joint"))
        self.assertIs(row["needs_confirmation"], False)
        with self.assertRaises(ValueError):
            self.call(self.chen, "confirm_organization_type", grp=self.joint, organization_type="family")
        with self.graph.transaction() as db:
            self.assertEqual(snapshot(db), before)

    def test_explicit_classification_and_joint_links(self):
        for structure in ("department", "project", "joint"):
            grp = self.call(self.chen, "create_group", name="公共项目", organization_type="government",
                            structure_kind=structure)
            row = next(r for r in self.call(self.chen, "memberships") if r["grp"] == grp)
            self.assertEqual((row["organization_type"], row["structure_kind"]), ("government", structure))
            self.assertFalse(row["needs_confirmation"])
            if structure == "joint":
                link = self.call(self.bo, "offer_link", source=self.family, target=grp)
                self.call(self.chen, "accept_link", link=link)
            else:
                with self.assertRaises(ValueError):
                    self.call(self.bo, "offer_link", source=self.family, target=grp)
        for fields in ({"organization_type": "government"}, {"structure_kind": "joint"},
                       {"organization_type": "unknown", "structure_kind": "project"},
                       {"kind": "family", "organization_type": "enterprise", "structure_kind": "joint"}):
            with self.assertRaises(ValueError):
                self.call(self.bo, "create_group", name="无效", **fields)

    def test_audit_failure_rolls_back_and_retry_is_idempotent(self):
        before = self.graph.verify_governance_history(self.joint)
        with self.graph.transaction() as db:
            db.execute("""CREATE TRIGGER fail_audit BEFORE INSERT ON governance_events
                BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.call(self.chen, "confirm_organization_type", grp=self.joint, organization_type="family")
        with self.graph.transaction() as db:
            self.assertEqual(tuple(db.execute(
                "SELECT organization_type,needs_confirmation FROM group_profiles WHERE grp=?",
                (self.joint,)).fetchone()), ("other", 1))
            db.execute("DROP TRIGGER fail_audit")
        self.assertEqual(self.graph.verify_governance_history(self.joint), before)
        for _ in range(2):
            self.call(self.chen, "confirm_organization_type", grp=self.joint, organization_type="family")
        self.assertEqual(self.graph.verify_governance_history(self.joint)["events"], before["events"] + 1)

    def test_audit_is_scoped_and_excludes_text_and_bearer(self):
        before = self.graph.verify_governance_history(self.company)
        self.call(self.bo, "set_titles", grp=self.family, person=self.alex["person"], titles=["敏感职务名称"])
        self.call(self.bo, "remove", grp=self.family, person=self.alex["person"])
        with self.graph.transaction() as db:
            events = [dict(r) for r in db.execute(
                "SELECT * FROM governance_events WHERE grp=? ORDER BY seq", (self.family,))]
        payloads = [json.loads(r["payload"]) for r in events]
        self.assertEqual([p["action"] for p in payloads[-2:]], ["titles-changed", "memberships-revoked"])
        self.assertEqual(payloads[-1]["details"]["memberships"], [self.a])
        for raw in ("敏感职务名称", self.bo["token"]):
            self.assertNotIn(raw, str(events))
        self.assertEqual(self.graph.verify_governance_history(self.company), before)
        self.assertEqual(self.graph.verify_governance_history(self.family)["events"], len(events))
        with self.graph.transaction() as db:
            db.execute("UPDATE governance_events SET payload='{}' WHERE grp=? AND seq=1", (self.family,))
        with self.assertRaisesRegex(ValueError, "invalid governance history"):
            self.graph.verify_governance_history(self.family)
        self.assertEqual(self.graph.verify_governance_history(self.company), before)

    def test_audit_cli_after_archive_and_missing_store(self):
        self.call(self.bo, "archive_group", grp=self.family)
        expected = self.graph.verify_governance_history(self.family)
        cli = [sys.executable, str(Path(__file__).with_name("local.py"))]
        args = ["verify-audit", "--group", self.family]
        result = subprocess.run(cli + [str(self.graph.root)] + args, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), expected)
        missing = self.root / "absent"
        result = subprocess.run(cli + [str(missing)] + args, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(missing.exists())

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
        self.alex = self.graph.rotate_credential(self.alex["person"], self.alex["credential_id"])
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
        second_company = self.call(self.bo, "create_group", kind="enterprise", name="第二家企业")
        visiting = self.join(self.bo, second_company, self.alex)
        own = next(r["id"] for r in self.call(self.alex, "memberships") if r["grp"] == self.company)
        self.call(self.bo, "assign_workspace", grp=second_company, membership=visiting)
        self.call(self.alex, "assign_workspace", grp=self.company, membership=own)
        proc = subprocess.Popen([sys.executable, str(Path(__file__).with_name("local.py")),
                                 str(self.graph.root), "serve"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        def send(group, **fields):
            payload = dict(token=self.alex["token"], operation="search", params=dict(grp=group, query="", **fields))
            proc.stdin.write(json.dumps(payload)+"\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())["ok"]
        try:
            self.assertTrue(send(self.joint))
            self.call(self.bo, "withdraw_link", grp=self.family, link=self.link)
            self.assertFalse(send(self.joint))
            self.assertTrue(send(self.other))
            self.assertTrue(send(self.company))
            self.assertTrue(send(second_company, workspace=visiting))
            self.call(self.bo, "remove", grp=second_company, person=self.alex["person"])
            self.assertFalse(send(second_company, workspace=visiting))
            self.assertTrue(send(self.company, workspace=own))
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

    def test_scoped_titles_and_separate_authority(self):
        self.call(self.bo, "set_titles", grp=self.family, person=self.alex["person"], titles=["联系人"])
        self.call(self.alex, "set_titles", grp=self.company, person=self.alex["person"],
                  titles=["财务", "经理", " 财务 "])
        view = {r["grp"]:r["titles"] for r in self.call(self.alex,"memberships")}
        self.assertEqual(view[self.family], ["联系人"])
        self.assertEqual(set(view[self.company]), {"财务","经理"})
        with self.assertRaises(ValueError):
            self.call(self.bo, "member_profile", grp=self.company, person=self.alex["person"])
        with self.assertRaises(ValueError):
            self.call(self.alex,"set_titles",grp=self.family,person=self.alex["person"],titles=["管理员"])
        self.call(self.bo,"set_titles",grp=self.family,person=self.alex["person"],titles=["管理员"])
        with self.assertRaises(ValueError):
            self.call(self.alex,"archive_group",grp=self.family)

    def test_direct_parent_child_views_and_no_inferred_grandchild(self):
        self.join(self.bo,self.family,self.chen)
        def offer(a,b):
            return self.call(a,"offer_relation",grp=self.family,other=b["person"],kind="parent_of",
                             my_label="父亲",other_label="儿子")
        one = offer(self.alex,self.bo)
        self.assertFalse(self.call(self.chen,"member_profile",grp=self.family,person=self.bo["person"])["relations"])
        with self.assertRaises(ValueError):
            self.call(self.alex,"confirm_relation",grp=self.family,relation=one)
        with self.assertRaises(ValueError):
            self.call(self.chen,"confirm_relation",grp=self.family,relation=one)
        self.call(self.bo,"confirm_relation",grp=self.family,relation=one)
        two = offer(self.chen,self.alex)
        self.call(self.alex,"confirm_relation",grp=self.family,relation=two)
        edges = self.call(self.alex,"member_profile",grp=self.family)["relations"]
        self.assertEqual({(e["other"],e["kind"],e["label"]) for e in edges},
                         {(self.bo["person"],"parent_of","父亲"),(self.chen["person"],"child_of","儿子")})
        self.assertEqual(len(self.call(self.bo,"member_profile",grp=self.family)["relations"]),1)
        self.assertFalse(self.call(self.alex,"member_profile",grp=self.other)["relations"])

    def test_symmetric_relation_revocation_and_reentry(self):
        relation = self.call(self.alex,"offer_relation",grp=self.family,kind="spouse_of",other=self.bo["person"])
        self.assertEqual(relation,self.call(self.bo,"offer_relation",grp=self.family,kind="spouse_of",
                                            other=self.alex["person"]))
        self.call(self.bo,"confirm_relation",grp=self.family,relation=relation)
        self.call(self.bo,"withdraw_relation",grp=self.family,relation=relation)
        self.assertFalse(self.call(self.alex,"member_profile",grp=self.family)["relations"])
        relation = self.call(self.alex,"offer_relation",grp=self.family,kind="spouse_of",other=self.bo["person"])
        self.call(self.bo,"remove",grp=self.family,person=self.alex["person"])
        self.join(self.bo,self.family,self.alex)
        with self.assertRaises(ValueError):
            self.call(self.bo,"confirm_relation",grp=self.family,relation=relation)

    def test_manager_relation_after_delegation_loss(self):
        self.call(self.chen,"set_titles",grp=self.joint,person=self.alex["person"],titles=["协调人"])
        key = self.call(self.alex,"offer_relation",grp=self.joint,kind="reports_to",other=self.chen["person"])
        self.call(self.chen,"confirm_relation",grp=self.joint,relation=key)
        self.assertEqual(self.call(self.chen,"member_profile",grp=self.joint)["relations"][0]["kind"],"manager_of")
        self.call(self.bo,"withdraw_link",grp=self.family,link=self.link)
        self.assertFalse(self.call(self.chen,"member_profile",grp=self.joint)["relations"])
        self.join(self.chen,self.joint,self.alex)
        profile = self.call(self.alex,"member_profile",grp=self.joint)
        self.assertFalse(profile["titles"] or profile["relations"])

    def test_profile_survives_loss_of_one_independent_membership(self):
        self.join(self.chen, self.joint, self.alex, parent=self.b, link=self.other_link)
        self.call(self.chen, "set_titles", grp=self.joint, person=self.alex["person"], titles=["联络人"])
        relation = self.call(self.chen, "offer_relation", grp=self.joint,
                             kind="manager_of", other=self.alex["person"])
        self.call(self.alex, "confirm_relation", grp=self.joint, relation=relation)
        self.call(self.bo, "withdraw_link", grp=self.family, link=self.link)
        request = {"operation": "member_profile", "token": self.alex["token"], "params": {"grp": self.joint}}
        out = subprocess.run([sys.executable, str(Path(__file__).with_name("local.py")),
                              str(self.graph.root), "serve"], input=json.dumps(request)+"\n",
                             text=True, capture_output=True, check=True)
        profile = json.loads(out.stdout)["result"]
        self.assertEqual(profile["titles"], ["联络人"])
        self.assertEqual(profile["relations"][0]["kind"], "reports_to")

    def test_directory_paging_and_exact_title(self):
        self.join(self.bo, self.family, self.chen)
        self.join(self.bo, self.family, self.alex, role="reviewer")
        self.call(self.bo, "set_titles", grp=self.family, person=self.alex["person"], titles=["联络人"])
        cursor, people = "", []
        while cursor is not None:
            page = self.call(self.alex, "member_directory", grp=self.family, after=cursor, limit=1)
            people.extend(item["person"] for item in page["items"])
            cursor = page["next_after"]
        self.assertEqual(people, sorted(p["person"] for p in (self.bo, self.alex, self.chen)))
        match = self.call(self.bo, "member_directory", grp=self.family, title="联络人")
        self.assertEqual(match["items"], [{"person": self.alex["person"], "titles": ["联络人"]}])
        self.assertEqual(self.call(self.alex, "member_directory", grp=self.company, title="联络人")["items"], [])

    def test_directory_revokes_reader_and_filters_inactive_candidates(self):
        self.call(self.bo, "invite", grp=self.family, person=self.chen["person"])
        self.assertEqual(len(self.call(self.bo, "member_directory", grp=self.family)["items"]), 2)
        with self.assertRaises(ValueError):
            self.call(self.chen, "member_directory", grp=self.family)
        self.call(self.bo, "withdraw_link", grp=self.family, link=self.link)
        with self.assertRaises(ValueError):
            self.call(self.alex, "member_directory", grp=self.joint, after=self.alex["person"])
        entries = self.call(self.chen, "member_directory", grp=self.joint)["items"]
        self.assertEqual([item["person"] for item in entries], [self.chen["person"]])
