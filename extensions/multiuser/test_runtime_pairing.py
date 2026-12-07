import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from graph import Graph
from runtime_pairing import RuntimeClient, dispatch, signed_bytes


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = datetime.now(timezone.utc)
        self.graph = Graph(Path(tmp.name), lambda: self.now)
        self.owner = self.graph.register()
        self.member = self.graph.register()
        self.group, self.edge = self.join_group("企业 A")
        self.other, self.other_edge = self.join_group("企业 B")
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.binding = self.graph.pair_runtime(self.edge, self.public)
        self.sent = []
        self.client = RuntimeClient(self.binding, self.key.sign, self.exchange, lambda: self.now.timestamp())

    def join_group(self, name):
        group = self.graph.call(self.owner["token"], "create_group", name=name, kind="enterprise")
        edge = self.graph.call(self.owner["token"], "invite", grp=group, person=self.member["person"])
        self.graph.call(self.member["token"], "accept", edge=edge)
        delta = self.graph.call(self.member["token"], "propose", grp=group, text=name)
        self.graph.call(self.owner["token"], "decide", grp=group, delta=delta, approve=True)
        return group, edge

    def exchange(self, message):
        self.sent.append(dict(message))
        return dispatch(self.graph, message)

    def test_scoped_search_auto_renewal_and_revocation(self):
        def check():
            result = self.client.search("")
            self.assertEqual(result["group"], self.group)
            self.assertEqual([item["content"] for item in result["items"]], ["企业 A"])
        check()
        first = self.client.session
        self.now += timedelta(seconds=901)
        self.graph = Graph(self.graph.root, lambda: self.now)
        check()
        self.assertNotEqual(self.client.session, first)
        self.assertEqual(self.graph.revoke_runtime(self.binding["pairing"])["revoked_count"], 1)
        with self.assertRaises(ValueError):
            self.client.search("")
        self.now += timedelta(seconds=901)
        with self.assertRaises(ValueError):
            self.client.search("")

    def test_transcripts_scope_nonce_and_sequence(self):
        self.client.search("A")
        opened, search = self.sent[1:]
        for invalid in (opened, search, dict(search, workspace=self.edge), dict(search, action="propose"),
                        dict(search, sequence=2, query="B"), dict(search, sequence=True)):
            with self.assertRaises(ValueError):
                self.exchange(invalid)
        other_binding = self.graph.pair_runtime(self.other_edge, self.public)
        with self.assertRaises(ValueError):
            self.exchange(dict(search, pairing=other_binding["pairing"]))
        wrong_key = RuntimeClient(self.binding, Ed25519PrivateKey.generate().sign, self.exchange)
        with self.assertRaises(ValueError):
            wrong_key.search("A")
        stale_open = dict(self.sent[-1])
        stale_open["signature"] = self.key.sign(signed_bytes(self.binding, "open", stale_open["nonce"])).hex()
        self.now += timedelta(seconds=60)
        with self.assertRaises(ValueError):
            self.exchange(stale_open)
        self.assertEqual(self.client.search("A")["group"], self.group)

    def test_membership_rehire_and_person_wide_revocation(self):
        self.client.search("")
        self.graph.call(self.owner["token"], "remove", grp=self.group, person=self.member["person"])
        new_edge = self.graph.call(self.owner["token"], "invite", grp=self.group, person=self.member["person"])
        self.graph.call(self.member["token"], "accept", edge=new_edge)
        with self.assertRaises(ValueError):
            self.client.search("")
        new = self.graph.pair_runtime(new_edge, self.public)
        renewed = RuntimeClient(new, self.key.sign, self.exchange)
        self.assertEqual(renewed.search("")["group"], self.group)
        result = self.graph.revoke_credentials(self.member["person"], all_credentials=True)
        self.assertEqual(result["pairings_revoked"], 2)
        with self.assertRaises(ValueError):
            renewed.search("")

    def test_host_cli_and_stdio_boundary(self):
        cli = [sys.executable, str(Path(__file__).with_name("local.py")), str(self.graph.root)]
        def host(*args):
            return json.loads(subprocess.run(cli + list(args), text=True, capture_output=True, check=True).stdout)
        binding = host("pair-runtime", "--membership", self.edge, "--public-key", self.public)
        self.assertEqual(binding, self.binding)
        with subprocess.Popen(cli + ["serve-runtime"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            try:
                def exchange(request):
                    proc.stdin.write(json.dumps(request) + "\n")
                    proc.stdin.flush()
                    reply = json.loads(proc.stdout.readline())
                    if not reply["ok"]:
                        raise ValueError("denied")
                    return reply["result"]
                client = RuntimeClient(binding, self.key.sign, exchange)
                self.assertEqual(client.search("")["group"], self.group)
                with self.assertRaises(ValueError):
                    exchange({"token": self.owner["token"], "operation": "memberships"})
                host("revoke-runtime", "--pairing", binding["pairing"])
                with self.assertRaises(ValueError):
                    client.search("")
            finally:
                proc.stdin.close()
