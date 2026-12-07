import asyncio
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from graph import Graph


class AdapterTests(unittest.TestCase):
    def test_real_stdio_search_and_revocation(self):
        here = Path(__file__).parent.resolve()
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            root = Path(tmp)
            db = root / "store"
            graph = Graph(db)
            owner, member = graph.register(), graph.register()
            group = graph.call(owner["token"], "create_group", name="A", kind="enterprise")
            edge = graph.call(owner["token"], "invite", grp=group, person=member["person"])
            graph.call(member["token"], "accept", edge=edge)
            delta = graph.call(member["token"], "propose", grp=group, text="周一同步")
            graph.call(owner["token"], "decide", grp=group, delta=delta, approve=True)
            key = root / "signing.key"
            adapter = str(here / "weave_mcp.py")
            pub = subprocess.check_output([sys.executable, adapter, "keygen", "--key", str(key)], text=True).strip()
            descriptor = graph.pair_runtime(edge, pub)
            binding = root / "binding.json"
            binding.write_text(json.dumps(descriptor))
            endpoint = root / "runtime.sock"
            host = subprocess.Popen([sys.executable, str(here / "runtime_socket.py"), str(db), str(endpoint)])
            try:
                for _ in range(100):
                    if endpoint.exists() or host.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertIsNone(host.poll())
                async def exercise():
                    args = [adapter, "serve", "--binding", str(binding), "--key", str(key), "--socket", str(endpoint)]
                    async with stdio_client(StdioServerParameters(command=sys.executable, args=args)) as (read, write):
                        async with ClientSession(read, write) as session:
                            await session.initialize()
                            tools = await session.list_tools()
                            self.assertEqual([t.name for t in tools.tools], ["weave_shared_search"])
                            response = await session.call_tool("weave_shared_search", {"query": "周一"})
                            self.assertFalse(response.is_error)
                            self.assertIn("周一同步", response.content[0].text)
                            graph.revoke_runtime(descriptor["pairing"])
                            denied = await session.call_tool("weave_shared_search", {"query": "周一"})
                            self.assertTrue(denied.is_error)
                asyncio.run(exercise())
            finally:
                host.terminate()
                host.wait(timeout=5)
            self.assertFalse(endpoint.exists(), "normal shutdown must release the socket path")

    def test_crash_recovery_preserves_live_and_unrecognized_endpoints(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            root = Path(tmp)
            Graph(root / "store")
            endpoint = root / "runtime.sock"
            cmd = [sys.executable, str(Path(__file__).with_name("runtime_socket.py")),
                   str(root / "store"), str(endpoint)]

            def start_host():
                host = subprocess.Popen(cmd)
                self.addCleanup(host.wait, 5)
                self.addCleanup(host.kill)
                for _ in range(200):
                    self.assertIsNone(host.poll())
                    with socket.socket(socket.AF_UNIX) as client:
                        try:
                            client.connect(str(endpoint))
                        except (FileNotFoundError, ConnectionRefusedError):
                            time.sleep(0.025)
                            continue
                        client.settimeout(2)
                        client.sendall(b"{}\n")
                        self.assertFalse(json.loads(client.recv(1024))["ok"])
                        return host
                self.fail("host was not ready")

            host = start_host()
            blocked = subprocess.run(cmd, capture_output=True, timeout=5)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn(b"holds the socket lock", blocked.stderr)
            host.kill()
            host.wait(5)
            self.assertTrue(endpoint.is_socket())
            recovered = start_host()
            recovered.terminate()
            recovered.wait(5)
            self.assertFalse(endpoint.exists())
            endpoint.write_bytes(b"keep")
            refused = subprocess.run(cmd, capture_output=True, timeout=5)
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(endpoint.read_bytes(), b"keep")
