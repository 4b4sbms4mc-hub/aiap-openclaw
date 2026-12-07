"""Trusted Unix socket host for the restricted runtime protocol."""
import argparse
import json
import os
import socketserver
import stat
from pathlib import Path

from aiap_core.contracts import Fault
from graph import Graph
from runtime_pairing import dispatch


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        line = self.rfile.readline(32769)
        try:
            if len(line) > 32768 or not line.endswith(b"\n"):
                raise ValueError("invalid frame")
            result = dispatch(self.server.graph, json.loads(line))
            reply = {"ok": True, "result": result}
        except (ValueError, KeyError, TypeError, Fault, RecursionError):
            reply = {"ok": False}
        self.wfile.write(json.dumps(reply, ensure_ascii=False).encode() + b"\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    parser.add_argument("socket", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if not (Path(args.directory) / "memberships.sqlite").is_file():
        parser.error("member store not found")
    graph = Graph(args.directory)
    with socketserver.UnixStreamServer(str(args.socket), Handler) as server:
        identity = args.socket.lstat()
        server.graph = graph
        try:
            server.serve_forever()
        finally:
            try:
                current = args.socket.lstat()
                if stat.S_ISSOCK(current.st_mode) and os.path.samestat(current, identity):
                    args.socket.unlink()
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    main()
