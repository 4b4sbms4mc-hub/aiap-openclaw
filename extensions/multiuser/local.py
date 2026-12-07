"""Trusted local stdio host. JSON requests arrive on stdin, credentials never in argv."""
import argparse
import json
import os
import sqlite3
import sys

from aiap_core.contracts import Fault
from graph import Graph

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    parser.add_argument("mode", choices=["register", "serve", "verify-audit"])
    parser.add_argument("--group", help="group ID for verify-audit")
    args = parser.parse_args()
    if (args.mode == "verify-audit") != bool(args.group):
        parser.error("--group is required only for verify-audit")
    os.umask(0o077)
    if args.mode == "verify-audit":
        try:
            summary = Graph.verify_governance_file(args.directory, args.group)
        except (sqlite3.Error, ValueError) as error:
            parser.exit(1, f"audit verification failed: {error}\n")
        print(json.dumps(summary))
        return
    graph = Graph(args.directory)
    if args.mode == "register":
        print(json.dumps(graph.register()))
        return
    for line in sys.stdin:
        try:
            request = json.loads(line)
            result = graph.call(request["token"], request["operation"], **request.get("params", {}))
            response = {"ok": True, "result": result}
        except (ValueError, KeyError, TypeError, sqlite3.IntegrityError, Fault):
            response = {"ok": False, "error": "denied or invalid request"}
        print(json.dumps(response, ensure_ascii=False), flush=True)

if __name__ == "__main__":
    main()
