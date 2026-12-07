"""Trusted local stdio host. JSON requests arrive on stdin, credentials never in argv."""
import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from aiap_core.contracts import Fault
from graph import Graph
from runtime_pairing import dispatch

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    modes = parser.add_subparsers(dest="mode", required=True)
    for name in ("register", "serve", "serve-runtime", "preview-credential-upgrade"):
        modes.add_parser(name)
    pair = modes.add_parser("pair-runtime")
    pair.add_argument("--membership", required=True)
    pair.add_argument("--public-key", required=True)
    modes.add_parser("revoke-runtime").add_argument("--pairing", required=True)
    modes.add_parser("verify-audit").add_argument("--group", required=True)
    for name in ("list-credentials", "issue-credential", "rotate-credential", "revoke-credential"):
        command = modes.add_parser(name)
        command.add_argument("--person", required=True)
        if name == "list-credentials":
            command.add_argument("--after")
            command.add_argument("--limit", type=int, default=50)
        elif name == "issue-credential":
            command.add_argument("--slot", required=True)
        elif name == "rotate-credential":
            command.add_argument("--credential", required=True)
        elif name == "revoke-credential":
            target = command.add_mutually_exclusive_group(required=True)
            target.add_argument("--credential")
            target.add_argument("--all", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    if args.mode == "preview-credential-upgrade":
        try:
            summary = Graph.preview_credential_upgrade(args.directory)
        except (sqlite3.Error, ValueError) as error:
            parser.exit(1, f"credential upgrade preview failed: {error}\n")
        print(json.dumps(summary))
        return
    if args.mode == "verify-audit":
        try:
            summary = Graph.verify_governance_file(args.directory, args.group)
        except (sqlite3.Error, ValueError) as error:
            parser.exit(1, f"audit verification failed: {error}\n")
        print(json.dumps(summary))
        return
    if args.mode not in ("register", "serve") and not (Path(args.directory) / "memberships.sqlite").is_file():
        parser.exit(1, "member store not found\n")
    graph = Graph(args.directory)
    if args.mode not in ("serve", "serve-runtime"):
        try:
            if args.mode == "register":
                result = graph.register()
            elif args.mode == "pair-runtime":
                result = graph.pair_runtime(args.membership, args.public_key)
            elif args.mode == "revoke-runtime":
                result = graph.revoke_runtime(args.pairing)
            elif args.mode == "issue-credential":
                result = graph.issue_credential(args.person, args.slot)
            elif args.mode == "rotate-credential":
                result = graph.rotate_credential(args.person, args.credential)
            elif args.mode == "revoke-credential":
                result = graph.revoke_credentials(args.person, credential_id=args.credential, all_credentials=args.all)
            else:
                result = graph.list_credentials(args.person, after=args.after, limit=args.limit)
        except (ValueError, sqlite3.IntegrityError) as error:
            parser.exit(1, f"member credential operation failed: {error}\n")
        print(json.dumps(result))
        return
    for line in sys.stdin:
        try:
            request = json.loads(line)
            if args.mode == "serve-runtime":
                result = dispatch(graph, request)
            else:
                result = graph.call(request["token"], request["operation"], **request.get("params", {}))
            response = {"ok": True, "result": result}
        except (ValueError, KeyError, TypeError, sqlite3.IntegrityError, Fault):
            response = {"ok": False, "error": "denied or invalid request"}
        print(json.dumps(response, ensure_ascii=False), flush=True)

if __name__ == "__main__":
    main()
