"""Trusted Unix socket host for the restricted runtime protocol."""
import argparse
import fcntl
import json
import os
import signal
import socket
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


def stop_host(signum, frame):
    raise SystemExit(0)


def socket_record(identity):
    return f"weave-v1 {identity.st_dev} {identity.st_ino} {identity.st_ctime_ns}\n".encode()


def recover_socket(path, lock):
    try:
        identity = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(identity.st_mode) or lock.read(256) != socket_record(identity):
        raise ValueError("socket path already exists with no matching host record")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        try:
            probe.connect(str(path))
        except ConnectionRefusedError:
            if socket_record(path.lstat()) == socket_record(identity):
                path.unlink()
                return
    raise ValueError("socket path is active or has changed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    parser.add_argument("socket", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if not (Path(args.directory) / "memberships.sqlite").is_file():
        parser.error("member store not found")
    graph = Graph(args.directory)
    parent = args.socket.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        parser.error("socket requires a private directory owned by this user")
    lock_path = str(args.socket) + ".weave-lock"
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(lock_path, flags, 0o600), "r+b") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            parser.error("invalid host lock file")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("another Weave host holds the socket lock")
        record = lock.read(256)
        if record and (not record.startswith(b"weave-v1 ") or len(record) == 256):
            parser.error("unrecognized host lock file")
        lock.seek(0)
        try:
            recover_socket(args.socket, lock)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        with socketserver.UnixStreamServer(str(args.socket), Handler) as server:
            identity = args.socket.lstat()
            server.graph = graph
            try:
                lock.seek(0)
                lock.write(socket_record(identity))
                lock.truncate()
                lock.flush()
                signal.signal(signal.SIGTERM, stop_host)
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
