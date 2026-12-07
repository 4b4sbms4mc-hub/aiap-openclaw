"""Local Weave runtime protocol. The only application operation in v1 is shared-space search."""
import json
import re
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_pairings(
    id TEXT PRIMARY KEY, membership TEXT NOT NULL REFERENCES memberships(id), public_key TEXT NOT NULL,
    revoked_at INTEGER, nonce TEXT, challenge_at INTEGER, session TEXT, started_at INTEGER,
    sequence INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS active_runtime_key ON runtime_pairings(membership,public_key) WHERE revoked_at IS NULL;
"""

DOMAIN = "aiap-weave-runtime-shared-search-v1"
SESSION_SECONDS = 900
CHALLENGE_SECONDS = 60


def checked_hex(value, size):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{%d}" % (size * 2), value):
        raise ValueError("invalid encoding")
    return bytes.fromhex(value)


def signed_bytes(binding, action, *fields):
    return json.dumps([DOMAIN, binding, action, *fields], ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("ascii")


def verify(public_key, signature, message):
    try:
        Ed25519PublicKey.from_public_bytes(checked_hex(public_key, 32)).verify(checked_hex(signature, 64), message)
    except InvalidSignature:
        raise ValueError("invalid proof") from None


def dispatch(graph, request):
    from graph import Request, require

    require(isinstance(request, dict))
    pairing = request.get("pairing")
    checked_hex(pairing, 16)
    action = request.get("action")
    with graph.transaction() as db:
        row = db.execute("""SELECT p.*,m.grp,m.person FROM runtime_pairings p
            JOIN memberships m ON m.id=p.membership WHERE p.id=? AND p.revoked_at IS NULL""", (pairing,)).fetchone()
        require(row)
        actor = Request(graph, db, row["person"])
        require(actor.live(row["membership"]))
        binding = {"pairing": pairing, "group": row["grp"], "membership": row["membership"]}
        if action == "challenge":
            require(set(request) == {"pairing", "action"})
            nonce = row["nonce"]
            if nonce is None or not row["challenge_at"] <= actor.now < row["challenge_at"] + CHALLENGE_SECONDS:
                nonce = secrets.token_hex(32)
                db.execute("UPDATE runtime_pairings SET nonce=?,challenge_at=? WHERE id=?", (nonce, actor.now, pairing))
            return {"nonce": nonce}
        if action == "open":
            require(set(request) == {"pairing", "action", "nonce", "signature"})
            nonce = request["nonce"]
            require(row["nonce"] is not None and nonce == row["nonce"]
                    and row["challenge_at"] <= actor.now < row["challenge_at"] + CHALLENGE_SECONDS)
            verify(row["public_key"], request["signature"], signed_bytes(binding, action, nonce))
            session = secrets.token_hex(32)
            db.execute("""UPDATE runtime_pairings SET nonce=NULL,challenge_at=NULL,session=?,started_at=?,sequence=0
                WHERE id=?""", (session, actor.now, pairing))
            return {"session": session, "expires_at": actor.now + SESSION_SECONDS}
        require(action == "search" and set(request) == {"pairing", "action", "session", "sequence", "query", "signature"})
        session, sequence, query = request["session"], request["sequence"], request["query"]
        require(row["session"] is not None and session == row["session"]
                and row["started_at"] <= actor.now < row["started_at"] + SESSION_SECONDS)
        require(type(sequence) is int and row["sequence"] < sequence <= 2**63 - 1)
        require(isinstance(query, str) and len(query) <= 2000)
        verify(row["public_key"], request["signature"], signed_bytes(binding, action, session, sequence, query))
        db.execute("UPDATE runtime_pairings SET sequence=? WHERE id=?", (sequence, pairing))
        result = actor.search(row["grp"], query)
        actor.now = int(graph.clock().timestamp())
        require(actor.live(row["membership"]) and row["started_at"] <= actor.now < row["started_at"] + SESSION_SECONDS)
        return result


class RuntimeClient:
    """One serial caller. exchange sends a request and returns the unwrapped result or raises."""
    def __init__(self, binding, sign, exchange, clock=time.time):
        self.binding = dict(binding)
        self.sign, self.exchange, self.clock = sign, exchange, clock
        self.session, self.expires_at, self.sequence = None, 0, 0

    def search(self, query):
        pairing = self.binding["pairing"]
        if self.session is None or self.clock() >= self.expires_at - 10:
            challenge = self.exchange({"pairing": pairing, "action": "challenge"})
            nonce = challenge["nonce"]
            checked_hex(nonce, 32)
            proof = self.sign(signed_bytes(self.binding, "open", nonce))
            fresh = self.exchange({"pairing": pairing, "action": "open", "nonce": nonce, "signature": proof.hex()})
            self.session, self.expires_at, self.sequence = fresh["session"], fresh["expires_at"], 0
        self.sequence += 1
        proof = self.sign(signed_bytes(self.binding, "search", self.session, self.sequence, query))
        return self.exchange({"pairing": pairing, "action": "search", "session": self.session,
                              "sequence": self.sequence, "query": query, "signature": proof.hex()})
