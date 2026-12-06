"""Local multi-user service. Its private data directory belongs to the trusted host."""
import hashlib
import secrets
import sqlite3
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from aiap_core.client import proposal
from aiap_core.service import Service

SPACE = "space:general"
SCHEMA = """
CREATE TABLE IF NOT EXISTS people(id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY, name TEXT, kind TEXT, ends INTEGER);
CREATE TABLE IF NOT EXISTS links(id TEXT PRIMARY KEY, source TEXT, target TEXT,
    offered_by TEXT, state TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_link ON links(source,target) WHERE state != 'revoked';
CREATE TABLE IF NOT EXISTS memberships(id TEXT PRIMARY KEY, person TEXT, grp TEXT,
    role TEXT, state TEXT, ends INTEGER, inviter_edge TEXT, parent TEXT, link TEXT);
CREATE INDEX IF NOT EXISTS member_lookup ON memberships(grp,person,state);
CREATE TABLE IF NOT EXISTS grants(grp TEXT, actor TEXT, privilege TEXT, token TEXT,
    expires TEXT, PRIMARY KEY(grp,actor,privilege));
"""
ROLES = {"member", "reviewer", "admin"}
OPERATIONS = {"create_group", "invite", "accept", "remove", "offer_link", "accept_link",
              "withdraw_link", "propose", "pending", "review", "decide", "search", "memberships"}


def ident():
    return uuid.uuid4().hex


def require(ok, message="permission denied"):
    if not ok:
        raise ValueError(message)


class Graph:
    def __init__(self, directory, clock=None):
        self.root = Path(directory)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        with closing(self.connect()) as db:
            db.executescript(SCHEMA)

    def connect(self):
        db = sqlite3.connect(self.root / "memberships.sqlite", timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def register(self):
        """Trusted local provisioning. Only the caller receives the bearer secret."""
        person, token = ident(), secrets.token_urlsafe(32)
        with self.transaction() as db:
            db.execute("INSERT INTO people VALUES(?,?)", (person, hashlib.sha256(token.encode()).hexdigest()))
        return {"person": person, "token": token}

    def call(self, token, operation, **params):
        require(operation in OPERATIONS and isinstance(token, str))
        with self.transaction() as db:
            actor = db.execute("SELECT id FROM people WHERE token_hash=?",
                               (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
            require(actor)
            session = Request(self, db, actor["id"])
            return getattr(session, operation)(**params)


class Request:
    def __init__(self, graph, db, actor):
        self.graph, self.db, self.actor = graph, db, actor
        self.now = int(graph.clock().timestamp())

    def one(self, sql, *args):
        row = self.db.execute(sql, args).fetchone()
        require(row)
        return row

    def deadline(self, ends):
        require(ends is None or type(ends) is int and ends > self.now, "invalid expiry")
        return ends

    def live(self, edge):
        # Derivations point to immutable, older membership IDs. A fresh invitation
        # or partnership cannot resurrect a revoked dependency.
        while edge:
            m = self.db.execute("""SELECT m.*, g.ends AS group_end FROM memberships m
                JOIN groups g ON g.id=m.grp WHERE m.id=? AND m.state='active'""", (edge,)).fetchone()
            if not m or any(t is not None and t <= self.now for t in (m["ends"], m["group_end"])):
                return False
            if m["link"] and not self.db.execute(
                "SELECT 1 FROM links WHERE id=? AND state='active'", (m["link"],)).fetchone():
                return False
            edge = m["parent"]
        return True

    def access(self, grp, role=None):
        rows = self.db.execute("SELECT * FROM memberships WHERE grp=? AND person=? AND state='active'",
                               (grp, self.actor))
        for row in rows:
            if (role is None or row["role"] in (role, "founder")) and self.live(row["id"]):
                return row["id"]
        raise ValueError("permission denied")

    def memberships(self):
        return [dict(row) for row in self.db.execute("""SELECT m.id,m.grp,m.role,g.kind,g.name
            FROM memberships m JOIN groups g ON g.id=m.grp WHERE m.person=?""", (self.actor,))
                if self.live(row["id"])]

    def create_group(self, name, kind, ends=None):
        require(kind in ("family", "enterprise", "team", "joint") and isinstance(name, str)
                and 0 < len(name.strip()) <= 120, "invalid group")
        grp = ident()
        self.db.execute("INSERT INTO groups VALUES(?,?,?,?)", (grp, name.strip(), kind, self.deadline(ends)))
        self.db.execute("INSERT INTO memberships VALUES(?,?,?,'founder','active',NULL,NULL,NULL,NULL)",
                        (ident(), self.actor, grp))
        Service(self.graph.root / grp, clock=self.graph.clock, enable_semantic=False).initialize()
        return grp

    def invite(self, grp, person, role="member", ends=None, parent=None, link=None):
        require(role in ROLES and person != self.actor)
        if role == "reviewer":
            self.access(grp, "reviewer")
        self.one("SELECT id FROM people WHERE id=?", person)
        require((parent is None) == (link is None))
        if parent is not None:
            source = self.one("SELECT source FROM links WHERE id=? AND target=? AND state='active'", link, grp)
            self.one("SELECT id FROM memberships WHERE id=? AND grp=? AND person=?", parent, source[0], person)
            issuer = self.access(source[0], "admin")
            require(self.live(parent))
            require(role == "member")  # v1 delegations confer participation only
        else:
            issuer = self.access(grp, "admin")
        edge = ident()
        self.db.execute("INSERT INTO memberships VALUES(?,?,?,?,'invited',?,?,?,?)",
                        (edge, person, grp, role, self.deadline(ends), issuer, parent, link))
        return edge

    def accept(self, edge):
        m = self.one("SELECT * FROM memberships WHERE id=? AND person=? AND state='invited'", edge, self.actor)
        require(self.live(m["inviter_edge"]))
        if m["role"] == "reviewer":
            inviter = self.one("SELECT person FROM memberships WHERE id=?", m["inviter_edge"])
            Request(self.graph, self.db, inviter["person"]).access(m["grp"], "reviewer")
        self.db.execute("UPDATE memberships SET state='active' WHERE id=?", (edge,))
        require(self.live(edge))  # transaction rolls back on expired or withdrawn invitations
        return edge

    def remove(self, grp, person):
        if person != self.actor:
            self.access(grp, "admin")
        else:
            self.access(grp)
        # A permanent direct administrator must remain after removal.
        remaining = self.db.execute("""SELECT id FROM memberships WHERE grp=? AND person<>?
            AND role IN ('founder','admin') AND ends IS NULL AND parent IS NULL""", (grp, person))
        require(any(self.live(r[0]) for r in remaining), "handover required")
        self.db.execute("UPDATE memberships SET state='revoked' WHERE grp=? AND person=?", (grp, person))

    def offer_link(self, source, target):
        issuer = self.access(source, "admin")
        require(source != target)
        self.one("SELECT id FROM groups WHERE id=? AND kind='joint' AND (ends IS NULL OR ends>?)", target, self.now)
        key = ident()
        self.db.execute("INSERT INTO links VALUES(?,?,?,?,'offered')", (key, source, target, issuer))
        return key

    def accept_link(self, link):
        row = self.one("SELECT * FROM links WHERE id=? AND state='offered'", link)
        self.access(row["target"], "admin")
        require(self.live(row["offered_by"]))
        self.db.execute("UPDATE links SET state='active' WHERE id=?", (link,))

    def withdraw_link(self, grp, link):
        self.access(grp, "admin")
        self.one("SELECT id FROM links WHERE id=? AND (source=? OR target=?)", link, grp, grp)
        self.db.execute("UPDATE links SET state='revoked' WHERE id=?", (link,))

    def core(self, grp, role=None):
        edge = self.access(grp, role)
        svc = Service(self.graph.root / grp, clock=self.graph.clock, enable_semantic=False)
        privilege = "owner" if role == "reviewer" else "adapter"
        row = self.db.execute("SELECT token, expires FROM grants WHERE grp=? AND actor=? AND privilege=?",
                              (grp, edge, privilege)).fetchone()
        if row and datetime.fromisoformat(row["expires"].replace("Z", "+00:00")) > self.graph.clock():
            return svc, row["token"]
        grant = svc.issue_grant([SPACE], "group-memory", edge, privilege, 30)
        self.db.execute("INSERT OR REPLACE INTO grants VALUES(?,?,?,?,?)",
                        (grp, edge, privilege, grant["token"], grant["expires_at"]))
        return svc, grant["token"]

    def propose(self, grp, text):
        svc, token = self.core(grp)
        return svc.propose(token, proposal(svc.session(token), SPACE, text))["delta_id"]

    def pending(self, grp, after=None, limit=20):
        svc, token = self.core(grp, "reviewer")
        return svc.pending_proposals(token, space=SPACE, after=after, limit=limit)

    def review(self, grp, delta):
        svc, token = self.core(grp, "reviewer")
        return svc.review(token, delta, changes=True)

    def decide(self, grp, delta, approve):
        svc, token = self.core(grp, "reviewer")
        info = svc.review(token, delta)
        if info["candidate"]:
            author = info["candidate"]["delta"]["runtime_id"]
            require(self.one("SELECT person FROM memberships WHERE id=? AND grp=?", author, grp)[0] != self.actor)
            if approve:
                require(self.live(author))
        return svc.decide(token, delta, approve)

    def search(self, grp, query):
        svc, token = self.core(grp)
        return {"group": grp, "items": svc.search(token, {"purpose": "group-memory",
                "space_refs": [SPACE], "query": query})["items"]}
