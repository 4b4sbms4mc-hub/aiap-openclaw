"""Local multi-user service. Its private data directory belongs to the trusted host."""
import hashlib
import json
import re
import secrets
import sqlite3
import unicodedata
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

import runtime_pairing

from aiap_core.client import proposal
from aiap_core.service import Service

MEMBER_TOKEN_TTL = 15 * 60
SPACE = "space:general"
HANDOFF_POLICY = "weave-workspace-handoff-v1"
SCHEMA = """
CREATE TABLE IF NOT EXISTS people(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS member_credentials(
    id TEXT PRIMARY KEY, person TEXT NOT NULL REFERENCES people(id), slot TEXT NOT NULL,
    token_hash TEXT UNIQUE, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    revoked_at INTEGER, source TEXT NOT NULL, replaces TEXT,
    CHECK(expires_at > issued_at), CHECK((revoked_at IS NULL) = (token_hash IS NOT NULL)));
CREATE UNIQUE INDEX IF NOT EXISTS member_credential_slot ON member_credentials(person,slot) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS member_credential_listing ON member_credentials(person,issued_at,id);
CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY, name TEXT, kind TEXT, ends INTEGER);
CREATE TABLE IF NOT EXISTS group_profiles(
    grp TEXT PRIMARY KEY REFERENCES groups(id),
    organization_type TEXT NOT NULL CHECK(organization_type IN ('enterprise','family','government','other')),
    structure_kind TEXT NOT NULL CHECK(structure_kind IN ('independent','department','team','project','joint')),
    needs_confirmation INTEGER NOT NULL CHECK(needs_confirmation IN (0,1)));
CREATE TABLE IF NOT EXISTS governance_events(
    grp TEXT NOT NULL, seq INTEGER NOT NULL, previous TEXT NOT NULL, payload TEXT NOT NULL,
    digest TEXT NOT NULL, PRIMARY KEY(grp,seq));
CREATE TABLE IF NOT EXISTS archives(grp TEXT PRIMARY KEY, archived_by TEXT NOT NULL, archived_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS handovers(id TEXT PRIMARY KEY, giver TEXT NOT NULL, recipient TEXT NOT NULL,
    role TEXT NOT NULL, state TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS current_handover ON handovers(giver) WHERE state='offered';
CREATE TABLE IF NOT EXISTS links(id TEXT PRIMARY KEY, source TEXT, target TEXT,
    offered_by TEXT, state TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_link ON links(source,target) WHERE state != 'revoked';
CREATE TABLE IF NOT EXISTS memberships(id TEXT PRIMARY KEY, person TEXT, grp TEXT,
    role TEXT, state TEXT, ends INTEGER, inviter_edge TEXT, parent TEXT, link TEXT);
CREATE INDEX IF NOT EXISTS member_lookup ON memberships(grp,person,state);
CREATE TABLE IF NOT EXISTS titles(grp TEXT, person TEXT, title TEXT,
    PRIMARY KEY(grp, person, title));
CREATE TABLE IF NOT EXISTS direct_relations(
    id TEXT PRIMARY KEY, grp TEXT NOT NULL, kind TEXT NOT NULL,
    first TEXT NOT NULL, second TEXT NOT NULL, first_label TEXT NOT NULL, second_label TEXT NOT NULL,
    proposer TEXT NOT NULL, confirmed INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS direct_pair ON direct_relations(
    grp, kind, min(first,second), max(first,second));
CREATE TABLE IF NOT EXISTS member_workspaces(
    grp TEXT NOT NULL, person TEXT NOT NULL, space TEXT UNIQUE NOT NULL,
    membership TEXT UNIQUE NOT NULL, reviewer TEXT, PRIMARY KEY(grp,person));
CREATE TABLE IF NOT EXISTS workspace_handoffs(
    id TEXT PRIMARY KEY, grp TEXT NOT NULL, space TEXT NOT NULL, source TEXT NOT NULL,
    recipient TEXT NOT NULL, request_id TEXT NOT NULL, refs TEXT NOT NULL, binding TEXT NOT NULL, policy_version TEXT NOT NULL, ends INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('offered','confirmed','accepted','revoked')), authority TEXT,
    UNIQUE(grp,source,request_id));
CREATE INDEX IF NOT EXISTS workspace_handoff_listing ON workspace_handoffs(grp,id);
CREATE TABLE IF NOT EXISTS workspace_grants(
    space TEXT NOT NULL, membership TEXT NOT NULL, privilege TEXT NOT NULL,
    token TEXT NOT NULL, expires TEXT NOT NULL, PRIMARY KEY(space,membership,privilege));
CREATE TABLE IF NOT EXISTS grants(grp TEXT, actor TEXT, privilege TEXT, token TEXT,
    expires TEXT, PRIMARY KEY(grp,actor,privilege));
"""
# Each entry gives the inverse and whether the input subject occupies the first endpoint.
RELATIONS = {"parent_of": ("child_of", True), "child_of": ("parent_of", False),
             "manager_of": ("reports_to", True), "reports_to": ("manager_of", False),
             "spouse_of": ("spouse_of", True)}
ROLES = {"member", "reviewer", "admin"}
LEGACY_PROFILES = {
    "enterprise": ("enterprise", "independent", False),
    "family": ("family", "independent", False),
    "team": ("other", "team", True),
    "joint": ("other", "joint", True),
}
ORGANIZATION_TYPES = ("enterprise", "family", "government", "other")
STRUCTURES = ("independent", "department", "team", "project", "joint")
OPERATIONS = {"create_group", "confirm_organization_type", "invite", "accept", "remove", "offer_link", "accept_link",
              "offer_handover", "accept_handover", "cancel_handover", "archive_group",
              "set_titles", "member_directory", "member_profile", "offer_relation", "confirm_relation", "withdraw_relation",
              "workspace_handoff_policy", "offer_workspace_handoff", "confirm_workspace_handoff", "accept_workspace_handoff",
              "revoke_workspace_handoff", "workspace_handoffs", "workspace_departure_preview", "read_workspace_handoff",
              "assign_workspace", "workspaces", "set_workspace_reviewer", "withdraw_link", "propose", "pending", "review", "decide", "search", "memberships"}


def ident():
    return uuid.uuid4().hex


def require(ok, message="permission denied"):
    if not ok:
        raise ValueError(message)


def event_digest(grp, seq, previous, payload):
    record = json.dumps(["aiap-governance-v1", grp, seq, previous, payload], separators=(",", ":"),
                        ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(record).hexdigest()


def label(value):
    require(isinstance(value, str), "invalid label")
    value = unicodedata.normalize("NFC", value.strip())
    require(0 < len(value) <= 80 and not any(unicodedata.category(c).startswith("C") for c in value),
            "invalid label")
    return value


class Graph:
    def __init__(self, directory, clock=None):
        self.root = Path(directory)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        with closing(self.connect()) as db:
            db.executescript(SCHEMA + runtime_pairing.SCHEMA)
        with self.transaction() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(people)")}
            if "token_hash" in columns:
                # One-time transition: move hashes, retain person IDs, and remove
                # the permanent authentication path. Reopening cannot renew the grace period.
                now = int(self.clock().timestamp())
                db.execute("CREATE TEMP TABLE legacy_people AS SELECT id,token_hash FROM people")
                db.execute("DROP TABLE people")
                db.execute("CREATE TABLE people(id TEXT PRIMARY KEY)")
                db.execute("INSERT INTO people(id) SELECT id FROM legacy_people")
                db.execute("""INSERT INTO member_credentials(id,person,slot,token_hash,issued_at,expires_at,source)
                    SELECT lower(hex(randomblob(16))),id,'primary',token_hash,?,?,'legacy' FROM legacy_people""",
                    (now, now + MEMBER_TOKEN_TTL))
                db.execute("DROP TABLE temp.legacy_people")
            missing = db.execute("""SELECT g.id, g.kind FROM groups g LEFT JOIN group_profiles p
                ON p.grp=g.id WHERE p.grp IS NULL""")
            for grp, kind in missing.fetchall():
                require(kind in LEGACY_PROFILES, "unknown legacy group classification")
                db.execute("INSERT INTO group_profiles VALUES(?,?,?,?)", (grp, *LEGACY_PROFILES[kind]))

    def connect(self):
        db = sqlite3.connect(self.root / "memberships.sqlite", timeout=10)
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def transaction(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def preview_credential_upgrade(directory):
        """Inspect a store before Graph initialization can start the legacy cutoff."""
        uri = (Path(directory) / "memberships.sqlite").resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("BEGIN")
            columns = {row[1] for row in db.execute("PRAGMA table_info(people)")}
            require(columns in ({"id", "token_hash"}, {"id"}), "unknown member schema")
            members = db.execute("SELECT COUNT(*) FROM people").fetchone()[0]
            if "token_hash" in columns:
                return {"schema": "legacy", "member_count": members, "tokens_to_migrate": members,
                        "grace_seconds": MEMBER_TOKEN_TTL, "legacy_expires_at": None}
            count, expires = db.execute("""SELECT COUNT(*), MAX(expires_at) FROM member_credentials
                WHERE source='legacy'""").fetchone()
            return {"schema": "current", "member_count": members, "tokens_to_migrate": 0,
                    "migrated_legacy_count": count, "legacy_expires_at": expires}

    def verify_governance_history(self, grp):
        """Trusted host check of the locally retained chain, including archived groups."""
        return self.verify_governance_file(self.root, grp)

    @staticmethod
    def verify_governance_file(directory, grp):
        previous, count = "", 0
        uri = (Path(directory) / "memberships.sqlite").resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            require(db.execute("SELECT 1 FROM groups WHERE id=?", (grp,)).fetchone(), "unknown group")
            for row in db.execute("SELECT * FROM governance_events WHERE grp=? ORDER BY seq", (grp,)):
                count += 1
                expected = event_digest(grp, count, previous, row["payload"])
                require(row["seq"] == count and row["previous"] == previous and row["digest"] == expected,
                        "invalid governance history")
                previous = expected
        return {"events": count, "head": previous}

    def _issue_credential(self, db, person, slot, now, replaces=None):
        require(isinstance(slot, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", slot), "invalid slot")
        require(db.execute("SELECT 1 FROM people WHERE id=?", (person,)).fetchone(), "unknown member")
        credential_id, token = ident(), secrets.token_urlsafe(32)
        expires = now + MEMBER_TOKEN_TTL
        db.execute("""INSERT INTO member_credentials(id,person,slot,token_hash,issued_at,expires_at,source,replaces)
            VALUES(?,?,?,?,?,?,'host',?)""", (credential_id, person, slot, hashlib.sha256(token.encode()).hexdigest(),
                                             now, expires, replaces))
        return {"person": person, "slot": slot, "credential_id": credential_id, "token": token,
                "issued_at": now, "expires_at": expires}

    def register(self):
        """Trusted local provisioning. Only the caller receives the bearer secret."""
        person = ident()
        with self.transaction() as db:
            db.execute("INSERT INTO people(id) VALUES(?)", (person,))
            return self._issue_credential(db, person, "primary", int(self.clock().timestamp()))

    def issue_credential(self, person, slot):
        with self.transaction() as db:
            return self._issue_credential(db, person, slot, int(self.clock().timestamp()))

    def rotate_credential(self, person, credential_id):
        with self.transaction() as db:
            old = db.execute("SELECT slot FROM member_credentials WHERE person=? AND id=? AND revoked_at IS NULL",
                             (person, credential_id)).fetchone()
            require(old, "unknown or revoked credential")
            now = int(self.clock().timestamp())
            db.execute("UPDATE member_credentials SET revoked_at=?,token_hash=NULL WHERE id=?", (now, credential_id))
            return self._issue_credential(db, person, old["slot"], now, replaces=credential_id)

    def revoke_credentials(self, person, *, credential_id=None, all_credentials=False):
        require(type(all_credentials) is bool and (credential_id is not None) != all_credentials, "select one or all")
        with self.transaction() as db:
            require(db.execute("SELECT 1 FROM people WHERE id=?", (person,)).fetchone(), "unknown member")
            if credential_id is not None:
                require(db.execute("SELECT 1 FROM member_credentials WHERE person=? AND id=?",
                                   (person, credential_id)).fetchone(), "unknown credential")
            n = db.execute("""UPDATE member_credentials SET revoked_at=?,token_hash=NULL
                WHERE person=? AND revoked_at IS NULL AND (? OR id=?)""",
                (int(self.clock().timestamp()), person, all_credentials, credential_id)).rowcount
            result = {"person": person, "revoked_count": n}
            if all_credentials:
                result["pairings_revoked"] = db.execute("""UPDATE runtime_pairings SET revoked_at=?,session=NULL,nonce=NULL
                    WHERE revoked_at IS NULL AND membership IN (SELECT id FROM memberships WHERE person=?)""",
                    (int(self.clock().timestamp()), person)).rowcount
            return result

    def pair_runtime(self, membership, public_key):
        runtime_pairing.checked_hex(public_key, 32)
        with self.transaction() as db:
            row = db.execute("SELECT person,grp FROM memberships WHERE id=? AND parent IS NULL", (membership,)).fetchone()
            require(row and Request(self, db, row["person"]).live(membership), "inactive direct membership")
            existing = db.execute("SELECT id FROM runtime_pairings WHERE membership=? AND public_key=? AND revoked_at IS NULL",
                                  (membership, public_key)).fetchone()
            pairing = existing["id"] if existing else ident()
            if not existing:
                db.execute("INSERT INTO runtime_pairings(id,membership,public_key) VALUES(?,?,?)",
                           (pairing, membership, public_key))
            return {"pairing": pairing, "group": row["grp"], "membership": membership}

    def revoke_runtime(self, pairing):
        with self.transaction() as db:
            require(db.execute("SELECT 1 FROM runtime_pairings WHERE id=?", (pairing,)).fetchone(), "unknown pairing")
            changed = db.execute("""UPDATE runtime_pairings SET revoked_at=?,session=NULL,nonce=NULL
                WHERE id=? AND revoked_at IS NULL""", (int(self.clock().timestamp()), pairing)).rowcount
            return {"pairing": pairing, "revoked_count": changed}

    def list_credentials(self, person, *, after=None, limit=50):
        require(type(limit) is int and 1 <= limit <= 100, "invalid page size")
        now = int(self.clock().timestamp())
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            require(db.execute("SELECT 1 FROM people WHERE id=?", (person,)).fetchone(), "unknown member")
            page_sql = ""
            args = [now, now, person]
            if after is not None:
                cursor = db.execute("SELECT issued_at,id FROM member_credentials WHERE person=? AND id=?",
                                    (person, after)).fetchone()
                require(cursor, "unknown cursor")
                page_sql = " AND (issued_at,id) < (?,?)"
                args.extend(cursor)
            rows = db.execute("""SELECT id AS credential_id,slot,issued_at,expires_at,revoked_at,source,replaces,
                CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN ? < issued_at THEN 'not-yet-valid'
                WHEN ? >= expires_at THEN 'expired' ELSE 'active' END AS status
                FROM member_credentials WHERE person=?""" + page_sql + " ORDER BY issued_at DESC,id DESC LIMIT ?",
                (*args, limit + 1)).fetchall()
            items = [dict(row) for row in rows[:limit]]
            return {"person": person, "credentials": items,
                    "next_after": items[-1]["credential_id"] if len(rows) > limit else None}

    def call(self, token, operation, **params):
        require(operation in OPERATIONS and isinstance(token, str))
        with self.transaction() as db:
            now = int(self.clock().timestamp())
            actor = db.execute("""SELECT p.id FROM member_credentials c JOIN people p ON p.id=c.person
                WHERE c.token_hash=? AND c.revoked_at IS NULL AND c.issued_at<=? AND c.expires_at>?""",
                (hashlib.sha256(token.encode()).hexdigest(), now, now)).fetchone()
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

    def record(self, grp, action, **details):
        head = self.db.execute("SELECT seq,digest FROM governance_events WHERE grp=? ORDER BY seq DESC LIMIT 1",
                               (grp,)).fetchone()
        seq, previous = (head["seq"] + 1, head["digest"]) if head else (1, "")
        payload = json.dumps({"action": action, "actor": self.actor, "at": self.now, "details": details},
                             sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.db.execute("INSERT INTO governance_events(grp,seq,previous,payload,digest) VALUES(?,?,?,?,?)",
                        (grp, seq, previous, payload, event_digest(grp, seq, previous, payload)))

    def deadline(self, ends):
        require(ends is None or type(ends) is int and ends > self.now, "invalid expiry")
        return ends

    def live(self, edge):
        # Derivations point to immutable, older membership IDs. A fresh invitation
        # or partnership cannot resurrect a revoked dependency.
        while edge:
            m = self.db.execute("""SELECT m.*, g.ends AS group_end FROM memberships m
                JOIN groups g ON g.id=m.grp WHERE m.id=? AND m.state='active'
                AND NOT EXISTS (SELECT 1 FROM archives a WHERE a.grp=m.grp)""", (edge,)).fetchone()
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

    def member_active(self, grp, person):
        rows = self.db.execute("SELECT id FROM memberships WHERE grp=? AND person=? AND state='active'",
                               (grp, person))
        return any(self.live(row[0]) for row in rows)

    def member_directory(self, grp, title=None, after="", limit=20):
        self.access(grp)
        require(isinstance(after, str) and len(after) <= 32 and type(limit) is int and 1 <= limit <= 100)
        if title is not None:
            title = label(title)
        candidates = self.db.execute("""SELECT DISTINCT m.person FROM memberships m
            WHERE m.grp=? AND m.state='active' AND m.person>?
            AND (? IS NULL OR EXISTS (SELECT 1 FROM titles t WHERE t.grp=m.grp
                AND t.person=m.person AND t.title=?))
            ORDER BY m.person""", (grp, after, title, title))
        items = []
        for (person,) in candidates:
            if self.member_active(grp, person):
                if len(items) == limit:
                    return {"items": items, "next_after": items[-1]["person"]}
                items.append({"person": person, "titles": self.titles(grp, person)})
        return {"items": items, "next_after": None}

    def clear_profile(self, grp, person):
        self.db.execute("DELETE FROM titles WHERE grp=? AND person=?", (grp, person))
        self.db.execute("DELETE FROM direct_relations WHERE grp=? AND (first=? OR second=?)",
                        (grp, person, person))

    def set_titles(self, grp, person, titles):
        authority = self.access(grp, "admin")
        require(self.member_active(grp, person))
        require(isinstance(titles, list) and len(titles) <= 32, "invalid titles")
        names = sorted({label(title) for title in titles})
        if names == self.titles(grp, person):
            return names
        self.db.execute("DELETE FROM titles WHERE grp=? AND person=?", (grp, person))
        self.db.executemany("INSERT INTO titles VALUES(?,?,?)", [(grp, person, title) for title in names])
        self.record(grp, "titles-changed", person=person, authority=authority)
        return names

    def offer_relation(self, grp, other, kind, my_label="", other_label=""):
        self.access(grp)
        require(self.actor != other and self.member_active(grp, other))
        require(isinstance(kind, str) and kind in RELATIONS, "unknown relationship")
        first, second = self.actor, other
        left = label(my_label) if my_label != "" else ""
        right = label(other_label) if other_label != "" else ""
        if not RELATIONS[kind][1] or (kind == "spouse_of" and first > second):
            first, second, left, right = second, first, right, left
            kind = RELATIONS[kind][0]
        row = self.db.execute("""SELECT * FROM direct_relations WHERE grp=? AND kind=?
            AND min(first,second)=? AND max(first,second)=?""", (grp, kind, *sorted((first, second)))).fetchone()
        if row:
            require((row["first"], row["first_label"], row["second_label"]) == (first, left, right),
                    "withdraw the existing relation before changing it")
            return row["id"]
        key = ident()
        self.db.execute("INSERT INTO direct_relations VALUES(?,?,?,?,?,?,?,?,0)",
                        (key, grp, kind, first, second, left, right, self.actor))
        self.record(grp, "relation-offered", relation=key)
        return key

    def confirm_relation(self, grp, relation):
        self.access(grp)
        row = self.one("""SELECT * FROM direct_relations WHERE grp=? AND id=?
            AND ? IN (first,second) AND proposer<>?""", grp, relation, self.actor, self.actor)
        require(self.member_active(grp, row["proposer"]))
        if not row["confirmed"]:
            self.db.execute("UPDATE direct_relations SET confirmed=1 WHERE id=?", (relation,))
            self.record(grp, "relation-confirmed", relation=relation)
        return relation

    def withdraw_relation(self, grp, relation):
        self.access(grp)
        deleted = self.db.execute("DELETE FROM direct_relations WHERE grp=? AND id=? AND ? IN (first,second)",
                                  (grp, relation, self.actor))
        if deleted.rowcount:
            self.record(grp, "relation-withdrawn", relation=relation)

    def member_profile(self, grp, person=None):
        self.access(grp)
        person = self.actor if person is None else person
        require(self.member_active(grp, person))
        relations = []
        for row in self.db.execute("""SELECT * FROM direct_relations WHERE grp=? AND ? IN (first,second)
                AND (confirmed=1 OR ? IN (first,second)) ORDER BY id""", (grp, person, self.actor)):
            forward = row["first"] == person
            other = row["second"] if forward else row["first"]
            if self.member_active(grp, other):
                relations.append({"id": row["id"], "other": other,
                                  "kind": row["kind"] if forward else RELATIONS[row["kind"]][0],
                                  "label": row["first_label"] if forward else row["second_label"],
                                  "other_label": row["second_label"] if forward else row["first_label"],
                                  "proposer": row["proposer"], "confirmed": bool(row["confirmed"])})
        return {"group": grp, "person": person, "titles": self.titles(grp, person), "relations": relations}

    def titles(self, grp, person):
        return [r[0] for r in self.db.execute("SELECT title FROM titles WHERE grp=? AND person=? ORDER BY title",
                                              (grp, person))]

    def memberships(self):
        return [dict(row, needs_confirmation=bool(row["needs_confirmation"]), titles=self.titles(row["grp"], self.actor)) for row in self.db.execute("""SELECT m.id,m.grp,m.role,g.kind,g.name,
            p.organization_type,p.structure_kind,p.needs_confirmation
            FROM memberships m JOIN groups g ON g.id=m.grp JOIN group_profiles p ON p.grp=g.id WHERE m.person=?""", (self.actor,))
                if self.live(row["id"])]

    def create_group(self, name, kind=None, ends=None, *, organization_type=None, structure_kind=None):
        require(isinstance(name, str) and 0 < len(name.strip()) <= 120, "invalid group name")
        if kind is not None:
            require(isinstance(kind, str) and kind in LEGACY_PROFILES and
                    organization_type is None and structure_kind is None, "invalid legacy group classification")
            organization_type, structure_kind, pending = LEGACY_PROFILES[kind]
        else:
            require(organization_type in ORGANIZATION_TYPES and structure_kind in STRUCTURES,
                    "invalid group classification")
            pending = False
            if structure_kind in ("joint", "team"):
                kind = structure_kind
            elif structure_kind == "independent" and organization_type in ("enterprise", "family"):
                kind = organization_type
        grp = ident()
        self.db.execute("INSERT INTO groups(id,name,kind,ends) VALUES(?,?,?,?)",
                        (grp, name.strip(), kind, self.deadline(ends)))
        self.db.execute("INSERT INTO group_profiles VALUES(?,?,?,?)",
                        (grp, organization_type, structure_kind, pending))
        self.db.execute("INSERT INTO memberships VALUES(?,?,?,'founder','active',NULL,NULL,NULL,NULL)",
                        (ident(), self.actor, grp))
        self.record(grp, "group-created", organization_type=organization_type, structure_kind=structure_kind,
                    needs_confirmation=pending)
        Service(self.graph.root / grp, clock=self.graph.clock, enable_semantic=False).initialize()
        return grp

    def confirm_organization_type(self, grp, organization_type):
        authority = self.access(grp, "admin")
        require(organization_type in ORGANIZATION_TYPES, "invalid organization type")
        row = self.one("SELECT organization_type, needs_confirmation FROM group_profiles WHERE grp=?", grp)
        require(row["needs_confirmation"] or row["organization_type"] == organization_type,
                "organization type already confirmed")
        if row["needs_confirmation"]:
            self.db.execute("UPDATE group_profiles SET organization_type=?, needs_confirmation=0 WHERE grp=?",
                            (organization_type, grp))
            self.record(grp, "organization-type-confirmed", organization_type=organization_type, authority=authority)
        return {"group": grp, "organization_type": organization_type, "needs_confirmation": False}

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
        self.record(grp, "membership-invited", membership=edge, person=person, role=role, ends=ends,
                    authority=issuer, parent=parent, link=link)
        return edge

    def accept(self, edge):
        m = self.one("SELECT * FROM memberships WHERE id=? AND person=? AND state='invited'", edge, self.actor)
        require(self.live(m["inviter_edge"]))
        if m["role"] == "reviewer":
            inviter = self.one("SELECT person FROM memberships WHERE id=?", m["inviter_edge"])
            Request(self.graph, self.db, inviter["person"]).access(m["grp"], "reviewer")
        if not self.member_active(m["grp"], self.actor):
            # A membership gap ends old descriptive claims, including expired delegations.
            self.clear_profile(m["grp"], self.actor)
        self.db.execute("UPDATE memberships SET state='active' WHERE id=?", (edge,))
        require(self.live(edge))  # transaction rolls back on expired or withdrawn invitations
        self.record(m["grp"], "membership-accepted", membership=edge, authority=m["inviter_edge"])
        return edge

    def offer_handover(self, grp, recipient):
        # The recipient is an existing, permanent direct membership ID.
        giver = self.access(grp, "admin")
        target = self.one("SELECT * FROM memberships WHERE id=? AND grp=?", recipient, grp)
        require(target["person"] != self.actor and self.live(recipient))
        require(target["parent"] is None and target["ends"] is None)
        sender = self.one("SELECT role, ends, parent FROM memberships WHERE id=?", giver)
        require(sender["ends"] is None and sender["parent"] is None)
        require(target["role"] == "member" or
                sender["role"] == "founder" and target["role"] in ("admin", "reviewer"))
        self.db.execute("UPDATE handovers SET state='cancelled' WHERE giver=? AND state='offered'", (giver,))
        key = ident()
        self.db.execute("INSERT INTO handovers VALUES(?,?,?,?,'offered')",
                        (key, giver, recipient, sender["role"]))
        self.record(grp, "handover-offered", handover=key, giver=giver, recipient=recipient, role=sender["role"])
        return key

    def cancel_handover(self, handover):
        offer = self.one("SELECT * FROM handovers WHERE id=? AND state='offered'", handover)
        giver = self.one("SELECT grp FROM memberships WHERE id=? AND person=?", offer["giver"], self.actor)
        require(self.live(offer["giver"]))
        self.db.execute("UPDATE handovers SET state='cancelled' WHERE id=?", (handover,))
        self.record(giver["grp"], "handover-cancelled", handover=handover)

    def accept_handover(self, handover):
        offer = self.one("SELECT * FROM handovers WHERE id=?", handover)
        target = self.one("SELECT * FROM memberships WHERE id=? AND person=?", offer["recipient"], self.actor)
        require(self.live(target["id"]))
        if offer["state"] == "accepted":
            return {"status": "accepted", "group": target["grp"]}
        require(offer["state"] == "offered" and self.live(offer["giver"]))
        self.one("SELECT id FROM memberships WHERE id=? AND role=?", offer["giver"], offer["role"])
        require(target["role"] == "member" or
                offer["role"] == "founder" and target["role"] in ("admin", "reviewer"))
        self.db.execute("UPDATE memberships SET role=? WHERE id=?", (offer["role"], target["id"]))
        self.db.execute("UPDATE memberships SET role='member' WHERE id=?", (offer["giver"],))
        # Offers issued under the relinquished office cannot be accepted later.
        self.db.execute("UPDATE memberships SET state='revoked' WHERE inviter_edge=? AND state='invited'",
                        (offer["giver"],))
        self.db.execute("UPDATE links SET state='revoked' WHERE offered_by=? AND state='offered'",
                        (offer["giver"],))
        self.db.execute("UPDATE handovers SET state='cancelled' WHERE giver=? AND state='offered'", (target["id"],))
        self.db.execute("UPDATE handovers SET state='accepted' WHERE id=?", (handover,))
        self.record(target["grp"], "handover-accepted", handover=handover, giver=offer["giver"], recipient=target["id"])
        return {"status": "accepted", "group": target["grp"]}

    def archive_group(self, grp):
        previous = self.db.execute("SELECT archived_by FROM archives WHERE grp=?", (grp,)).fetchone()
        if previous:
            require(previous[0] == self.actor)
        else:
            authority = self.access(grp, "admin")
            self.db.execute("INSERT INTO archives VALUES(?,?,?)", (grp, self.actor, self.now))
            self.db.execute("UPDATE memberships SET state='revoked' WHERE grp=?", (grp,))
            self.db.execute("UPDATE links SET state='revoked' WHERE source=? OR target=?", (grp, grp))
            self.record(grp, "group-archived", authority=authority)
        return {"status": "archived", "group": grp}

    def remove(self, grp, person):
        authority = self.access(grp, "admin" if person != self.actor else None)
        # A permanent direct administrator must remain after removal.
        remaining = self.db.execute("""SELECT id FROM memberships WHERE grp=? AND person<>?
            AND role IN ('founder','admin') AND ends IS NULL AND parent IS NULL""", (grp, person))
        require(any(self.live(r[0]) for r in remaining), "handover required")
        edges = [row[0] for row in self.db.execute("""SELECT id FROM memberships
            WHERE grp=? AND person=? AND state<>'revoked' ORDER BY id""", (grp, person))]
        if edges:
            self.db.execute("UPDATE memberships SET state='revoked' WHERE grp=? AND person=?", (grp, person))
            self.record(grp, "memberships-revoked", person=person, memberships=edges, authority=authority)
        self.clear_profile(grp, person)

    def offer_link(self, source, target):
        issuer = self.access(source, "admin")
        require(source != target)
        self.one("""SELECT groups.id FROM groups JOIN group_profiles p ON p.grp=groups.id
            WHERE groups.id=? AND p.structure_kind='joint' AND (ends IS NULL OR ends>?)
            AND NOT EXISTS (SELECT 1 FROM archives WHERE grp=groups.id)""", target, self.now)
        key = ident()
        self.db.execute("INSERT INTO links VALUES(?,?,?,?,'offered')", (key, source, target, issuer))
        self.record(source, "link-offered", link=key, target=target, authority=issuer)
        return key

    def accept_link(self, link):
        row = self.one("SELECT * FROM links WHERE id=? AND state='offered'", link)
        authority = self.access(row["target"], "admin")
        require(self.live(row["offered_by"]))
        self.db.execute("UPDATE links SET state='active' WHERE id=?", (link,))
        for grp in (row["source"], row["target"]):
            self.record(grp, "link-accepted", link=link, source=row["source"], target=row["target"], authority=authority)

    def withdraw_link(self, grp, link):
        authority = self.access(grp, "admin")
        row = self.one("SELECT * FROM links WHERE id=? AND (source=? OR target=?)", link, grp, grp)
        if row["state"] != "revoked":
            self.db.execute("UPDATE links SET state='revoked' WHERE id=?", (link,))
            for affected in (row["source"], row["target"]):
                self.record(affected, "link-withdrawn", link=link, authority=authority)

    def direct_membership(self, grp, edge):
        row = self.one("SELECT person,role FROM memberships WHERE grp=? AND id=? AND parent IS NULL", grp, edge)
        require(self.live(edge))
        return row

    def assign_workspace(self, grp, membership, restore_existing=False):
        authority = self.access(grp, "admin")
        self.one("""SELECT 1 FROM group_profiles WHERE grp=? AND organization_type='enterprise'
            AND needs_confirmation=0""", grp)
        require(type(restore_existing) is bool)
        person = self.direct_membership(grp, membership)["person"]
        current = self.db.execute("SELECT * FROM member_workspaces WHERE grp=? AND person=?",
                                  (grp, person)).fetchone()
        if current is None:
            space = "space:project:member-" + ident()
            self.db.execute("INSERT INTO member_workspaces VALUES(?,?,?,?,NULL)",
                            (grp, person, space, membership))
            self.record(grp, "workspace-assigned", space=space, membership=membership, authority=authority)
        elif current["membership"] != membership:
            require(restore_existing and not self.live(current["membership"]), "existing workspace requires reauthorization")
            self.db.execute("UPDATE member_workspaces SET membership=?,reviewer=NULL WHERE grp=? AND person=?",
                            (membership, grp, person))
            self.record(grp, "workspace-reauthorized", space=current["space"], membership=membership,
                        previous=current["membership"], authority=authority)
        return {"group": grp, "workspace": membership}

    def workspaces(self, grp, after="", limit=20):
        self.access(grp)
        require(isinstance(after, str) and len(after) <= 32 and type(limit) is int and 1 <= limit <= 100)
        rows = self.db.execute("""SELECT w.membership,w.person,w.reviewer,r.person AS reviewer_person,
            r.role AS reviewer_role FROM member_workspaces w LEFT JOIN memberships r
            ON r.id=w.reviewer AND r.grp=w.grp AND r.parent IS NULL
            WHERE w.grp=? AND w.membership>? AND (w.person=? OR r.person=?)
            ORDER BY w.membership""", (grp, after, self.actor, self.actor))
        items = []
        for row in rows:
            if not self.live(row["membership"]):
                continue
            own = row["person"] == self.actor
            if not own and (row["reviewer_role"] not in ("reviewer", "founder") or not self.live(row["reviewer"])):
                continue
            if len(items) == limit:
                return {"items": items, "next_after": items[-1]["workspace"]}
            items.append({"workspace": row["membership"], "person": row["person"],
                          "access": "member" if own else "reviewer"})
        return {"items": items, "next_after": None}

    def set_workspace_reviewer(self, grp, workspace, reviewer=None):
        owner = self.direct_membership(grp, workspace)
        require(owner["person"] == self.actor)
        row = self.one("SELECT reviewer,space FROM member_workspaces WHERE grp=? AND membership=?", grp, workspace)
        if reviewer is not None:
            other = self.direct_membership(grp, reviewer)
            require(other["role"] in ("reviewer", "founder") and other["person"] != self.actor)
        if row["reviewer"] != reviewer:
            self.db.execute("UPDATE member_workspaces SET reviewer=? WHERE grp=? AND membership=?",
                            (reviewer, grp, workspace))
            self.record(grp, "workspace-reviewer-changed", space=row["space"], membership=workspace,
                        previous=row["reviewer"], reviewer=reviewer)
        return {"workspace": workspace, "reviewer": reviewer}

    def workspace_handoff_policy(self, grp):
        self.one("""SELECT 1 FROM group_profiles WHERE grp=? AND organization_type='enterprise'
            AND needs_confirmation=0""", grp)
        rows = self.db.execute("""SELECT id,state,inviter_edge,ends FROM memberships WHERE person=? AND grp=?
            AND parent IS NULL AND state IN ('active','invited')""", (self.actor, grp))
        for row in rows:
            if self.live(row["id"]) or (row["state"] == "invited" and self.live(row["inviter_edge"])
                                       and (row["ends"] is None or self.now < row["ends"])):
                return {"version": HANDOFF_POLICY, "mode": "member-selected",
                        "source": "current-approved-M1-M2", "max_records": 100,
                        "recipient": "named-direct-membership", "access": "read-exact-revision",
                        "requires": ["source-selection", "independent-admin-confirmation", "recipient-acceptance"],
                        "expiry_required": True, "accepted_survives_source_departure": True,
                        "survives_recipient_departure": False}
        raise ValueError("permission denied")

    def offer_workspace_handoff(self, grp, workspace, recipient, records, ends, request_id, policy_version):
        require(policy_version == HANDOFF_POLICY, "unknown handoff policy")
        require(isinstance(request_id, str) and 1 <= len(request_id) <= 100 and request_id.strip() == request_id)
        require(isinstance(records, list) and 1 <= len(records) <= 100)
        refs = {}
        for item in records:
            require(isinstance(item, dict) and set(item) == {"memory_id", "revision"})
            key, rev = item["memory_id"], item["revision"]
            require(isinstance(key, str) and 0 < len(key) <= 200 and key not in refs)
            require(type(rev) is int and rev > 0)
            refs[key] = rev
        encoded = json.dumps(refs, sort_keys=True, separators=(",", ":"))
        require(type(ends) is int and 0 < ends < 2**63)
        require(isinstance(workspace, str))
        svc, token, space, _ = self.core(grp, workspace=workspace)
        old = self.db.execute("SELECT * FROM workspace_handoffs WHERE grp=? AND source=? AND request_id=?",
                              (grp, workspace, request_id)).fetchone()
        if old:
            require((old["recipient"], old["refs"], old["ends"]) == (recipient, encoded, ends), "request conflict")
            return old["id"]
        self.deadline(ends)
        require(self.direct_membership(grp, recipient)["person"] != self.actor)
        session = svc.session(token)
        scope = session["scopes"][0]
        for key, rev in refs.items():
            memory = svc.memory_for_update(token, space, key, rev)
            self.check_handoff_memory(svc, memory, scope)
        self.now = int(self.graph.clock().timestamp())
        self.deadline(ends)
        self.direct_membership(grp, workspace)
        self.direct_membership(grp, recipient)
        binding = json.dumps({"avatar": session["avatar_id"], "scope": scope}, sort_keys=True)
        handoff = ident()
        self.db.execute("""INSERT INTO workspace_handoffs(id,grp,space,source,recipient,request_id,refs,binding,policy_version,ends,state)
            VALUES(?,?,?,?,?,?,?,?,?,?,'offered')""",
            (handoff, grp, space, workspace, recipient, request_id, encoded, binding, policy_version, ends))
        self.record(grp, "workspace-handoff-offered", handoff=handoff, source=workspace, recipient=recipient,
                    manifest_sha256=hashlib.sha256(encoded.encode()).hexdigest(), policy_version=policy_version, ends=ends)
        return handoff

    def handoff_status(self, row):
        if row["state"] == "revoked":
            return "revoked"
        if row["policy_version"] != HANDOFF_POLICY:
            return "policy-unavailable"
        if self.now >= row["ends"]:
            return "expired"
        if not self.live(row["recipient"]):
            return "recipient-inactive"
        if row["state"] != "accepted" and not self.live(row["source"]):
            return "source-inactive"
        if row["state"] == "confirmed":
            authority = self.one("SELECT role FROM memberships WHERE id=? AND grp=?", row["authority"], row["grp"])
            if authority["role"] not in ("founder", "admin") or not self.live(row["authority"]):
                return "confirmation-inactive"
        return row["state"]

    def confirm_workspace_handoff(self, grp, handoff):
        authority = self.access(grp, "admin")
        row = self.one("SELECT * FROM workspace_handoffs WHERE id=? AND grp=?", handoff, grp)
        require(self.direct_membership(grp, row["source"])["person"] != self.actor)
        status = self.handoff_status(row)
        require(status in ("offered", "confirmed", "confirmation-inactive"))
        if status != "confirmed":
            self.handoff_records(row)
            self.now = int(self.graph.clock().timestamp())
            require(self.live(authority) and self.handoff_status(row) in ("offered", "confirmation-inactive"))
            self.db.execute("UPDATE workspace_handoffs SET state='confirmed',authority=? WHERE id=?", (authority, handoff))
            self.record(grp, "workspace-handoff-confirmed", handoff=handoff, authority=authority)
        return handoff

    def accept_workspace_handoff(self, grp, handoff):
        row = self.one("SELECT * FROM workspace_handoffs WHERE id=? AND grp=?", handoff, grp)
        require(self.direct_membership(grp, row["recipient"])["person"] == self.actor)
        require(self.handoff_status(row) in ("confirmed", "accepted"))
        if row["state"] == "confirmed":
            self.handoff_records(row)
            self.now = int(self.graph.clock().timestamp())
            require(self.handoff_status(row) == "confirmed")
            self.db.execute("UPDATE workspace_handoffs SET state='accepted' WHERE id=?", (handoff,))
            self.record(grp, "workspace-handoff-accepted", handoff=handoff, recipient=row["recipient"])
        return handoff

    def revoke_workspace_handoff(self, grp, handoff):
        row = self.one("SELECT * FROM workspace_handoffs WHERE id=? AND grp=?", handoff, grp)
        for edge in (row["source"], row["recipient"]):
            membership = self.one("SELECT person FROM memberships WHERE id=? AND grp=?", edge, grp)
            if membership["person"] == self.actor and self.live(edge):
                authority = edge
                break
        else:
            authority = self.access(grp, "admin")
        if row["state"] != "revoked":
            self.db.execute("UPDATE workspace_handoffs SET state='revoked' WHERE id=?", (handoff,))
            self.record(grp, "workspace-handoff-revoked", handoff=handoff, authority=authority)
        return handoff

    def workspace_handoffs(self, grp, after="", limit=20):
        self.access(grp)
        require(isinstance(after, str) and len(after) <= 32 and type(limit) is int and 1 <= limit <= 100)
        admins = self.db.execute("""SELECT id FROM memberships WHERE grp=? AND person=?
            AND role IN ('admin','founder') AND state='active'""", (grp, self.actor))
        admin = any(self.live(r[0]) for r in admins)
        rows = self.db.execute("""SELECT h.*,s.person AS sender,r.person AS receiver FROM workspace_handoffs h
            JOIN memberships s ON s.id=h.source JOIN memberships r ON r.id=h.recipient
            WHERE h.grp=? AND h.id>? AND (? OR s.person=? OR r.person=?) ORDER BY h.id""",
            (grp, after, admin, self.actor, self.actor))
        items = []
        for row in rows:
            if not (admin or row["sender"] == self.actor and self.live(row["source"])
                    or row["receiver"] == self.actor and self.live(row["recipient"])):
                continue
            if len(items) == limit:
                return {"items": items, "next_after": items[-1]["id"]}
            items.append({"id": row["id"], "workspace": row["source"], "recipient": row["recipient"],
                          "policy_version": row["policy_version"], "state": row["state"], "status": self.handoff_status(row),
                          "ends": row["ends"], "records": [
                              {"memory_id": k, "revision": v} for k, v in json.loads(row["refs"]).items()]})
        return {"items": items, "next_after": None}

    def workspace_departure_preview(self, grp, person, after="", limit=20):
        self.access(grp, None if person == self.actor else "admin")
        require(self.member_active(grp, person))
        require(isinstance(after, str) and len(after) <= 32 and type(limit) is int and 1 <= limit <= 100)
        rows = self.db.execute("""SELECT h.*, s.person AS sender, r.person AS receiver, a.person AS confirmer
            FROM workspace_handoffs h JOIN memberships s ON s.id=h.source JOIN memberships r ON r.id=h.recipient
            LEFT JOIN memberships a ON a.id=h.authority
            WHERE h.grp=? AND h.id>? AND h.state<>'revoked' AND h.ends>?
              AND (s.person=? OR r.person=? OR (a.person=? AND h.state='confirmed')) ORDER BY h.id""",
            (grp, after, self.now, person, person, person))
        items = []
        for row in rows:
            status = self.handoff_status(row)
            if status not in ("offered", "confirmed", "accepted", "confirmation-inactive"):
                continue
            if row["receiver"] == person:
                effect = "recipient-access-ends" if status == "accepted" else "cannot-activate"
            elif row["sender"] == person and self.live(row["source"]):
                effect = "recipient-access-continues" if status == "accepted" else "cannot-activate"
            elif row["confirmer"] == person and status == "confirmed":
                effect = "new-admin-confirmation-required"
            else:
                continue
            if len(items) == limit:
                return {"items": items, "next_after": items[-1]["id"], "as_of": self.now}
            items.append({"id": row["id"], "status": status, "effect": effect, "ends": row["ends"]})
        return {"items": items, "next_after": None, "as_of": self.now}

    @staticmethod
    def check_handoff_memory(svc, memory, scope):
        require(memory["scope"] == scope and memory["level"] in ("M1", "M2")
                and svc.current_memory(memory), "record unavailable")

    def read_workspace_handoff(self, grp, handoff, memory_id):
        row = self.one("SELECT * FROM workspace_handoffs WHERE grp=? AND id=? AND state='accepted'", grp, handoff)
        require(self.direct_membership(grp, row["recipient"])["person"] == self.actor and self.handoff_status(row) == "accepted")
        require(isinstance(memory_id, str))
        result = self.handoff_records(row, memory_id)
        self.now = int(self.graph.clock().timestamp())
        require(self.handoff_status(row) == "accepted")
        return result

    def handoff_records(self, row, selected=None):
        refs = json.loads(row["refs"])
        if selected is not None:
            require(selected in refs)
            refs = {selected: refs[selected]}
        svc = Service(self.graph.root / row["grp"], clock=self.graph.clock, enable_semantic=False)
        binding = json.loads(row["binding"])
        scope = binding["scope"]
        # The handoff itself is the record-level grant. Never mint a
        # workspace-wide Core bearer. Verify scope and contents in one read-only
        # snapshot; confirming a manifest returns no contents to its approver.
        with svc.tx(read_only=True) as c:
            avatar = svc.meta(c, "avatar")
            require(avatar == binding["avatar"] and svc.meta(c, "owner") == scope["owner_ref"])
            for key, revision in refs.items():
                record = c.execute("""SELECT m.body FROM memories m
                    JOIN spaces s ON s.avatar=m.avatar AND s.id=m.space
                    WHERE m.avatar=? AND m.space=? AND m.id=? AND m.revision=?
                    AND s.policy=? AND s.revision=? AND NOT EXISTS (
                        SELECT 1 FROM tombstones t WHERE t.avatar=m.avatar AND t.id=m.id)""",
                    (avatar, row["space"], key, revision,
                     scope["policy_ref"]["id"], scope["policy_ref"]["version"])).fetchone()
                require(record, "record unavailable")
                memory = json.loads(record["body"])
                require(memory["memory_id"] == key and memory["revision"] == revision)
                self.check_handoff_memory(svc, memory, scope)
                if selected is not None:
                    return {"memory_id": key, "revision": revision, "content": memory["content"]}

    def core(self, grp, role=None, workspace=None):
        privilege = "owner" if role == "reviewer" else "adapter"
        if workspace is None:
            edge = self.access(grp, role)
            space, purpose = SPACE, "group-memory"
            table, lookup = "grants", ("grp", "actor")
            scope_key = grp
        else:
            owner = self.direct_membership(grp, workspace)
            row = self.one("SELECT * FROM member_workspaces WHERE grp=? AND membership=?", grp, workspace)
            if role == "reviewer":
                edge = row["reviewer"]
                reviewer = self.direct_membership(grp, edge)
                require(reviewer["person"] == self.actor and reviewer["role"] in ("reviewer", "founder"))
            else:
                require(owner["person"] == self.actor)
                edge = workspace
            space, purpose = row["space"], "member-workspace"
            table, lookup = "workspace_grants", ("space", "membership")
            scope_key = space

        svc = Service(self.graph.root / grp, clock=self.graph.clock, enable_semantic=False)
        # Both cache layouts are fixed above. No identifier comes from a request.
        grant = self.db.execute(f"SELECT token,expires FROM {table} WHERE {lookup[0]}=? AND {lookup[1]}=? AND privilege=?",
                                (scope_key, edge, privilege)).fetchone()
        if grant and datetime.fromisoformat(grant["expires"].replace("Z", "+00:00")) > self.graph.clock():
            return svc, grant["token"], space, purpose
        if workspace is not None:
            # The mapping is committed by assign_workspace before the first Core operation.
            svc.create_project_space(space.removeprefix("space:project:"))
        grant = svc.issue_grant([space], purpose, edge, privilege, 30)
        self.db.execute(f"INSERT OR REPLACE INTO {table} VALUES(?,?,?,?,?)",
                        (scope_key, edge, privilege, grant["token"], grant["expires_at"]))
        return svc, grant["token"], space, purpose

    def propose(self, grp, text, workspace=None):
        svc, token, space, _ = self.core(grp, workspace=workspace)
        return svc.propose(token, proposal(svc.session(token), space, text))["delta_id"]

    def pending(self, grp, after=None, limit=20, workspace=None):
        svc, token, space, _ = self.core(grp, "reviewer", workspace)
        return svc.pending_proposals(token, space=space, after=after, limit=limit)

    def review(self, grp, delta, workspace=None):
        svc, token, _, _ = self.core(grp, "reviewer", workspace)
        return svc.review(token, delta, changes=True)

    def decide(self, grp, delta, approve, workspace=None):
        require(type(approve) is bool)
        svc, token, _, _ = self.core(grp, "reviewer", workspace)
        info = svc.review(token, delta)
        if info["candidate"]:
            author = info["candidate"]["delta"]["runtime_id"]
            require(self.one("SELECT person FROM memberships WHERE id=? AND grp=?", author, grp)[0] != self.actor)
            if approve:
                require(self.live(author) and (workspace is None or author == workspace))
        return svc.decide(token, delta, approve)

    def search(self, grp, query, workspace=None):
        svc, token, space, purpose = self.core(grp, workspace=workspace)
        return {"group": grp, "items": svc.search(token, {"purpose": purpose,
                "space_refs": [space], "query": query})["items"]}
