"""Owner-confirmed local graph metadata. The main Core transaction serializes endpoint changes."""
from contextlib import closing
import json
import os
import re
import sqlite3
import stat

from .contracts import digest, require
from .service import encode, save_private


DIRECTED_LEVELS = {'contains': ('M2', 'M1'), 'applies': ('M1', 'M2'), 'derived-from': ('M1', 'M2')}


def relation_document(avatar, scope, kind, left, right):
    if kind == 'related':
        left, right = sorted((left, right), key=lambda end: end['memory_id'])
    else:
        require((left['level'], right['level']) == DIRECTED_LEVELS[kind], 'E_RELATION_LEVEL', 422)
    return {'avatar_id': avatar, 'scope': scope, 'kind': kind, 'from': left, 'to': right}


def _file(service, avatar, scope, create):
    path = service.directory / ('relations-' + digest([avatar, scope]) + '.sqlite3')
    if create:
        try:
            save_private(path, b'')
        except FileExistsError:
            pass
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and (os.name == 'nt' or
            (info.st_uid == os.geteuid() and not info.st_mode & 0o077)), 'E_RELATION_FILE')
    return path


def confirm(service, token, space, kind, from_id, from_revision, to_id, to_revision, expected, *, replaces=None):
    require(replaces is None or (isinstance(replaces, str) and re.fullmatch(r"[0-9a-f]{64}", replaces) and replaces != expected))
    with service.tx() as core:
        owner = service._grant(core, token)
        service._allow(owner, [space], 'admin', owner=True)
        preview = service._relation_preview(core, token, space, kind, from_id, from_revision, to_id, to_revision)
        require(preview['preview_sha256'] == expected, 'E_VERSION_CONFLICT', 409)
        edge = preview['relation']
        path = _file(service, owner['avatar'], edge['scope'], replaces is None)
        require(path is not None, 'E_NOT_FOUND', 404)
        with closing(sqlite3.connect(path)) as graph, graph:
            graph.execute('CREATE TABLE IF NOT EXISTS edges(id TEXT PRIMARY KEY, src TEXT, dst TEXT, body TEXT NOT NULL)')
            graph.execute('CREATE INDEX IF NOT EXISTS edges_src ON edges(src,id)')
            graph.execute('CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst,id)')
            if replaces is not None:
                row = graph.execute('SELECT body FROM edges WHERE id=?', (replaces,)).fetchone()
                require(row is not None, 'E_NOT_FOUND', 404)
                prior = json.loads(row[0])
                require(digest(prior) == replaces, 'E_INTEGRITY', 500)
                require(all(prior[field] == edge[field] for field in ('avatar_id', 'scope', 'kind'))
                        and all(prior[side]['memory_id'] == edge[side]['memory_id']
                                for side in ('from', 'to')), 'E_RELATION_MISMATCH', 409)
                graph.execute('DELETE FROM edges WHERE id=?', (replaces,))
                if graph.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='shares'").fetchone():
                    graph.execute('DELETE FROM shares WHERE edge_id=?', (replaces,))
            inserted = graph.execute('INSERT INTO edges VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING',
                                     (expected, edge['from']['memory_id'], edge['to']['memory_id'], encode(edge)))
            if replaces is not None:
                return {'status': 'confirmed', 'relation_id': expected, 'replaced_relation_id': replaces}
            return {'status': 'confirmed', 'relation_id': expected, 'idempotent': inserted.rowcount == 0}


def withdraw(service, token, space, relation_id):
    """Remove this exact confirmed edge and its shares in the same graph transaction."""
    require(isinstance(relation_id, str) and re.fullmatch('[0-9a-f]{64}', relation_id))
    with service.tx() as core:
        owner = service._grant(core, token)
        service._allow(owner, [space], 'admin', owner=True)
        scope = service._scope(core, owner, space)
        path = _file(service, owner['avatar'], scope, False)
        changed = False
        if path:
            with closing(sqlite3.connect(path)) as graph, graph:
                if graph.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='edges'").fetchone():
                    deleted = graph.execute('DELETE FROM edges WHERE id=?', (relation_id,))
                    changed = bool(deleted.rowcount)
                    if graph.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='shares'").fetchone():
                        graph.execute('DELETE FROM shares WHERE edge_id=?', (relation_id,))
        return {'status': 'withdrawn', 'relation_id': relation_id, 'changed': changed}


def set_sharing(service, token, space, relation_id, grant_id, *, share):
    require(isinstance(relation_id, str) and re.fullmatch('[0-9a-f]{64}', relation_id))
    require(isinstance(grant_id, str) and 0 < len(grant_id) <= 200)
    with service.tx() as core:
        owner = service._grant(core, token)
        service._allow(owner, [space], 'admin', owner=True)
        scope = service._scope(core, owner, space)
        path = _file(service, owner['avatar'], scope, False)
        require(path is not None, 'E_NOT_FOUND', 404)
        with closing(sqlite3.connect(path)) as graph, graph:
            row = graph.execute('SELECT body FROM edges WHERE id=?', (relation_id,)).fetchone()
            require(row is not None, 'E_NOT_FOUND', 404)
            if share:
                target = service._grant(core, ident=grant_id)
                require(target['role'] == 'adapter' and target['avatar'] == owner['avatar']
                        and service._scope(core, target, space) == scope, 'E_DENIED', 403)
                service._allow(target, [space], 'read')
                edge = json.loads(row[0])
                require(digest(edge) == relation_id, 'E_INTEGRITY', 500)
                start, end = edge['from'], edge['to']
                preview = service._relation_preview(core, token, space, edge['kind'], start['memory_id'],
                                                    start['revision'], end['memory_id'], end['revision'])
                require(preview['preview_sha256'] == relation_id, 'E_VERSION_CONFLICT', 409)
            graph.execute('CREATE TABLE IF NOT EXISTS shares(edge_id TEXT, grant_id TEXT, PRIMARY KEY(edge_id, grant_id))')
            if share:
                change = graph.execute('INSERT OR IGNORE INTO shares VALUES(?,?)', (relation_id, grant_id))
            else:
                change = graph.execute('DELETE FROM shares WHERE edge_id=? AND grant_id=?', (relation_id, grant_id))
            return {'relation_id': relation_id, 'grant_id': grant_id, 'shared': share, 'changed': bool(change.rowcount)}


def list_shares(service, token, space, relation_id, after='', limit=20):
    """Inspect grant assignments even after a grant expires or the reviewed endpoints change."""
    require(isinstance(relation_id, str) and re.fullmatch('[0-9a-f]{64}', relation_id))
    require(isinstance(after, str) and len(after) <= 200 and type(limit) is int and 1 <= limit <= 100)
    with service.tx(read_only=True) as core:
        owner = service._grant(core, token)
        service._allow(owner, [space], 'admin', owner=True)
        scope = service._scope(core, owner, space)
        path = _file(service, owner['avatar'], scope, False)
        require(path is not None, 'E_NOT_FOUND', 404)
        shares = []
        with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as graph:
            graph.execute('BEGIN')
            tables = {row[0] for row in graph.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            require('edges' in tables and graph.execute('SELECT 1 FROM edges WHERE id=?', (relation_id,)).fetchone(),
                    'E_NOT_FOUND', 404)
            if 'shares' in tables:
                now = service.now()
                for (grant_id,) in graph.execute('SELECT grant_id FROM shares WHERE edge_id=? AND grant_id>? '
                                                'ORDER BY grant_id LIMIT ?', (relation_id, after, limit + 1)):
                    grant = core.execute('SELECT id,role,scopes,issued,expires,revoked FROM grants WHERE avatar=? AND id=?',
                                         (owner['avatar'], grant_id)).fetchone()
                    status = service._grant_summary(grant, now)['status'] if grant else 'unknown'
                    shares.append({'grant_id': grant_id, 'grant_status': status})
        return {'relation_id': relation_id, 'shares': shares[:limit],
                'next_after': shares[limit - 1]['grant_id'] if len(shares) > limit else None}


def neighbors(service, token, space, memory_id, after='', limit=20, *, purpose=None, revised_only=False, include_excerpt=False):
    require(type(include_excerpt) is bool and (not include_excerpt or purpose is not None))
    require(type(revised_only) is bool and (not revised_only or purpose is None))
    require(purpose is None or (isinstance(purpose, str) and 0 < len(purpose) <= 200))
    require((revised_only and memory_id is None) or (isinstance(memory_id, str) and 0 < len(memory_id) <= 200))
    require(type(limit) is int and 1 <= limit <= 100)
    require(isinstance(after, str) and (not after or re.fullmatch('[0-9a-f]{64}', after)))
    with service.tx(read_only=True) as core:
        grant = service._grant(core, token)
        service._allow(grant, [space], 'read', purpose, owner=purpose is None)
        scope = service._scope(core, grant, space)
        now = service.now()
        def current(mid):
            row = core.execute('SELECT body FROM memories WHERE avatar=? AND space=? AND id=?',
                               (grant['avatar'], space, mid)).fetchone()
            if row:
                record = json.loads(row[0])
                if (record['scope'] == scope and record['level'] in ('M1', 'M2')
                        and service._memory_validity(record, now) == 'current'):
                    return record
            return None
        anchor = None
        if memory_id is not None:
            anchor = current(memory_id)
            require(anchor is not None, 'E_NOT_FOUND', 404)
        edges = []
        path = _file(service, grant['avatar'], scope, False)
        if path:
            with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as graph:
                # A newly created file can be visible before the first commit.
                if graph.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='edges'").fetchone():
                    query = 'SELECT id,src,dst,body FROM edges WHERE id>?'
                    params = [after]
                    if memory_id is not None:
                        query += ' AND (src=? OR dst=?)'
                        params.extend((memory_id, memory_id))
                    if purpose is not None:
                        if not graph.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='shares'").fetchone():
                            return {'relations': [], 'next_after': None}
                        query += ' AND EXISTS(SELECT 1 FROM shares WHERE edge_id=edges.id AND grant_id=?)'
                        params.append(grant['id'])
                    for key, src, dst, body in graph.execute(query + ' ORDER BY id', params):
                        edge = json.loads(body)
                        require(digest(edge) == key and edge['scope'] == scope and edge['avatar_id'] == grant['avatar']
                                and src == edge['from']['memory_id'] and dst == edge['to']['memory_id'], 'E_INTEGRITY', 500)
                        start = anchor if src == memory_id else current(src)
                        end = anchor if dst == memory_id else current(dst)
                        if not start or not end:
                            continue
                        revised = (start['revision'] != edge['from']['revision']
                                   or end['revision'] != edge['to']['revision'])
                        if revised != revised_only:
                            continue
                        visible = edge if purpose is None else {field: edge[field] for field in ('kind', 'from', 'to')}
                        item = {'relation_id': key, **visible}
                        if include_excerpt:
                            other = end if src == memory_id else start
                            content = other['content']
                            item['neighbor'] = {'memory_id': other['memory_id'], 'revision': other['revision'],
                                                'excerpt': content[:400], 'truncated': len(content) > 400}
                        if revised_only:
                            item['current_endpoints'] = {
                                direction: {'revision': record['revision'], 'level': record['level']}
                                for direction, record in (('from', start), ('to', end))
                            }
                        edges.append(item)
                        if len(edges) > limit:
                            break
        return {'relations': edges[:limit], 'next_after': edges[limit - 1]['relation_id'] if len(edges) > limit else None}


def _current_endpoints(service, core, avatar, space, scope, window):
    revisions = {item['memory_id']: item['revision'] for item in window}
    slots = ','.join('?' for _ in revisions)
    rows = core.execute(f'SELECT body FROM memories WHERE avatar=? AND space=? AND id IN ({slots})',
                        (avatar, space, *revisions))
    now = service.now()
    endpoints = {}
    for (body,) in rows:
        memory = json.loads(body)
        mid = memory['memory_id']
        if (memory['scope'] == scope and memory['revision'] == revisions[mid] and memory['level'] in ('M1', 'M2')
                and service._memory_validity(memory, now) == 'current'):
            endpoints[mid] = {key: memory[key] for key in ('memory_id', 'level', 'revision')}
    return endpoints


def _pair_documents(avatar, scope, anchor, candidate):
    yield relation_document(avatar, scope, 'related', anchor, candidate)
    for left, right in ((anchor, candidate), (candidate, anchor)):
        levels = (left['level'], right['level'])
        for kind, required_levels in DIRECTED_LEVELS.items():
            if levels == required_levels:
                yield relation_document(avatar, scope, kind, left, right)


def rerank_one_hop(service, token, space, purpose, ranked, *, anchor_ids=None, protected_ids=()):
    """Promote at most one existing text hit by one place, using separately matched direct neighbors.

    Read only the first 20 candidates. The strongest original text hit anchors by default.
    Callers can instead nominate any of the first three hits. Runtime grants must receive
    an explicit share for each supporting edge. Edges are probed by current-version digest,
    so even a high-degree anchor never causes an unbounded neighborhood scan.
    """
    require(isinstance(purpose, str) and bool(purpose))
    window = ranked[:20]
    with service.tx(read_only=True) as core:
        grant = service._grant(core, token)
        service._allow(grant, [space], 'read', purpose)
        scope = service._scope(core, grant, space)
        if len(window) < 2:
            return ranked, {}
        anchors = [item['memory_id'] for item in window[:3] if anchor_ids is None or item['memory_id'] in anchor_ids]
        if anchor_ids is None:
            anchors = anchors[:1]
        path = _file(service, grant['avatar'], scope, False)
        if not anchors or path is None:
            return ranked, {}
        endpoints = _current_endpoints(service, core, grant['avatar'], space, scope, window)
        pairs = {}
        for rank, anchor in enumerate(anchors):
            if anchor not in endpoints:
                continue
            for mid, candidate in endpoints.items():
                if mid in anchors:
                    continue
                for doc in _pair_documents(grant['avatar'], scope, endpoints[anchor], candidate):
                    pairs[digest(doc)] = (mid, rank, doc)
        if not pairs:
            return ranked, {}
        with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)) as graph:
            graph.execute('BEGIN')
            tables = {row[0] for row in graph.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {'edges', 'shares'} <= tables:
                return ranked, {}
            slots = ','.join('?' for _ in pairs)
            rows = graph.execute(f'''SELECT e.id,e.src,e.dst,e.body FROM edges e
                                  WHERE e.id IN ({slots}) AND EXISTS
                                  (SELECT 1 FROM shares WHERE edge_id=e.id AND grant_id=?)''',
                                 (*pairs, grant['id']))
            supported = {}
            for key, src, dst, body in rows:
                mid, rank, doc = pairs[key]
                require(json.loads(body) == doc and src == doc['from']['memory_id'] and dst == doc['to']['memory_id'],
                        'E_INTEGRITY', 500)
                supported[mid] = min(rank, supported.get(mid, rank))
    for position, item in enumerate(window[1:], 1):
        mid = item['memory_id']
        previous = window[position - 1]['memory_id']
        if mid in supported and previous not in anchors and previous not in protected_ids and previous not in supported:
            result = list(ranked)
            result[position - 1], result[position] = result[position], result[position - 1]
            return result, {mid: anchors[supported[mid]]}
    return ranked, {}
