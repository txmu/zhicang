"""Swarmholler integration: local offline SQLite FTS5 catalog search engine."""
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

lock = threading.Lock()
DANGER_LABELS = ('dead', 'critical', 'endangered', 'healthy')


def index_path(data_dir):
    return Path(data_dir) / 'swarmholler.sqlite'


def _connect(path):
    conn = sqlite3.connect(str(path), timeout=5)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=NORMAL')
    return conn


def _ensure_schema(conn):
    conn.execute(
        'CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)'
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS items (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            source TEXT NOT NULL,
            size_gb REAL NOT NULL,
            seeders INTEGER NOT NULL,
            prev_seeders INTEGER,
            level INTEGER NOT NULL,
            is_metadata INTEGER NOT NULL
        )'''
    )
    conn.execute(
        '''CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
            name, source, content='items', content_rowid='id', tokenize='unicode61'
        )'''
    )


def _snapshot_fingerprint(snapshot):
    stats = snapshot.get('stats', {})
    raw = json.dumps(
        {
            'scrape_time': stats.get('scrape_time', ''),
            'total': stats.get('total', 0),
            'len': len(snapshot.get('rows', [])),
        },
        sort_keys=True,
        separators=(',', ':'),
    ).encode()
    return hashlib.sha256(raw).hexdigest()


def ensure_index(data_dir, snapshot):
    """Build or incrementally refresh the local FTS5 index when snapshot changes."""
    path = index_path(data_dir)
    fp = _snapshot_fingerprint(snapshot)
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(_connect(path)) as conn:
            _ensure_schema(conn)
            cur = conn.execute("SELECT value FROM meta WHERE key='fingerprint'").fetchone()
            if cur and cur[0] == fp:
                return fp, False
            rows = snapshot.get('rows', [])
            conn.execute('DELETE FROM items')
            conn.executemany(
                'INSERT INTO items (id, name, source, size_gb, seeders, prev_seeders, level, is_metadata) VALUES (?,?,?,?,?,?,?,?)',
                [
                    (
                        i + 1,
                        str(r[0]),
                        str(r[1]),
                        float(r[2]),
                        int(r[3]),
                        None if r[4] is None else int(r[4]),
                        int(r[5]),
                        int(r[6]),
                    )
                    for i, r in enumerate(rows)
                ],
            )
            conn.execute("INSERT INTO items_fts(items_fts) VALUES('rebuild')")
            stats_time = str(snapshot.get('stats', {}).get('scrape_time', ''))
            now = str(int(time.time()))
            conn.executemany(
                'INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)',
                [
                    ('fingerprint', fp),
                    ('scrape_time', stats_time),
                    ('count', str(len(rows))),
                    ('indexed_at', now),
                ],
            )
            conn.commit()
    return fp, True


def _companion_status(data_dir=None):
    url = os.getenv('ZC_SWARMHOLLER_URL', '').strip()
    if not url:
        return {'configured': False, 'online': False}
    try:
        host = (urlsplit(url).hostname or '').lower()
        target = url.rstrip('/') + '/health'
        if host in ('127.0.0.1', 'localhost', '::1'):
            req = Request(target, headers={'User-Agent': 'Ziokt-Library/1.3'})
            with build_opener(ProxyHandler({})).open(req, timeout=2) as r:
                return {'configured': True, 'online': r.status == 200, 'url': url}
        import privacy
        raw = privacy.fetch_url(target, data_dir=data_dir, timeout=4)
        return {'configured': True, 'online': bool(raw is not None), 'url': url}
    except Exception:
        return {'configured': True, 'online': False, 'url': url}


def status(data_dir, snapshot=None):
    path = index_path(data_dir)
    info = {
        'engine': 'swarmholler-fts5',
        'indexed': False,
        'count': 0,
        'scrape_time': '',
        'indexed_at': 0,
        'size_bytes': 0,
        'companion': _companion_status(data_dir),
    }
    if snapshot is not None:
        try:
            ensure_index(data_dir, snapshot)
        except Exception:
            pass
    if path.exists():
        info['size_bytes'] = path.stat().st_size
        try:
            with closing(_connect(path)) as conn:
                _ensure_schema(conn)
                meta = dict(conn.execute('SELECT key, value FROM meta').fetchall())
            info['indexed'] = 'fingerprint' in meta
            info['count'] = int(meta.get('count', 0))
            info['scrape_time'] = meta.get('scrape_time', '')
            info['indexed_at'] = int(meta.get('indexed_at', 0))
        except Exception:
            pass
    return info


def _fts_query(raw):
    tokens = re.findall(r'[\w\u4e00-\u9fff]+', raw or '')
    if not tokens:
        return ''
    return ' AND '.join('"' + t.replace('"', '') + '"*' for t in tokens[:12])


def search(data_dir, snapshot, query='', source='', level=None, is_metadata=None,
           min_gb=None, max_gb=None, sort='relevance', limit=50, offset=0):
    """Run fast local FTS5 search with numeric range filters, sorting, and CJK fallback."""
    t0 = time.monotonic()
    ensure_index(data_dir, snapshot)
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    q = (query or '').strip()
    where = []
    params = []
    if source:
        where.append('i.source = ?')
        params.append(str(source))
    if level is not None and level != '':
        lv = int(level)
        if not 0 <= lv <= 3:
            raise ValueError('invalid level')
        where.append('i.level = ?')
        params.append(lv)
    if is_metadata is not None and is_metadata != '':
        where.append('i.is_metadata = ?')
        params.append(1 if str(is_metadata) in ('1', 'true', 'True') else 0)
    if min_gb is not None and min_gb != '':
        where.append('i.size_gb >= ?')
        params.append(float(min_gb))
    if max_gb is not None and max_gb != '':
        where.append('i.size_gb <= ?')
        params.append(float(max_gb))

    order_map = {
        'seeders_asc': 'i.seeders ASC, i.size_gb ASC',
        'seeders_desc': 'i.seeders DESC, i.size_gb ASC',
        'size_asc': 'i.size_gb ASC, i.seeders ASC',
        'size_desc': 'i.size_gb DESC, i.seeders ASC',
    }
    plain_order = order_map.get(sort, 'i.seeders ASC, i.size_gb ASC')
    fts_order = order_map.get(sort, 'bm25(items_fts), i.seeders ASC')

    path = index_path(data_dir)
    with closing(_connect(path)) as conn:
        _ensure_schema(conn)
        rows = []
        mode = 'browse'
        if q:
            fts_q = _fts_query(q)
            if fts_q:
                clauses = ['items_fts MATCH ?'] + where
                sql = (
                    'SELECT i.name, i.source, i.size_gb, i.seeders, i.prev_seeders, i.level, i.is_metadata '
                    'FROM items_fts f JOIN items i ON i.id = f.rowid '
                    'WHERE ' + ' AND '.join(clauses) +
                    f' ORDER BY {fts_order} LIMIT ? OFFSET ?'
                )
                try:
                    rows = conn.execute(sql, [fts_q, *params, limit, offset]).fetchall()
                    mode = 'fts5'
                except sqlite3.OperationalError:
                    rows = []
            if not rows:
                like = '%' + q.replace('%', r'\%').replace('_', r'\_') + '%'
                clauses = ["(i.name LIKE ? ESCAPE '\\' OR i.source LIKE ? ESCAPE '\\')"] + where
                sql = (
                    'SELECT i.name, i.source, i.size_gb, i.seeders, i.prev_seeders, i.level, i.is_metadata '
                    'FROM items i WHERE ' + ' AND '.join(clauses) +
                    f' ORDER BY {plain_order} LIMIT ? OFFSET ?'
                )
                rows = conn.execute(sql, [like, like, *params, limit, offset]).fetchall()
                mode = 'substring'
        else:
            clause = (' WHERE ' + ' AND '.join(where)) if where else ''
            sql = (
                'SELECT i.name, i.source, i.size_gb, i.seeders, i.prev_seeders, i.level, i.is_metadata '
                'FROM items i' + clause +
                f' ORDER BY {plain_order} LIMIT ? OFFSET ?'
            )
            rows = conn.execute(sql, [*params, limit, offset]).fetchall()

    elapsed_ms = round((time.monotonic() - t0) * 1000, 2)
    return {
        'engine': 'swarmholler-fts5',
        'mode': mode,
        'query': q,
        'elapsed_ms': elapsed_ms,
        'limit': limit,
        'offset': offset,
        'count': len(rows),
        'results': [
            {
                'name': r[0],
                'source': r[1],
                'size_gb': r[2],
                'seeders': r[3],
                'prev_seeders': r[4],
                'level': r[5],
                'danger': DANGER_LABELS[r[5]] if 0 <= r[5] <= 3 else 'unknown',
                'is_metadata': bool(r[6]),
            }
            for r in rows
        ],
    }
