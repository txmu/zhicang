"""Pure-Python cross-platform SaveAnna blockchain & peer sync engine.

Gives Windows, macOS, BSD, and standalone Linux nodes full native SaveAnna chain
parity with Corium's bash daemon: exact same SQLite schema read by Ziokt ChainExplorer,
deterministic genesis bootstrap from SaveAnna.json, catalog/governance transaction
anchoring, and cryptographic block export/import over Tor/I2P/HTTP.
"""
import base64
import contextlib
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE / 'native') not in sys.path:
    sys.path.insert(0, str(HERE / 'native'))

import explorer
import privacy
from ziokt import security

HEX64 = re.compile(r'^[0-9a-f]{64}$')
lock = threading.Lock()


def chain_db_path(data_dir, chain=None):
    c = chain or explorer.default_chain()
    root = explorer.corium_root(data_dir).resolve()
    return root / 'var' / 'lib' / 'corix' / 'networks' / c / 'blockchain' / 'chain.db'


def _canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_genesis_spec():
    gen_file = HERE / 'SaveAnna.json'
    if gen_file.is_file():
        return json.loads(gen_file.read_bytes())
    return {'genesis_validators': []}


def _ensure_tables(conn):
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS blocks (
            height INTEGER PRIMARY KEY,
            hash TEXT,
            previous_hash TEXT,
            timestamp INTEGER,
            validator TEXT,
            total_weight REAL,
            transactions TEXT
        )'''
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS transactions (
            hash TEXT PRIMARY KEY,
            type TEXT,
            timestamp INTEGER,
            block_height INTEGER,
            data TEXT,
            public_key TEXT
        )'''
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS validators (
            id TEXT PRIMARY KEY,
            status TEXT
        )'''
    )


def ensure_initialized(data_dir, chain=None):
    """Ensure a valid SaveAnna chain.db exists on every OS (never overwrites an existing Corium DB)."""
    c_name = chain or explorer.default_chain()
    db_path = chain_db_path(data_dir, c_name)
    with lock:
        if db_path.is_file() and db_path.stat().st_size > 0:
            try:
                with contextlib.closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as ro:
                    row = ro.execute('SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
                    if row is not None:
                        return {
                            'initialized': False,
                            'engine': 'existing-chain-db',
                            'chain': c_name,
                            'db_path': str(db_path),
                            'tip_height': int(row[0]),
                            'tip_hash': str(row[1]),
                        }
            except sqlite3.Error:
                pass

        # Initialize native pure-Python SaveAnna chain DB from SaveAnna.json genesis
        try:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            spec = _load_genesis_spec()
            genesis_hash = _sha256(_canonical({'network': c_name, 'genesis': spec}))
            validators = spec.get('genesis_validators', [])
            first_val = _sha256(validators[0]['public_key'].strip().encode())[:32] if validators else 'genesis'
            with contextlib.closing(sqlite3.connect(str(db_path), timeout=5)) as conn:
                _ensure_tables(conn)
                if conn.execute('SELECT count(*) FROM blocks').fetchone()[0] == 0:
                    conn.execute(
                        'INSERT INTO blocks (height, hash, previous_hash, timestamp, validator, total_weight, transactions) VALUES (?,?,?,?,?,?,?)',
                        (0, genesis_hash, '0' * 64, 1766534400, first_val, 1000.0, '[]'),
                    )
                    for idx, v in enumerate(validators):
                        vid = _sha256(v['public_key'].strip().encode())[:32]
                        conn.execute('INSERT OR IGNORE INTO validators (id, status) VALUES (?, ?)', (vid, 'active'))
                    conn.commit()
                tip = conn.execute('SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
            return {
                'initialized': True,
                'engine': 'python-native-chain',
                'chain': c_name,
                'db_path': str(db_path),
                'tip_height': int(tip[0]),
                'tip_hash': str(tip[1]),
            }
        except OSError as exc:
            # Read-only bind-mounted Corium dir (e.g. systemd hardened service) — report unavailable cleanly
            return {
                'initialized': False,
                'engine': 'read-only-or-unavailable',
                'chain': c_name,
                'db_path': str(db_path),
                'error': str(exc),
            }


def _instance_key(data_dir):
    kfile = Path(data_dir) / 'private' / 'instance.key'
    if not kfile.is_file():
        raise FileNotFoundError('instance.key required to sign chain transaction')
    return kfile.read_bytes()


def append_content_tx(data_dir, payload_obj, text_label='', chain=None, priv_key=None):
    """Append a cryptographically signed ziokt_content transaction & block to the local native chain DB."""
    c_name = chain or explorer.default_chain()
    ensure_initialized(data_dir, c_name)
    db_path = chain_db_path(data_dir, c_name)
    key_bytes = priv_key if priv_key is not None else _instance_key(data_dir)
    now = int(time.time())

    sig_env = security.sign(payload_obj, key_bytes, 'Ziokt/Zhicang/chain-tx/v1')
    pub_hex = sig_env['public_key']
    data_b64 = base64.b64encode(_canonical(payload_obj)).decode('ascii')
    tx_data = {
        'content_type': 'application/json',
        'text': text_label or payload_obj.get('schema', 'zhicang.content'),
        'data_base64': data_b64,
        'signature_envelope': sig_env,
    }
    tx_data_str = json.dumps(tx_data, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    tx_hash = _sha256(_canonical({'type': 'ziokt_content', 'timestamp': now, 'public_key': pub_hex, 'data': tx_data_str}))

    with lock:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=5)) as conn:
            _ensure_tables(conn)
            tip = conn.execute('SELECT height, hash, total_weight FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
            if tip is None:
                raise RuntimeError('chain database has no genesis block')
            new_height = int(tip[0]) + 1
            prev_hash = str(tip[1])
            new_weight = float(tip[2] or 0.0) + 1.0
            tx_list_json = json.dumps([tx_hash])
            block_hash = _sha256(_canonical({
                'height': new_height,
                'previous_hash': prev_hash,
                'timestamp': now,
                'validator': pub_hex[:32],
                'transactions': [tx_hash],
            }))
            conn.execute('INSERT OR IGNORE INTO validators (id, status) VALUES (?, ?)', (pub_hex[:32], 'active'))
            conn.execute(
                'INSERT INTO transactions (hash, type, timestamp, block_height, data, public_key) VALUES (?,?,?,?,?,?)',
                (tx_hash, 'ziokt_content', now, new_height, tx_data_str, pub_hex),
            )
            conn.execute(
                'INSERT INTO blocks (height, hash, previous_hash, timestamp, validator, total_weight, transactions) VALUES (?,?,?,?,?,?,?)',
                (new_height, block_hash, prev_hash, now, pub_hex[:32], new_weight, tx_list_json),
            )
            conn.commit()
    return {
        'chain': c_name,
        'height': new_height,
        'block_hash': block_hash,
        'previous_hash': prev_hash,
        'tx_hash': tx_hash,
        'publisher': pub_hex,
        'timestamp': now,
    }


def anchor_catalog(data_dir, snapshot, chain=None, priv_key=None):
    """Anchor a catalog snapshot commitment (zhicang.catalog.v1) on the cross-platform native chain."""
    c_name = chain or explorer.default_chain()
    stats = snapshot.get('stats', {})
    rows = snapshot.get('rows', [])
    encoded_cat = _canonical({'stats': stats, 'rows': rows})
    sha_hex = _sha256(encoded_cat)
    # Deterministic v1-compatible infohash digest (SHA-1 of canonical catalog payload when libtorrent absent)
    btih = hashlib.sha1(encoded_cat).hexdigest()
    info = {
        'schema': 'zhicang.catalog.v1',
        'chain': c_name,
        'time': stats.get('scrape_time', ''),
        'records': int(stats.get('total', len(rows))),
        'critical': int(stats.get('critical', 0)),
        'size': len(encoded_cat),
        'sha256': sha_hex,
        'btih': btih,
    }
    return append_content_tx(data_dir, info, text_label='Zhicang catalog ' + sha_hex, chain=c_name, priv_key=priv_key)


def anchor_governance(data_dir, gov_event, chain=None, priv_key=None):
    """Anchor a governance proposal enactment (zhicang.governance.v1) on-chain."""
    c_name = chain or explorer.default_chain()
    payload = dict(gov_event)
    payload.setdefault('schema', 'zhicang.governance.v1')
    payload['chain'] = c_name
    return append_content_tx(data_dir, payload, text_label='Zhicang governance ' + str(payload.get('proposal_id', '')), chain=c_name, priv_key=priv_key)


def export_blocks(data_dir, from_height=0, limit=50, chain=None):
    """Export verifiable blocks and their transactions for cross-platform peer sync."""
    c_name = chain or explorer.default_chain()
    db_path = chain_db_path(data_dir, c_name)
    if not db_path.is_file():
        return {'chain': c_name, 'blocks': [], 'transactions': []}
    lim = max(1, min(int(limit), 200))
    fh = max(0, int(from_height))
    blocks = []
    txs = []
    with contextlib.closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as conn:
        for row in conn.execute(
            'SELECT height, hash, previous_hash, timestamp, validator, total_weight, transactions FROM blocks WHERE height>=? ORDER BY height ASC LIMIT ?',
            (fh, lim),
        ):
            b = {
                'height': int(row[0]),
                'hash': row[1],
                'previous_hash': row[2],
                'timestamp': int(row[3] or 0),
                'validator': row[4] or '',
                'total_weight': float(row[5] or 0.0),
                'transactions': json.loads(row[6] or '[]'),
            }
            blocks.append(b)
            for th in b['transactions']:
                trow = conn.execute(
                    'SELECT hash, type, timestamp, block_height, data, public_key FROM transactions WHERE hash=?',
                    (th,),
                ).fetchone()
                if trow:
                    txs.append({
                        'hash': trow[0],
                        'type': trow[1],
                        'timestamp': int(trow[2] or 0),
                        'block_height': int(trow[3] or b['height']),
                        'data': trow[4],
                        'public_key': trow[5],
                    })
    return {'chain': c_name, 'from_height': fh, 'blocks': blocks, 'transactions': txs}


def import_blocks(data_dir, bundle, chain=None):
    """Verify hash linkage and import peer blocks into the local SaveAnna chain DB."""
    if not isinstance(bundle, dict) or not isinstance(bundle.get('blocks'), list):
        raise ValueError('invalid chain sync bundle')
    c_name = chain or bundle.get('chain') or explorer.default_chain()
    ensure_initialized(data_dir, c_name)
    db_path = chain_db_path(data_dir, c_name)
    tx_by_hash = {t['hash']: t for t in bundle.get('transactions', []) if isinstance(t, dict) and t.get('hash')}

    imported = 0
    with lock:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=5)) as conn:
            _ensure_tables(conn)
            for b in sorted(bundle['blocks'], key=lambda x: int(x['height'])):
                h = int(b['height'])
                if h == 0:
                    continue
                if conn.execute('SELECT 1 FROM blocks WHERE height=?', (h,)).fetchone():
                    continue
                prev_row = conn.execute('SELECT hash FROM blocks WHERE height=?', (h - 1,)).fetchone()
                if prev_row is None or prev_row[0] != b.get('previous_hash'):
                    raise ValueError(f'broken chain linkage at height {h}')
                tx_hashes = b.get('transactions') or []
                for th in tx_hashes:
                    t = tx_by_hash.get(th)
                    if t is None:
                        raise ValueError(f'missing transaction {th} referenced by block {h}')
                    # Verify embedded signature envelope if present
                    try:
                        parsed_data = json.loads(t['data'])
                        if isinstance(parsed_data, dict) and 'signature_envelope' in parsed_data:
                            env = parsed_data['signature_envelope']
                            security.verify(env, env['public_key'], 'Ziokt/Zhicang/chain-tx/v1')
                    except (ValueError, KeyError, TypeError) as exc:
                        raise ValueError(f'invalid transaction signature at {th}') from exc
                    conn.execute(
                        'INSERT OR IGNORE INTO transactions (hash, type, timestamp, block_height, data, public_key) VALUES (?,?,?,?,?,?)',
                        (t['hash'], t['type'], int(t['timestamp']), h, t['data'], t['public_key']),
                    )
                conn.execute('INSERT OR IGNORE INTO validators (id, status) VALUES (?, ?)', (str(b.get('validator', ''))[:64], 'active'))
                conn.execute(
                    'INSERT INTO blocks (height, hash, previous_hash, timestamp, validator, total_weight, transactions) VALUES (?,?,?,?,?,?,?)',
                    (h, b['hash'], b['previous_hash'], int(b['timestamp']), b.get('validator', ''), float(b.get('total_weight', 1.0)), json.dumps(tx_hashes)),
                )
                imported += 1
            conn.commit()
            tip = conn.execute('SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
    return {'chain': c_name, 'imported_blocks': imported, 'tip_height': int(tip[0]), 'tip_hash': str(tip[1])}


def sync_from_peer(data_dir, peer_base_url, chain=None):
    """Fetch new blocks from a peer Zhicang node strictly through privacy.py anonymous routing."""
    c_name = chain or explorer.default_chain()
    st = status(data_dir, c_name)
    next_h = st.get('tip_height', 0) + 1
    url = peer_base_url.rstrip('/') + f'/api/chain/export?chain={c_name}&from_height={next_h}&limit=100'
    raw = privacy.fetch_url(url, data_dir=data_dir, timeout=30)
    bundle = json.loads(raw.decode('utf-8'))
    return import_blocks(data_dir, bundle, chain=c_name)


def status(data_dir, chain=None):
    c_name = chain or explorer.default_chain()
    db_path = chain_db_path(data_dir, c_name)
    if not db_path.is_file():
        return {'available': False, 'chain': c_name, 'engine': 'uninitialized', 'tip_height': 0}
    try:
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as conn:
            tip = conn.execute('SELECT height, hash, timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
            tx_count = conn.execute('SELECT count(*) FROM transactions').fetchone()[0]
            val_count = conn.execute("SELECT count(*) FROM validators WHERE status='active'").fetchone()[0]
            return {
                'available': tip is not None,
                'chain': c_name,
                'engine': 'corium-or-python-native',
                'tip_height': int(tip[0]) if tip else 0,
                'tip_hash': str(tip[1]) if tip else '',
                'tip_timestamp': int(tip[2] or 0) if tip else 0,
                'transactions': int(tx_count),
                'active_validators': int(val_count),
                'db_path': str(db_path),
            }
    except sqlite3.Error as exc:
        return {'available': False, 'chain': c_name, 'error': str(exc)}
