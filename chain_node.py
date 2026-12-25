"""Pure-Python cross-platform SaveAnna multi-validator consensus & fork-choice engine (v1.4.0).

Maintains 100% SQLite schema compatibility with Ziokt ChainExplorer (`blocks`,
`transactions`, `validators`) while adding production-grade consensus enforcement:
- Canonical block headers with SHA-256 Merkle `tx_root` and `validator_set_hash`
- Ed25519 cryptographic block proposer signatures (`Ziokt/Zhicang/chain-block/v1`)
- Multi-validator BFT/PoS commit attestations (`Ziokt/Zhicang/chain-commit/v1`)
- Strict validator/publisher authorization & revocation checks against `governance.py`
- Cryptographic equivocation (double-sign) detection & permanent evidence logging
- Full side-branch fork storage (`block_store`) + deterministic stake-weighted fork choice
- Atomic canonical chain reorganization (reorg) guarded by 2/3-stake finality checkpoints
"""
import base64
import contextlib
import hashlib
import json
import math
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
import governance
import privacy
from ziokt import security

HEX64 = re.compile(r'^[0-9a-f]{64}$')
TX_DOMAIN = 'Ziokt/Zhicang/chain-tx/v1'
BLOCK_DOMAIN = 'Ziokt/Zhicang/chain-block/v1'
COMMIT_DOMAIN = 'Ziokt/Zhicang/chain-commit/v1'
MAX_FUTURE_DRIFT_SECONDS = 300
lock = threading.Lock()


def chain_db_path(data_dir, chain=None):
    c = chain or explorer.default_chain()
    root = explorer.corium_root(data_dir).resolve()
    return root / 'var' / 'lib' / 'corix' / 'networks' / c / 'blockchain' / 'chain.db'


def _canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _merkle_root(hashes) -> str:
    items = [str(h) for h in hashes]
    if not items:
        return _sha256(b'zhicang:empty-tx-root')
    level = list(items)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            a = level[i]
            b = level[i + 1] if i + 1 < len(level) else a
            nxt.append(_sha256((a + ':' + b).encode('ascii')))
        level = nxt
    return level[0]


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
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS block_store (
            hash TEXT PRIMARY KEY,
            height INTEGER NOT NULL,
            previous_hash TEXT NOT NULL,
            timestamp INTEGER NOT NULL,
            validator TEXT NOT NULL,
            proposer_pubkey TEXT NOT NULL,
            total_weight REAL NOT NULL,
            tx_root TEXT NOT NULL,
            validator_set_hash TEXT NOT NULL,
            transactions TEXT NOT NULL,
            header_json TEXT NOT NULL,
            proposer_sig_json TEXT NOT NULL,
            commits_json TEXT NOT NULL,
            is_canonical INTEGER NOT NULL DEFAULT 0
        )'''
    )
    conn.execute('CREATE INDEX IF NOT EXISTS idx_block_store_height ON block_store(height)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_block_store_parent ON block_store(previous_hash)')
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS tx_store (
            hash TEXT PRIMARY KEY,
            type TEXT NOT NULL,
            timestamp INTEGER NOT NULL,
            data TEXT NOT NULL,
            public_key TEXT NOT NULL
        )'''
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS chain_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )'''
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS fork_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at INTEGER NOT NULL,
            ancestor_height INTEGER NOT NULL,
            old_tip_hash TEXT NOT NULL,
            new_tip_hash TEXT NOT NULL,
            old_weight REAL NOT NULL,
            new_weight REAL NOT NULL,
            action TEXT NOT NULL,
            reason TEXT NOT NULL
        )'''
    )
    conn.execute(
        '''CREATE TABLE IF NOT EXISTS equivocations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at INTEGER NOT NULL,
            height INTEGER NOT NULL,
            validator_pubkey TEXT NOT NULL,
            hash_a TEXT NOT NULL,
            hash_b TEXT NOT NULL,
            evidence_json TEXT NOT NULL
        )'''
    )


def _get_meta(conn, key, default=''):
    row = conn.execute('SELECT value FROM chain_meta WHERE key=?', (key,)).fetchone()
    return str(row[0]) if row else default


def _set_meta(conn, key, value):
    conn.execute('INSERT OR REPLACE INTO chain_meta (key, value) VALUES (?, ?)', (key, str(value)))


def _active_consensus_state(data_dir):
    """Return active non-revoked Ed25519 validators {pubkey: stake}, revoked set, quorum, total stake, hash."""
    st = governance.load(data_dir)
    revoked = set(st.get('revoked', []))
    env_rev = os.getenv('ZC_REVOKED_PUBLISHERS', '').strip()
    if env_rev:
        revoked.update(x.strip() for x in env_rev.split(',') if x.strip())

    ed_validators = {}
    for item in st.get('validators', []):
        if item.get('status') != 'active':
            continue
        pk = item.get('public_key', '').strip().lower()
        fp = _sha256(pk.encode('utf-8'))
        if pk in revoked or fp in revoked:
            continue
        if HEX64.fullmatch(pk):
            ed_validators[pk] = max(1, int(item.get('stake', 100)))

    # Active Ed25519 publishers are also permitted proposers/validators if none explicitly added as validator
    for item in st.get('publishers', []):
        pk = item.get('public_key', '').strip().lower()
        fp = _sha256(pk.encode('utf-8'))
        if pk in revoked or fp in revoked:
            continue
        if HEX64.fullmatch(pk) and pk not in ed_validators:
            ed_validators[pk] = 100

    # Active publishers set for tx permission checks
    ed_publishers = set(ed_validators.keys())
    for pk in governance.active_publishers(data_dir):
        k = pk.strip().lower()
        if HEX64.fullmatch(k) and k not in revoked and _sha256(k.encode('utf-8')) not in revoked:
            ed_publishers.add(k)

    configured_q = max(1, int(st.get('quorum_threshold', 1)))
    quorum = min(configured_q, len(ed_validators)) if ed_validators else 1
    total_stake = sum(ed_validators.values()) if ed_validators else 100
    vset_hash = _sha256(_canonical([{'public_key': k, 'stake': ed_validators[k]} for k in sorted(ed_validators)]))
    return {
        'validators': ed_validators,
        'publishers': ed_publishers,
        'revoked': revoked,
        'quorum': quorum,
        'total_stake': total_stake,
        'validator_set_hash': vset_hash,
        'strict_multi_validator': len(ed_validators) >= 1,
    }


def _backfill_block_store_from_canonical(conn):
    """Ensure genesis and any existing canonical rows are mirrored in block_store."""
    rows = conn.execute('SELECT height, hash, previous_hash, timestamp, validator, total_weight, transactions FROM blocks ORDER BY height ASC').fetchall()
    for h, bhash, prev, ts, val, wt, txs_json in rows:
        if conn.execute('SELECT 1 FROM block_store WHERE hash=?', (bhash,)).fetchone():
            continue
        txs = json.loads(txs_json or '[]')
        conn.execute(
            '''INSERT INTO block_store
               (hash, height, previous_hash, timestamp, validator, proposer_pubkey, total_weight,
                tx_root, validator_set_hash, transactions, header_json, proposer_sig_json, commits_json, is_canonical)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1)''',
            (
                bhash, int(h), prev or ('0' * 64), int(ts or 0), val or '', '', float(wt or 0.0),
                _merkle_root(txs), '', json.dumps(txs), '{}', '{}', '[]',
            ),
        )
    if rows:
        _set_meta(conn, 'genesis_hash', rows[0][1])
        if not _get_meta(conn, 'finalized_height'):
            _set_meta(conn, 'finalized_height', '0')
            _set_meta(conn, 'finalized_hash', rows[0][1])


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
                    for v in validators:
                        vid = _sha256(v['public_key'].strip().encode())[:32]
                        conn.execute('INSERT OR IGNORE INTO validators (id, status) VALUES (?, ?)', (vid, 'active'))
                _backfill_block_store_from_canonical(conn)
                _set_meta(conn, 'consensus_version', '2')
                conn.commit()
                tip = conn.execute('SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
            return {
                'initialized': True,
                'engine': 'python-native-consensus-v2',
                'chain': c_name,
                'db_path': str(db_path),
                'tip_height': int(tip[0]),
                'tip_hash': str(tip[1]),
            }
        except OSError as exc:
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


def _pubkey_from_priv(priv_bytes: bytes) -> str:
    return security.sign({}, priv_bytes, 'Ziokt/Zhicang/pk-probe/v1')['public_key'].lower()


def _verify_commit_envelope(env, expected_chain, expected_height, expected_hash, expected_prev):
    if not isinstance(env, dict) or not env.get('public_key'):
        raise ValueError('invalid commit envelope')
    signer = str(env['public_key']).strip().lower()
    if not HEX64.fullmatch(signer):
        raise ValueError('invalid commit signer public key')
    payload = security.verify(env, signer, COMMIT_DOMAIN)
    if (
        payload.get('schema') != 'zhicang.block.commit.v2'
        or payload.get('chain') != expected_chain
        or int(payload.get('height', -1)) != int(expected_height)
        or payload.get('block_hash') != expected_hash
        or payload.get('previous_hash') != expected_prev
    ):
        raise ValueError('commit payload mismatch')
    return signer, payload


def _canonical_wins(cand_weight, cand_height, cand_hash, tip_weight, tip_height, tip_hash) -> bool:
    """Deterministic PoS heavy-chain + height + lexicographic hash tie-breaker fork-choice rule."""
    cw, tw = round(float(cand_weight), 6), round(float(tip_weight), 6)
    if cw != tw:
        return cw > tw
    if int(cand_height) != int(tip_height):
        return int(cand_height) > int(tip_height)
    return str(cand_hash) < str(tip_hash)


def _branch_to_genesis(conn, block_hash):
    """Walk parent pointers in block_store back to height 0, returning list [h0, ..., target]."""
    chain = []
    seen = set()
    cur = block_hash
    while cur:
        if cur in seen:
            raise ValueError('cycle detected in block_store')
        seen.add(cur)
        row = conn.execute(
            'SELECT hash, height, previous_hash, timestamp, validator, proposer_pubkey, total_weight, transactions, commits_json FROM block_store WHERE hash=?',
            (cur,),
        ).fetchone()
        if row is None:
            raise ValueError(f'missing ancestor block {cur}')
        chain.append({
            'hash': row[0],
            'height': int(row[1]),
            'previous_hash': row[2],
            'timestamp': int(row[3]),
            'validator': row[4],
            'proposer_pubkey': row[5],
            'total_weight': float(row[6]),
            'transactions': json.loads(row[7] or '[]'),
            'commits': json.loads(row[8] or '[]'),
        })
        if int(row[1]) == 0:
            break
        cur = row[2]
    chain.reverse()
    return chain


def _is_supermajority_finalized(valid_committers, consensus_state):
    """Return True if committers cover >= ceil(2/3 * total_stake) in a multi-validator set."""
    vals = consensus_state['validators']
    if len(vals) < 2:
        return False
    total = sum(vals.values())
    committed = sum(vals.get(pk, 0) for pk in valid_committers)
    return committed * 3 >= total * 2


def _reorg_canonical_locked(conn, new_tip_hash, old_tip_hash, old_weight, new_weight, reason):
    """Atomically switch canonical `blocks` and `transactions` tables to the winning branch."""
    new_branch = _branch_to_genesis(conn, new_tip_hash)
    old_branch = _branch_to_genesis(conn, old_tip_hash)
    old_by_h = {b['height']: b['hash'] for b in old_branch}

    ancestor_height = 0
    for b in new_branch:
        if old_by_h.get(b['height']) == b['hash']:
            ancestor_height = b['height']
        else:
            break

    finalized_h = int(_get_meta(conn, 'finalized_height', '0') or '0')
    if ancestor_height < finalized_h:
        conn.execute(
            '''INSERT INTO fork_events
               (detected_at, ancestor_height, old_tip_hash, new_tip_hash, old_weight, new_weight, action, reason)
               VALUES (?,?,?,?,?,?,?,?)''',
            (int(time.time()), ancestor_height, old_tip_hash, new_tip_hash, float(old_weight), float(new_weight),
             'rejected_finality', f'ancestor height {ancestor_height} < finalized height {finalized_h}'),
        )
        return {'reorged': False, 'finality_protected': True, 'ancestor_height': ancestor_height, 'finalized_height': finalized_h}

    # Atomically replace canonical blocks & transactions strictly above common ancestor
    conn.execute('DELETE FROM transactions WHERE block_height > ?', (ancestor_height,))
    conn.execute('DELETE FROM blocks WHERE height > ?', (ancestor_height,))
    conn.execute('UPDATE block_store SET is_canonical=0 WHERE height > ?', (ancestor_height,))

    for b in new_branch:
        if b['height'] <= ancestor_height:
            continue
        conn.execute(
            'INSERT INTO blocks (height, hash, previous_hash, timestamp, validator, total_weight, transactions) VALUES (?,?,?,?,?,?,?)',
            (b['height'], b['hash'], b['previous_hash'], b['timestamp'], b['validator'], b['total_weight'], json.dumps(b['transactions'])),
        )
        conn.execute('UPDATE block_store SET is_canonical=1 WHERE hash=?', (b['hash'],))
        for th in b['transactions']:
            trow = conn.execute('SELECT hash, type, timestamp, data, public_key FROM tx_store WHERE hash=?', (th,)).fetchone()
            if trow:
                conn.execute(
                    'INSERT OR REPLACE INTO transactions (hash, type, timestamp, block_height, data, public_key) VALUES (?,?,?,?,?,?)',
                    (trow[0], trow[1], int(trow[2]), b['height'], trow[3], trow[4]),
                )

    conn.execute(
        '''INSERT INTO fork_events
           (detected_at, ancestor_height, old_tip_hash, new_tip_hash, old_weight, new_weight, action, reason)
           VALUES (?,?,?,?,?,?,?,?)''',
        (int(time.time()), ancestor_height, old_tip_hash, new_tip_hash, float(old_weight), float(new_weight),
         'reorg_applied', reason),
    )
    return {'reorged': True, 'finality_protected': False, 'ancestor_height': ancestor_height, 'finalized_height': finalized_h}


def append_content_tx(data_dir, payload_obj, text_label='', chain=None, priv_key=None, cosigner_keys=None, parent_hash=None, timestamp=None):
    """Produce a cryptographically signed block + transaction(s) with optional multi-validator commits."""
    c_name = chain or explorer.default_chain()
    ensure_initialized(data_dir, c_name)
    db_path = chain_db_path(data_dir, c_name)
    key_bytes = priv_key if priv_key is not None else _instance_key(data_dir)
    pub_hex = _pubkey_from_priv(key_bytes)
    cons = _active_consensus_state(data_dir)

    if cons['strict_multi_validator']:
        if pub_hex not in cons['validators']:
            raise PermissionError(f'unauthorized block proposer: {pub_hex[:16]}')

    sig_env = security.sign(payload_obj, key_bytes, TX_DOMAIN)
    data_b64 = base64.b64encode(_canonical(payload_obj)).decode('ascii')
    tx_data = {
        'content_type': 'application/json',
        'text': text_label or payload_obj.get('schema', 'zhicang.content'),
        'data_base64': data_b64,
        'signature_envelope': sig_env,
    }
    tx_data_str = json.dumps(tx_data, ensure_ascii=False, sort_keys=True, separators=(',', ':'))

    with lock:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=5)) as conn:
            _ensure_tables(conn)
            _backfill_block_store_from_canonical(conn)

            if parent_hash is not None:
                prow = conn.execute(
                    'SELECT height, hash, timestamp, total_weight FROM block_store WHERE hash=?',
                    (parent_hash,),
                ).fetchone()
                if prow is None:
                    raise ValueError(f'unknown parent_hash: {parent_hash}')
                parent_height, prev_hash, parent_ts, parent_weight = int(prow[0]), str(prow[1]), int(prow[2]), float(prow[3])
            else:
                tip = conn.execute('SELECT height, hash, timestamp, total_weight FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
                if tip is None:
                    raise RuntimeError('chain database has no genesis block')
                parent_height, prev_hash, parent_ts, parent_weight = int(tip[0]), str(tip[1]), int(tip[2]), float(tip[3] or 0.0)

            now = max(int(time.time()) if timestamp is None else int(timestamp), parent_ts)
            new_height = parent_height + 1
            tx_hash = _sha256(_canonical({'type': 'ziokt_content', 'timestamp': now, 'public_key': pub_hex, 'data': tx_data_str}))
            tx_hashes = [tx_hash]
            tx_root = _merkle_root(tx_hashes)

            # Collect unique valid signer keys (proposer + optional multi-validator cosigners)
            signers = [(pub_hex, key_bytes)]
            seen_pks = {pub_hex}
            for ck in (cosigner_keys or []):
                cpk = _pubkey_from_priv(ck)
                if cpk in seen_pks:
                    continue
                if cons['strict_multi_validator'] and cpk not in cons['validators']:
                    raise PermissionError(f'unauthorized commit cosigner: {cpk[:16]}')
                seen_pks.add(cpk)
                signers.append((cpk, ck))

            if cons['strict_multi_validator'] and len(signers) < cons['quorum']:
                raise PermissionError(
                    f"multi-validator quorum requires {cons['quorum']} commits, got {len(signers)}"
                )

            earned_weight = int(sum(cons['validators'].get(pk, 100) for pk, _ in signers))
            new_weight = int(round(parent_weight)) + earned_weight

            header = {
                'schema': 'zhicang.block.header.v2',
                'chain': c_name,
                'height': new_height,
                'previous_hash': prev_hash,
                'timestamp': now,
                'proposer': pub_hex,
                'tx_root': tx_root,
                'validator_set_hash': cons['validator_set_hash'],
                'total_weight': new_weight,
                'transactions': tx_hashes,
            }
            block_hash = _sha256(_canonical(header))
            proposer_sig = security.sign(header, key_bytes, BLOCK_DOMAIN)
            commit_payload = {
                'schema': 'zhicang.block.commit.v2',
                'chain': c_name,
                'height': new_height,
                'block_hash': block_hash,
                'previous_hash': prev_hash,
                'validator_set_hash': cons['validator_set_hash'],
            }
            commits = [security.sign(commit_payload, sk, COMMIT_DOMAIN) for _, sk in signers]

            # Store block + tx in block_store & tx_store
            conn.execute(
                'INSERT OR IGNORE INTO tx_store (hash, type, timestamp, data, public_key) VALUES (?,?,?,?,?)',
                (tx_hash, 'ziokt_content', now, tx_data_str, pub_hex),
            )
            conn.execute(
                '''INSERT OR REPLACE INTO block_store
                   (hash, height, previous_hash, timestamp, validator, proposer_pubkey, total_weight,
                    tx_root, validator_set_hash, transactions, header_json, proposer_sig_json, commits_json, is_canonical)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)''',
                (
                    block_hash, new_height, prev_hash, now, pub_hex[:32], pub_hex, new_weight,
                    tx_root, cons['validator_set_hash'], json.dumps(tx_hashes),
                    _canonical(header).decode('utf-8'), _canonical(proposer_sig).decode('utf-8'),
                    _canonical(commits).decode('utf-8'),
                ),
            )
            conn.execute('INSERT OR IGNORE INTO validators (id, status) VALUES (?, ?)', (pub_hex[:32], 'active'))

            cur_tip = conn.execute('SELECT height, hash, total_weight FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
            tip_h, tip_hash, tip_weight = int(cur_tip[0]), str(cur_tip[1]), float(cur_tip[2] or 0.0)
            reorg_info = {'reorged': False, 'finality_protected': False}

            if prev_hash == tip_hash:
                conn.execute(
                    'INSERT INTO transactions (hash, type, timestamp, block_height, data, public_key) VALUES (?,?,?,?,?,?)',
                    (tx_hash, 'ziokt_content', now, new_height, tx_data_str, pub_hex),
                )
                conn.execute(
                    'INSERT INTO blocks (height, hash, previous_hash, timestamp, validator, total_weight, transactions) VALUES (?,?,?,?,?,?,?)',
                    (new_height, block_hash, prev_hash, now, pub_hex[:32], new_weight, json.dumps(tx_hashes)),
                )
                conn.execute('UPDATE block_store SET is_canonical=1 WHERE hash=?', (block_hash,))
            elif _canonical_wins(new_weight, new_height, block_hash, tip_weight, tip_h, tip_hash):
                reorg_info = _reorg_canonical_locked(conn, block_hash, tip_hash, tip_weight, new_weight, 'local_heavier_branch')

            if (prev_hash == tip_hash or reorg_info.get('reorged')) and _is_supermajority_finalized([pk for pk, _ in signers], cons):
                if new_height > int(_get_meta(conn, 'finalized_height', '0') or '0'):
                    _set_meta(conn, 'finalized_height', str(new_height))
                    _set_meta(conn, 'finalized_hash', block_hash)

            conn.commit()
    return {
        'chain': c_name,
        'height': new_height,
        'block_hash': block_hash,
        'previous_hash': prev_hash,
        'tx_hash': tx_hash,
        'tx_root': tx_root,
        'publisher': pub_hex,
        'commits': len(commits),
        'total_weight': new_weight,
        'finalized': _is_supermajority_finalized([pk for pk, _ in signers], cons),
        'reorg': reorg_info,
        'timestamp': now,
    }


def attest_block(data_dir, block_hash, signer_priv_key=None, chain=None):
    """Add an independent active validator commit signature to an existing block (advances weight & finality)."""
    c_name = chain or explorer.default_chain()
    db_path = chain_db_path(data_dir, c_name)
    key_bytes = signer_priv_key if signer_priv_key is not None else _instance_key(data_dir)
    signer_pk = _pubkey_from_priv(key_bytes)
    cons = _active_consensus_state(data_dir)
    if cons['strict_multi_validator'] and signer_pk not in cons['validators']:
        raise PermissionError(f'unauthorized validator cannot attest block: {signer_pk[:16]}')

    with lock:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=5)) as conn:
            _ensure_tables(conn)
            row = conn.execute(
                'SELECT height, previous_hash, validator_set_hash, commits_json, is_canonical FROM block_store WHERE hash=?',
                (block_hash,),
            ).fetchone()
            if row is None:
                raise KeyError(f'block not found: {block_hash}')
            height, prev_hash, vset_hash, commits_raw, is_canon = int(row[0]), str(row[1]), str(row[2]), row[3], int(row[4])
            commits = json.loads(commits_raw or '[]')
            existing_signers = {str(c.get('public_key', '')).lower() for c in commits if isinstance(c, dict)}
            if signer_pk not in existing_signers:
                commit_payload = {
                    'schema': 'zhicang.block.commit.v2',
                    'chain': c_name,
                    'height': height,
                    'block_hash': block_hash,
                    'previous_hash': prev_hash,
                    'validator_set_hash': vset_hash,
                }
                commits.append(security.sign(commit_payload, key_bytes, COMMIT_DOMAIN))
                existing_signers.add(signer_pk)
                conn.execute('UPDATE block_store SET commits_json=? WHERE hash=?', (_canonical(commits).decode('utf-8'), block_hash))
            finalized = is_canon == 1 and _is_supermajority_finalized(existing_signers, cons)
            if finalized and height > int(_get_meta(conn, 'finalized_height', '0') or '0'):
                _set_meta(conn, 'finalized_height', str(height))
                _set_meta(conn, 'finalized_hash', block_hash)
            conn.commit()
    return {'chain': c_name, 'block_hash': block_hash, 'height': height, 'commits': len(commits), 'finalized': finalized}


def anchor_catalog(data_dir, snapshot, chain=None, priv_key=None, cosigner_keys=None):
    """Anchor a catalog snapshot commitment (zhicang.catalog.v1) on the cross-platform native chain."""
    c_name = chain or explorer.default_chain()
    stats = snapshot.get('stats', {})
    rows = snapshot.get('rows', [])
    encoded_cat = _canonical({'stats': stats, 'rows': rows})
    sha_hex = _sha256(encoded_cat)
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
    return append_content_tx(data_dir, info, text_label='Zhicang catalog ' + sha_hex, chain=c_name, priv_key=priv_key, cosigner_keys=cosigner_keys)


def anchor_governance(data_dir, gov_event, chain=None, priv_key=None, cosigner_keys=None):
    """Anchor a governance proposal enactment (zhicang.governance.v1) on-chain."""
    c_name = chain or explorer.default_chain()
    payload = dict(gov_event)
    payload.setdefault('schema', 'zhicang.governance.v1')
    payload['chain'] = c_name
    return append_content_tx(data_dir, payload, text_label='Zhicang governance ' + str(payload.get('proposal_id', '')), chain=c_name, priv_key=priv_key, cosigner_keys=cosigner_keys)


def export_blocks(data_dir, from_height=0, limit=50, chain=None, include_forks=False):
    """Export verifiable signed blocks (headers, proposer signatures, commits) & transactions."""
    c_name = chain or explorer.default_chain()
    db_path = chain_db_path(data_dir, c_name)
    if not db_path.is_file():
        return {'chain': c_name, 'blocks': [], 'transactions': []}
    lim = max(1, min(int(limit), 200))
    fh = max(0, int(from_height))
    blocks = []
    txs = []
    seen_tx = set()
    with contextlib.closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as conn:
        has_store = bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='block_store'").fetchone())
        if has_store:
            where = 'WHERE height>=?' if include_forks else 'WHERE height>=? AND is_canonical=1'
            rows = conn.execute(
                f'''SELECT height, hash, previous_hash, timestamp, validator, proposer_pubkey,
                           total_weight, tx_root, validator_set_hash, transactions,
                           header_json, proposer_sig_json, commits_json
                    FROM block_store {where} ORDER BY height ASC, total_weight DESC LIMIT ?''',
                (fh, lim),
            ).fetchall()
            for row in rows:
                tx_hashes = json.loads(row[9] or '[]')
                header_obj = json.loads(row[10] or '{}')
                sig_obj = json.loads(row[11] or '{}')
                commits_obj = json.loads(row[12] or '[]')
                b = {
                    'height': int(row[0]),
                    'hash': row[1],
                    'previous_hash': row[2],
                    'timestamp': int(row[3] or 0),
                    'validator': row[4] or '',
                    'proposer': row[5] or '',
                    'total_weight': float(row[6] or 0.0),
                    'tx_root': row[7] or '',
                    'validator_set_hash': row[8] or '',
                    'transactions': tx_hashes,
                    'header': header_obj,
                    'proposer_signature': sig_obj,
                    'commits': commits_obj,
                }
                blocks.append(b)
                for th in tx_hashes:
                    if th in seen_tx:
                        continue
                    trow = conn.execute('SELECT hash, type, timestamp, data, public_key FROM tx_store WHERE hash=?', (th,)).fetchone()
                    if trow is None:
                        trow = conn.execute('SELECT hash, type, timestamp, data, public_key FROM transactions WHERE hash=?', (th,)).fetchone()
                    if trow:
                        seen_tx.add(th)
                        txs.append({
                            'hash': trow[0],
                            'type': trow[1],
                            'timestamp': int(trow[2] or 0),
                            'block_height': b['height'],
                            'data': trow[3],
                            'public_key': trow[4],
                        })
        else:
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
                    if th in seen_tx:
                        continue
                    trow = conn.execute('SELECT hash, type, timestamp, block_height, data, public_key FROM transactions WHERE hash=?', (th,)).fetchone()
                    if trow:
                        seen_tx.add(th)
                        txs.append({
                            'hash': trow[0], 'type': trow[1], 'timestamp': int(trow[2] or 0),
                            'block_height': int(trow[3] or b['height']), 'data': trow[4], 'public_key': trow[5],
                        })
    return {'chain': c_name, 'from_height': fh, 'blocks': blocks, 'transactions': txs}


def import_blocks(data_dir, bundle, chain=None, allow_unsigned_legacy=False):
    """Verify block signatures, validator permissions, quorum commits, equivocation & fork choice.

    Strictly rejects:
    - Forged block hashes, broken parent linkage, or mismatched genesis
    - Missing/invalid Ed25519 proposer signatures (unless allow_unsigned_legacy=True on non-federated chains)
    - Unauthorized or revoked proposers / committers / tx senders
    - Insufficient multi-validator quorum commits or inflated total_weight claims
    - Double-signing / equivocation (records undeniable cryptographic proof in `equivocations`)
    - Reorgs violating a 2/3-stake finalized checkpoint
    """
    if not isinstance(bundle, dict) or not isinstance(bundle.get('blocks'), list):
        raise ValueError('invalid chain sync bundle')
    c_name = chain or bundle.get('chain') or explorer.default_chain()
    ensure_initialized(data_dir, c_name)
    db_path = chain_db_path(data_dir, c_name)
    tx_by_hash = {t['hash']: t for t in bundle.get('transactions', []) if isinstance(t, dict) and t.get('hash')}
    cons = _active_consensus_state(data_dir)
    now_ts = int(time.time())

    imported = 0
    reorged = 0
    finality_rejected = 0
    equivocations_detected = 0

    with lock:
        with contextlib.closing(sqlite3.connect(str(db_path), timeout=5)) as conn:
            _ensure_tables(conn)
            _backfill_block_store_from_canonical(conn)
            genesis_hash = _get_meta(conn, 'genesis_hash')

            for b in sorted(bundle['blocks'], key=lambda x: (int(x['height']), str(x.get('hash', '')))):
                h = int(b['height'])
                bhash = str(b.get('hash', ''))
                prev_hash = str(b.get('previous_hash', ''))
                if h == 0:
                    if genesis_hash and bhash and bhash != genesis_hash:
                        raise ValueError('genesis hash mismatch; foreign chain rejected')
                    continue

                if not HEX64.fullmatch(bhash) or not HEX64.fullmatch(prev_hash):
                    raise ValueError(f'malformed block hash at height {h}')

                # Check if exact block already stored (merge any new commits if present)
                existing_b = conn.execute(
                    'SELECT height, previous_hash, commits_json, is_canonical FROM block_store WHERE hash=?',
                    (bhash,),
                ).fetchone()
                if existing_b is not None:
                    incoming_commits = b.get('commits') or []
                    if incoming_commits:
                        cur_commits = json.loads(existing_b[2] or '[]')
                        seen_signers = {str(c.get('public_key', '')).lower() for c in cur_commits if isinstance(c, dict)}
                        changed = False
                        for c_env in incoming_commits:
                            try:
                                spk, _ = _verify_commit_envelope(c_env, c_name, h, bhash, prev_hash)
                            except Exception:
                                continue
                            if cons['strict_multi_validator'] and spk not in cons['validators']:
                                continue
                            if spk not in seen_signers:
                                cur_commits.append(c_env)
                                seen_signers.add(spk)
                                changed = True
                        if changed:
                            conn.execute('UPDATE block_store SET commits_json=? WHERE hash=?', (_canonical(cur_commits).decode('utf-8'), bhash))
                            if existing_b[3] == 1 and _is_supermajority_finalized(seen_signers, cons):
                                if h > int(_get_meta(conn, 'finalized_height', '0') or '0'):
                                    _set_meta(conn, 'finalized_height', str(h))
                                    _set_meta(conn, 'finalized_hash', bhash)
                    continue

                # Lookup exact parent in block_store (supports multi-block forks!)
                parent_row = conn.execute(
                    'SELECT height, hash, timestamp, total_weight FROM block_store WHERE hash=?',
                    (prev_hash,),
                ).fetchone()
                if parent_row is None or int(parent_row[0]) != h - 1:
                    raise ValueError(f'broken chain linkage at height {h} (parent {prev_hash[:12]} missing)')
                parent_ts = int(parent_row[2])
                parent_weight = float(parent_row[3])

                block_ts = int(b.get('timestamp', 0))
                if block_ts < parent_ts:
                    raise ValueError(f'timestamp regression at height {h}')
                if block_ts > now_ts + MAX_FUTURE_DRIFT_SECONDS:
                    raise ValueError(f'block timestamp too far in future at height {h}')

                header = b.get('header')
                prop_sig = b.get('proposer_signature')
                commits = b.get('commits') or []
                tx_hashes = list(b.get('transactions') or [])

                if not isinstance(header, dict) or not header or not isinstance(prop_sig, dict) or not prop_sig:
                    if not allow_unsigned_legacy or cons['strict_multi_validator']:
                        raise ValueError(f'missing cryptographic block header/proposer signature at height {h}')
                    # Legacy unsigned mode only when explicitly opted-in AND non-federated
                    proposer_pk = str(b.get('validator', ''))
                    verified_weight = parent_weight + 1.0
                    tx_root = _merkle_root(tx_hashes)
                    vset_hash = ''
                    valid_committers = set()
                else:
                    # 1. Verify deterministic block hash matches canonical header
                    if _sha256(_canonical(header)) != bhash:
                        raise ValueError(f'forged block hash at height {h}')
                    if (
                        header.get('schema') != 'zhicang.block.header.v2'
                        or header.get('chain') != c_name
                        or int(header.get('height', -1)) != h
                        or header.get('previous_hash') != prev_hash
                        or int(header.get('timestamp', -1)) != block_ts
                        or list(header.get('transactions') or []) != tx_hashes
                    ):
                        raise ValueError(f'block header field mismatch at height {h}')

                    # 2. Verify Merkle tx_root
                    tx_root = _merkle_root(tx_hashes)
                    if header.get('tx_root') != tx_root:
                        raise ValueError(f'tx_root Merkle mismatch at height {h}')

                    # 3. Verify Ed25519 proposer signature over canonical header
                    proposer_pk = str(header.get('proposer', '')).strip().lower()
                    if not HEX64.fullmatch(proposer_pk) or str(prop_sig.get('public_key', '')).lower() != proposer_pk:
                        raise ValueError(f'invalid block proposer public key at height {h}')
                    verified_hdr = security.verify(prop_sig, proposer_pk, BLOCK_DOMAIN)
                    if verified_hdr != header:
                        raise ValueError(f'proposer signature payload mismatch at height {h}')

                    # 4. Verify proposer permission & non-revocation
                    prop_fp = _sha256(proposer_pk.encode('utf-8'))
                    if proposer_pk in cons['revoked'] or prop_fp in cons['revoked']:
                        raise PermissionError(f'revoked validator proposed block at height {h}')
                    if cons['strict_multi_validator'] and proposer_pk not in cons['validators']:
                        raise PermissionError(f'unauthorized block proposer {proposer_pk[:16]} at height {h}')

                    # 5. Equivocation (double-signing) detection: same proposer signing 2 distinct blocks at same height!
                    conflict = conn.execute(
                        'SELECT hash, header_json, proposer_sig_json FROM block_store WHERE height=? AND proposer_pubkey=? AND hash!=?',
                        (h, proposer_pk, bhash),
                    ).fetchone()
                    if conflict is not None:
                        evidence = {
                            'height': h,
                            'validator_pubkey': proposer_pk,
                            'block_a': {'hash': conflict[0], 'header': json.loads(conflict[1]), 'signature': json.loads(conflict[2])},
                            'block_b': {'hash': bhash, 'header': header, 'signature': prop_sig},
                        }
                        conn.execute(
                            'INSERT INTO equivocations (detected_at, height, validator_pubkey, hash_a, hash_b, evidence_json) VALUES (?,?,?,?,?,?)',
                            (now_ts, h, proposer_pk, conflict[0], bhash, _canonical(evidence).decode('utf-8')),
                        )
                        conn.commit()
                        equivocations_detected += 1
                        raise PermissionError(f'validator equivocation (double-sign) detected at height {h} by {proposer_pk[:16]}')

                    # 6. Verify multi-validator BFT/PoS commit attestations & quorum
                    valid_committers = set()
                    for c_env in commits:
                        spk, _ = _verify_commit_envelope(c_env, c_name, h, bhash, prev_hash)
                        sfp = _sha256(spk.encode('utf-8'))
                        if spk in cons['revoked'] or sfp in cons['revoked']:
                            raise PermissionError(f'revoked validator commit signature at height {h}')
                        if cons['strict_multi_validator'] and spk not in cons['validators']:
                            raise PermissionError(f'unauthorized commit signer {spk[:16]} at height {h}')
                        valid_committers.add(spk)

                    if proposer_pk not in valid_committers and not commits:
                        raise ValueError(f'block at height {h} has no commit signatures')
                    if cons['strict_multi_validator'] and len(valid_committers) < cons['quorum']:
                        raise PermissionError(
                            f"insufficient validator quorum at height {h}: got {len(valid_committers)}, need {cons['quorum']}"
                        )

                    # 7. Verify non-forged PoS stake weight accumulation
                    earned_weight = int(sum(cons['validators'].get(pk, 100) for pk in valid_committers))
                    expected_weight = int(round(parent_weight)) + earned_weight
                    claimed_weight = int(header.get('total_weight', 0))
                    if claimed_weight != expected_weight:
                        raise ValueError(
                            f'forged total_weight at height {h}: claimed={claimed_weight}, expected={expected_weight}'
                        )
                    verified_weight = float(expected_weight)
                    vset_hash = str(header.get('validator_set_hash', ''))

                # 8. Verify every transaction's hash, Ed25519 signature, and sender authorization
                verified_txs = []
                for th in tx_hashes:
                    t = tx_by_hash.get(th)
                    if t is None:
                        raise ValueError(f'missing transaction {th} referenced by block {h}')
                    computed_th = _sha256(_canonical({
                        'type': t['type'],
                        'timestamp': int(t['timestamp']),
                        'public_key': t['public_key'],
                        'data': t['data'],
                    }))
                    if computed_th != th:
                        raise ValueError(f'forged transaction hash {th}')
                    parsed_data = json.loads(t['data'])
                    if not isinstance(parsed_data, dict) or 'signature_envelope' not in parsed_data:
                        raise ValueError(f'missing transaction signature envelope at {th}')
                    env = parsed_data['signature_envelope']
                    tx_pk = str(env.get('public_key', '')).strip().lower()
                    if tx_pk != str(t['public_key']).strip().lower():
                        raise ValueError(f'transaction public_key mismatch at {th}')
                    security.verify(env, tx_pk, TX_DOMAIN)
                    tx_fp = _sha256(tx_pk.encode('utf-8'))
                    if tx_pk in cons['revoked'] or tx_fp in cons['revoked']:
                        raise PermissionError(f'revoked transaction publisher at {th}')
                    if cons['strict_multi_validator'] and tx_pk not in cons['publishers'] and tx_pk not in cons['validators']:
                        raise PermissionError(f'unauthorized transaction publisher {tx_pk[:16]} at {th}')
                    verified_txs.append(t)

                # Store block & transactions in block_store / tx_store
                for t in verified_txs:
                    conn.execute(
                        'INSERT OR IGNORE INTO tx_store (hash, type, timestamp, data, public_key) VALUES (?,?,?,?,?)',
                        (t['hash'], t['type'], int(t['timestamp']), t['data'], t['public_key']),
                    )
                conn.execute(
                    '''INSERT INTO block_store
                       (hash, height, previous_hash, timestamp, validator, proposer_pubkey, total_weight,
                        tx_root, validator_set_hash, transactions, header_json, proposer_sig_json, commits_json, is_canonical)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)''',
                    (
                        bhash, h, prev_hash, block_ts, proposer_pk[:32], proposer_pk, verified_weight,
                        tx_root, vset_hash, json.dumps(tx_hashes),
                        _canonical(header or {}).decode('utf-8'),
                        _canonical(prop_sig or {}).decode('utf-8'),
                        _canonical(commits).decode('utf-8'),
                    ),
                )
                conn.execute('INSERT OR IGNORE INTO validators (id, status) VALUES (?, ?)', (proposer_pk[:32], 'active'))

                # 9. Apply deterministic fork choice against canonical tip
                cur_tip = conn.execute('SELECT height, hash, total_weight FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
                tip_h, tip_hash, tip_weight = int(cur_tip[0]), str(cur_tip[1]), float(cur_tip[2] or 0.0)
                became_canonical = False
                if prev_hash == tip_hash:
                    for t in verified_txs:
                        conn.execute(
                            'INSERT OR IGNORE INTO transactions (hash, type, timestamp, block_height, data, public_key) VALUES (?,?,?,?,?,?)',
                            (t['hash'], t['type'], int(t['timestamp']), h, t['data'], t['public_key']),
                        )
                    conn.execute(
                        'INSERT INTO blocks (height, hash, previous_hash, timestamp, validator, total_weight, transactions) VALUES (?,?,?,?,?,?,?)',
                        (h, bhash, prev_hash, block_ts, proposer_pk[:32], verified_weight, json.dumps(tx_hashes)),
                    )
                    conn.execute('UPDATE block_store SET is_canonical=1 WHERE hash=?', (bhash,))
                    became_canonical = True
                elif _canonical_wins(verified_weight, h, bhash, tip_weight, tip_h, tip_hash):
                    rinfo = _reorg_canonical_locked(conn, bhash, tip_hash, tip_weight, verified_weight, 'heavier_verified_fork')
                    if rinfo['reorged']:
                        reorged += 1
                        became_canonical = True
                    elif rinfo['finality_protected']:
                        finality_rejected += 1
                else:
                    conn.execute(
                        '''INSERT INTO fork_events
                           (detected_at, ancestor_height, old_tip_hash, new_tip_hash, old_weight, new_weight, action, reason)
                           VALUES (?,?,?,?,?,?,?,?)''',
                        (now_ts, h - 1, tip_hash, bhash, tip_weight, verified_weight, 'side_branch_retained', 'lower_weight_or_tiebreaker'),
                    )

                if became_canonical and _is_supermajority_finalized(valid_committers, cons):
                    if h > int(_get_meta(conn, 'finalized_height', '0') or '0'):
                        _set_meta(conn, 'finalized_height', str(h))
                        _set_meta(conn, 'finalized_hash', bhash)

                imported += 1

            conn.commit()
            tip = conn.execute('SELECT height, hash, total_weight FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
            fin_h = int(_get_meta(conn, 'finalized_height', '0') or '0')
    return {
        'chain': c_name,
        'imported_blocks': imported,
        'reorg_count': reorged,
        'finality_rejected_forks': finality_rejected,
        'equivocations_detected': equivocations_detected,
        'tip_height': int(tip[0]),
        'tip_hash': str(tip[1]),
        'tip_weight': float(tip[2] or 0.0),
        'finalized_height': fin_h,
    }


def sync_from_peer(data_dir, peer_base_url, chain=None):
    """Fetch new blocks from a peer Zhicang node strictly through privacy.py anonymous routing."""
    c_name = chain or explorer.default_chain()
    st = status(data_dir, c_name)
    # Request from finalized_height so competing forks above finality can be discovered & resolved
    start_h = max(0, int(st.get('finalized_height', 0)))
    url = peer_base_url.rstrip('/') + f'/api/chain/export?chain={c_name}&from_height={start_h}&limit=100'
    raw = privacy.fetch_url(url, data_dir=data_dir, timeout=30)
    bundle = json.loads(raw.decode('utf-8'))
    return import_blocks(data_dir, bundle, chain=c_name)


def list_forks_and_equivocations(data_dir, chain=None):
    c_name = chain or explorer.default_chain()
    db_path = chain_db_path(data_dir, c_name)
    if not db_path.is_file():
        return {'chain': c_name, 'forks': [], 'equivocations': [], 'stored_blocks': 0, 'side_branch_blocks': 0}
    with contextlib.closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as conn:
        has_store = bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='block_store'").fetchone())
        if not has_store:
            return {'chain': c_name, 'forks': [], 'equivocations': [], 'stored_blocks': 0, 'side_branch_blocks': 0}
        forks = [
            {
                'id': r[0], 'detected_at': r[1], 'ancestor_height': r[2],
                'old_tip_hash': r[3], 'new_tip_hash': r[4], 'old_weight': r[5],
                'new_weight': r[6], 'action': r[7], 'reason': r[8],
            }
            for r in conn.execute('SELECT id, detected_at, ancestor_height, old_tip_hash, new_tip_hash, old_weight, new_weight, action, reason FROM fork_events ORDER BY id DESC LIMIT 50').fetchall()
        ]
        equivs = [
            {
                'id': r[0], 'detected_at': r[1], 'height': r[2],
                'validator_pubkey': r[3], 'hash_a': r[4], 'hash_b': r[5],
            }
            for r in conn.execute('SELECT id, detected_at, height, validator_pubkey, hash_a, hash_b FROM equivocations ORDER BY id DESC LIMIT 50').fetchall()
        ]
        total_b = conn.execute('SELECT count(*) FROM block_store').fetchone()[0]
        side_b = conn.execute('SELECT count(*) FROM block_store WHERE is_canonical=0').fetchone()[0]
    return {'chain': c_name, 'forks': forks, 'equivocations': equivs, 'stored_blocks': total_b, 'side_branch_blocks': side_b}


def status(data_dir, chain=None):
    c_name = chain or explorer.default_chain()
    db_path = chain_db_path(data_dir, c_name)
    if not db_path.is_file():
        return {'available': False, 'chain': c_name, 'engine': 'uninitialized', 'tip_height': 0}
    try:
        cons = _active_consensus_state(data_dir)
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as conn:
            tip = conn.execute('SELECT height, hash, timestamp, total_weight FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
            tx_count = conn.execute('SELECT count(*) FROM transactions').fetchone()[0]
            val_count = conn.execute("SELECT count(*) FROM validators WHERE status='active'").fetchone()[0]
            has_meta = bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='chain_meta'").fetchone())
            fin_h = int(_get_meta(conn, 'finalized_height', '0') or '0') if has_meta else 0
            fin_hash = _get_meta(conn, 'finalized_hash', '') if has_meta else ''
            has_forks = bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='fork_events'").fetchone())
            fork_cnt = conn.execute('SELECT count(*) FROM fork_events').fetchone()[0] if has_forks else 0
            equiv_cnt = conn.execute('SELECT count(*) FROM equivocations').fetchone()[0] if has_forks else 0
            return {
                'available': tip is not None,
                'chain': c_name,
                'engine': 'python-native-consensus-v2',
                'tip_height': int(tip[0]) if tip else 0,
                'tip_hash': str(tip[1]) if tip else '',
                'tip_timestamp': int(tip[2] or 0) if tip else 0,
                'tip_weight': float(tip[3] or 0.0) if tip else 0.0,
                'finalized_height': fin_h,
                'finalized_hash': fin_hash,
                'transactions': int(tx_count),
                'active_validators': int(val_count),
                'consensus_validators': len(cons['validators']),
                'consensus_quorum': cons['quorum'],
                'strict_multi_validator': cons['strict_multi_validator'],
                'fork_events': int(fork_cnt),
                'equivocations': int(equiv_cnt),
                'db_path': str(db_path),
            }
    except sqlite3.Error as exc:
        return {'available': False, 'chain': c_name, 'error': str(exc)}
