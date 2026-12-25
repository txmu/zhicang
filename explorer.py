"""Built-in read-only blockchain explorer reusing Ziokt ChainExplorer (default: SaveAnna)."""
import base64
import json
import os
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

_NATIVE = str(Path(__file__).resolve().parent / 'native')
if _NATIVE not in sys.path:
    sys.path.insert(0, _NATIVE)

from ziokt.explorer import ChainExplorer
from ziokt.protocol import ProtocolError

HEX = re.compile(r'^[0-9a-f]{64}$')


def corium_root(data_dir):
    override = os.getenv('ZC_CORIUM_ROOT', '').strip()
    if override:
        return Path(override)
    return Path(data_dir) / 'corium'


def default_chain():
    name = os.getenv('ZC_CHAIN', 'SaveAnna').strip() or 'SaveAnna'
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name):
        return 'SaveAnna'
    return name


def list_chains(data_dir):
    root = corium_root(data_dir) / 'var/lib/corix/networks'
    found = []
    if root.exists():
        for entry in sorted(root.iterdir()):
            if entry.is_dir() and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', entry.name):
                db = entry / 'blockchain/chain.db'
                if db.is_file():
                    found.append(entry.name)
    default = default_chain()
    if default in found:
        found.remove(default)
        found.insert(0, default)
    return {'default_chain': default, 'chains': found or [default]}


def _decode_catalog_tx(db_path, tx_hash):
    """Best-effort decode of a ziokt_content Zhicang catalog commitment."""
    try:
        with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
            db.execute('PRAGMA query_only=ON')
            row = db.execute(
                'SELECT type, data, public_key FROM transactions WHERE hash=?',
                (tx_hash,),
            ).fetchone()
            if not row or row[0] != 'ziokt_content':
                return None
            payload = json.loads(row[1])
            b64 = payload.get('data_base64', '')
            if not b64:
                return None
            decoded = json.loads(base64.b64decode(b64, validate=True))
            if isinstance(decoded, dict) and decoded.get('schema') == 'zhicang.catalog.v1':
                return {
                    'schema': decoded.get('schema'),
                    'chain': decoded.get('chain'),
                    'time': decoded.get('time'),
                    'records': decoded.get('records'),
                    'critical': decoded.get('critical'),
                    'size': decoded.get('size'),
                    'sha256': decoded.get('sha256'),
                    'btih': decoded.get('btih'),
                    'publisher': (row[2] or '').strip()[:64] + '...' if row[2] else '',
                }
    except Exception:
        return None
    return None


def list_catalogs(db_path, chain_name, limit=50):
    """List decoded Zhicang catalog commitments on the canonical chain (newest first)."""
    limit = max(1, min(int(limit), 200))
    items = []
    with closing(sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        rows = db.execute(
            """SELECT t.hash, t.block_height, t.timestamp, t.data, t.public_key, b.hash
               FROM transactions t JOIN blocks b ON b.height = t.block_height
               WHERE t.type = 'ziokt_content'
               ORDER BY t.block_height DESC, t.timestamp DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        for tx_hash, height, ts, raw_data, pub, block_hash in rows:
            try:
                b64 = json.loads(raw_data).get('data_base64', '')
                decoded = json.loads(base64.b64decode(b64, validate=True))
                if isinstance(decoded, dict) and decoded.get('schema') == 'zhicang.catalog.v1':
                    items.append({
                        'tx': tx_hash,
                        'height': height,
                        'block': block_hash,
                        'timestamp': ts,
                        'chain': decoded.get('chain', chain_name),
                        'time': decoded.get('time'),
                        'records': decoded.get('records'),
                        'critical': decoded.get('critical'),
                        'size': decoded.get('size'),
                        'sha256': decoded.get('sha256'),
                        'btih': decoded.get('btih'),
                        'publisher': (pub or '').strip()[:48] + '...' if pub else '',
                    })
            except Exception:
                continue
    return {'network_id': chain_name, 'count': len(items), 'catalogs': items}


def query(data_dir, raw_url):
    """Proxy explorer requests to native Ziokt ChainExplorer defaulting to SaveAnna."""
    route = urlsplit(raw_url)
    params = parse_qs(route.query, keep_blank_values=True)
    chain = params.pop('chain', [default_chain()])[0]
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', chain):
        raise ProtocolError('INVALID_REQUEST', 'invalid chain identifier')
    if route.path == '/api/explorer/chains':
        return list_chains(data_dir)
    root = corium_root(data_dir).resolve()
    exp = ChainExplorer(root, chain)
    if route.path == '/api/explorer/catalogs':
        raw_lim = params.get('limit', ['50'])
        if len(raw_lim) != 1 or not raw_lim[0].isascii() or not raw_lim[0].isdecimal():
            raise ProtocolError('INVALID_REQUEST', 'bounded numeric limit required')
        return list_catalogs(exp.path, chain, limit=int(raw_lim[0]))
    # Rebuild query without 'chain' param for Ziokt ChainExplorer
    clean_query = '&'.join(f'{k}={v[0]}' for k, v in params.items() if len(v) == 1)
    clean_url = route.path + ('?' + clean_query if clean_query else '')
    result = exp.query(clean_url)
    # Enrich single transaction view with decoded Zhicang catalog commitment metadata
    if route.path.startswith('/api/explorer/transaction/') and 'transaction' in result:
        tx_hash = route.path.rsplit('/', 1)[1]
        if HEX.fullmatch(tx_hash):
            catalog = _decode_catalog_tx(exp.path, tx_hash)
            if catalog is not None:
                result['catalog_commitment'] = catalog
    return result
