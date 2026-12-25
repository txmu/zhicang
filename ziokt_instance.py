"""Unified Ziokt Instance Runtime: every standalone Zhicang install is a full Ziokt node.

Wires all bundled Ziokt components cleanly across Linux, Windows, macOS, and BSD:
- PQ Identity & ZSA Trust (ziokt.pq_policy + ziokt.security)
- Content Fabric + SafeFS (ziokt.content_fabric + ziokt.safefs)
- UFS + ANO (confined local files + ziokt.ano authorization)
- DCPM (ziokt.dcpm_strata signed package staging)
- Corium / SaveAnna Chain + ChainExplorer (chain_node + ziokt.explorer)
- Cross-Platform CBB Signed Community Bulletin Board (Ed25519 signed messages)
- Cross-Platform TNS / Peer Overlay Discovery (native ETP or portable Python TNS)
- Privacy Carriers (ziokt.tor_control + ziokt.i2p + privacy.py)
"""
import hashlib
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE / 'native') not in sys.path:
    sys.path.insert(0, str(HERE / 'native'))

import chain_node
import elephant
import governance
import platform_compat
import privacy
from ziokt import security

CBB_DOMAIN = 'Ziokt/Zhicang/cbb/v1'
lock = threading.Lock()


def cbb_path(data_dir):
    return Path(data_dir) / 'cbb' / 'messages.json'


def tns_registry_path(data_dir):
    return Path(data_dir) / 'tns' / 'peers.json'


def pq_identity_path(data_dir):
    return Path(data_dir) / 'private' / 'node-pq.json'


def _ensure_pq_identity(data_dir):
    """Create or load a persistent per-instance Ziokt PQ identity (falls back gracefully if OpenSSL lacks ML-DSA)."""
    p = pq_identity_path(data_dir)
    if p.is_file():
        try:
            doc = json.loads(p.read_bytes())
            return {
                'ready': True,
                'scheme': doc.get('scheme', 'ed25519'),
                'node_id': doc.get('node_id', ''),
                'public_key': doc.get('public_key', ''),
                'pq_enabled': bool(doc.get('pq_enabled')),
            }
        except (OSError, ValueError):
            pass

    kfile = Path(data_dir) / 'private' / 'instance.key'
    if not kfile.is_file():
        kfile.parent.mkdir(parents=True, exist_ok=True)
        kfile.write_bytes(os.urandom(32))
        platform_compat.safe_chmod(kfile, 0o600)
    ed_pub = security.sign({}, kfile.read_bytes(), 'Ziokt/Zhicang/id-probe/v1')['public_key']

    pq_enabled = False
    node_id = hashlib.sha256(('ziokt-node:' + ed_pub).encode()).hexdigest()
    scheme = 'Ed25519'
    try:
        from dataclasses import asdict
        from ziokt.pq_policy import Policy, create_credential
        now = int(time.time())
        pol = Policy('SaveAnna', 1, 'PQ Standard')
        cred, _pq_priv, _ed_priv = create_credential(pol, 'node', 'zhicang-instance', now - 60, now + 5 * 365 * 86400)
        pq_enabled = True
        node_id = cred.id
        scheme = 'ML-DSA-65 + Ed25519 (PQ Standard)'
        # Store only public credential metadata (never leak private keys in node-pq.json)
        pub_doc = {
            'scheme': scheme,
            'node_id': node_id,
            'public_key': ed_pub,
            'pq_enabled': True,
            'credential': asdict(cred),
            'created_at': now,
        }
    except Exception:
        pub_doc = {
            'scheme': scheme,
            'node_id': node_id,
            'public_key': ed_pub,
            'pq_enabled': False,
            'created_at': int(time.time()),
        }

    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(pub_doc, sort_keys=True, separators=(',', ':')).encode('utf-8'))
        tmp.replace(p)
    except OSError:
        pass
    return {
        'ready': True,
        'scheme': pub_doc['scheme'],
        'node_id': pub_doc['node_id'],
        'public_key': pub_doc['public_key'],
        'pq_enabled': pub_doc['pq_enabled'],
    }


def cbb_list(data_dir, limit=50):
    p = cbb_path(data_dir)
    if not p.is_file():
        return []
    try:
        rows = json.loads(p.read_bytes())
        return rows[-max(1, min(int(limit), 200)):] if isinstance(rows, list) else []
    except (OSError, ValueError):
        return []


def cbb_post(data_dir, topic, message, priv_key=None):
    """Post a cryptographically signed CBB bulletin message (cross-platform Ziokt CBB)."""
    if not isinstance(topic, str) or not topic.strip() or len(topic) > 64:
        raise ValueError('topic required (<=64 chars)')
    if not isinstance(message, str) or not message.strip() or len(message) > 2000:
        raise ValueError('message required (<=2000 chars)')
    key_bytes = priv_key if priv_key is not None else (Path(data_dir) / 'private' / 'instance.key').read_bytes()
    payload = {
        'id': 'cbb-' + secrets.token_hex(8),
        'topic': topic.strip(),
        'message': message.strip(),
        'ts': int(time.time()),
    }
    env = security.sign(payload, key_bytes, CBB_DOMAIN)
    security.verify(env, env['public_key'], CBB_DOMAIN)
    with lock:
        rows = cbb_list(data_dir, limit=200)
        rows.append(env)
        rows = rows[-200:]
        p = cbb_path(data_dir)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
        tmp.replace(p)
    return env


def cbb_import(data_dir, envelope):
    """Verify and import a peer's signed CBB bulletin message."""
    if not isinstance(envelope, dict) or not envelope.get('public_key'):
        raise ValueError('signed CBB envelope required')
    payload = security.verify(envelope, envelope['public_key'], CBB_DOMAIN)
    with lock:
        rows = cbb_list(data_dir, limit=200)
        if any(r.get('payload', {}).get('id') == payload.get('id') for r in rows):
            return {'imported': False, 'duplicate': True, 'id': payload.get('id')}
        rows.append(envelope)
        rows = rows[-200:]
        p = cbb_path(data_dir)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
        tmp.replace(p)
    return {'imported': True, 'duplicate': False, 'id': payload.get('id')}


def tns_peers(data_dir):
    """Cross-platform TNS / Onion / I2P peer discovery registry."""
    p = tns_registry_path(data_dir)
    peers = []
    if p.is_file():
        try:
            raw = json.loads(p.read_bytes())
            if isinstance(raw, list):
                peers = raw
        except (OSError, ValueError):
            pass
    return {
        'engine': 'native-etp-tns' if platform_compat.find_etp_binary(HERE) else 'portable-python-tns',
        'service_name': 'zhicang.etp',
        'peer_count': len(peers),
        'peers': peers[:50],
    }


def register_tns_peer(data_dir, name, endpoint, transport='tor_onion'):
    """Register a discoverable Zhicang / Ziokt peer endpoint (.onion, .b32.i2p, or URL)."""
    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        raise ValueError('invalid peer name')
    if not isinstance(endpoint, str) or not endpoint.strip() or len(endpoint) > 256:
        raise ValueError('invalid peer endpoint')
    if transport not in ('tor_onion', 'i2p_b32', 'etp', 'https'):
        raise ValueError('invalid transport')
    rec = {
        'name': name.strip(),
        'endpoint': endpoint.strip(),
        'transport': transport,
        'updated_at': int(time.time()),
    }
    with lock:
        cur = tns_peers(data_dir)['peers']
        cur = [x for x in cur if x.get('endpoint') != rec['endpoint']]
        cur.append(rec)
        p = tns_registry_path(data_dir)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(cur[-100:], ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
        tmp.replace(p)
    return rec


def bootstrap(data_dir):
    """Bootstrap all Ziokt instance subsystems symmetrically on Linux, Windows, macOS, and BSD."""
    pq_id = _ensure_pq_identity(data_dir)
    chain_info = chain_node.ensure_initialized(data_dir)
    gov_info = governance.status(data_dir)
    priv_info = privacy.public_summary(privacy.status(data_dir))
    el_info = elephant.status(data_dir)
    return {
        'ziokt_instance': True,
        'node_id': pq_id['node_id'],
        'identity': pq_id,
        'chain': chain_info,
        'governance': {'mode': gov_info['governance_mode'], 'quorum': gov_info['quorum_threshold']},
        'privacy': priv_info,
        'elephant': {'enabled': el_info['enabled'], 'effective_budget_bytes': el_info['effective_budget_bytes']},
    }


def status(data_dir, lib=None):
    """Return full live health matrix of this standalone Ziokt node instance."""
    pq_id = _ensure_pq_identity(data_dir)
    ch = chain_node.status(data_dir)
    gov = governance.status(data_dir)
    priv = privacy.status(data_dir)
    el = elephant.status(data_dir)
    tns = tns_peers(data_dir)
    cbb = cbb_list(data_dir, limit=20)
    books_count = 0
    fabric_pub = ''
    if lib is not None:
        try:
            books_count = len(lib.all('select id from books'))
            fabric_pub = lib.fabric.public
        except Exception:
            pass
    return {
        'schema': 'ziokt.zhicang.instance.v1',
        'standalone_ziokt_instance': True,
        'platform': platform_compat.capabilities(HERE),
        'node_identity': pq_id,
        'subsystems': {
            'pq_identity': {'active': True, 'scheme': pq_id['scheme'], 'pq_enabled': pq_id['pq_enabled']},
            'content_fabric_safefs': {'active': True, 'public': fabric_pub, 'archived_objects': books_count},
            'ufs_ano': {'active': True, 'io_mode': platform_compat.capabilities(HERE)['confined_io_mode']},
            'dcpm_strata': {'active': (HERE / 'assets' / 'volunteer.dcpm.json').is_file()},
            'corium_saveanna_chain': ch,
            'chain_explorer': {'active': ch.get('available', False), 'default_chain': ch.get('chain', 'SaveAnna')},
            'federated_governance': {
                'active': True,
                'mode': gov['governance_mode'],
                'quorum': gov['quorum_threshold'],
                'publishers': gov['active_publisher_count'],
                'validators': gov['active_validator_count'],
            },
            'cbb_bulletin': {'active': True, 'message_count': len(cbb)},
            'tns_discovery': tns,
            'privacy_overlay': privacy.public_summary(priv),
            'elephant_erasure_pool': {
                'active': el['enabled'],
                'shards': el['shard_count'],
                'stripes': el.get('stripe_count', 0),
                'effective_budget_bytes': el['effective_budget_bytes'],
            },
            'app_center_zsa': {'active': True, 'signed': (HERE / 'identity.json').is_file()},
        },
    }
