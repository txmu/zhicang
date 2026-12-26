"""Default fail-closed anonymity & reciprocal community multi-hop routing layer.

Default proxy mode (v1.4.1): Ziokt Community Multi-Hop Proxy (`ziokt_multihop`),
powered directly by Ziokt's native `peer_proxy` (2..4 nested TLS 1.3 MemoryBIO hops
with pinned certificate fingerprints) and `peer_directory` (signed community peer
discovery + ANO route admission).

Reciprocal Participation Principle:
  Every Zhicang user who uses `ziokt_multihop` automatically participates as a
  bounded, authenticated mTLS 1.3 relay node inside the Ziokt Community Multi-Hop
  network itself (holding zero community content keys), automatically advertising
  signed `ziokt.peer-advert.v1` records and relaying encrypted traffic for peers.
"""
import atexit
import datetime as dt
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import secrets
import select
import shutil
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE / 'native') not in sys.path:
    sys.path.insert(0, str(HERE / 'native'))

lock = threading.Lock()
_bridge_lock = threading.Lock()
_bridge_state = {'running': False, 'host': '127.0.0.1', 'port': 0, 'server': None, 'data_dir': None}
_relay_lock = threading.RLock()
_relays = {}  # resolved data_dir str -> live relay state dict

HEX64 = re.compile(r'^[0-9a-f]{64}$')
PEER_CARD_DOMAIN = 'Ziokt/Zhicang/multihop-peer-card/v1'

VALID_MODES = (
    'ziokt_multihop',
    'auto_onion',
    'tor_strict',
    'i2p_strict',
    'socks5',
    'clearnet_opt_in',
)

DEFAULTS = {
    'mode': 'ziokt_multihop',
    'allow_clearnet_fallback': False,
    'multihop_participate_as_relay': True,
    'multihop_relay_host': '127.0.0.1',
    'multihop_relay_port': 0,
    'multihop_relay_announce_host': '',
    'multihop_relay_max_connections': 16,
    'multihop_relay_max_bytes': 33554432,
    'multihop_relay_max_seconds': 60,
    'multihop_relay_allowed_networks': ['127.0.0.0/8'],
    'multihop_relay_targets': [],
    'multihop_hops': [],
    'multihop_discovery_config': '',
    'multihop_entry_carrier': None,
    'multihop_hop_count': 2,
    'multihop_deadline_seconds': 30,
    'multihop_fallback_to_onion': True,
    'multihop_socks_bridge_port': 0,
    'tor_socks_host': '127.0.0.1',
    'tor_socks_port': 9050,
    'tor_control_host': '127.0.0.1',
    'tor_control_port': 9051,
    'tor_control_cookie': '',
    'i2p_sam_host': '127.0.0.1',
    'i2p_sam_port': 7656,
    'i2p_http_host': '127.0.0.1',
    'i2p_http_port': 4444,
    'socks5_host': '127.0.0.1',
    'socks5_port': 0,
    'socks5_username': '',
    'socks5_password': '',
    'force_anonymous_bt': True,
    'remote_dns_only': True,
    'bind_loopback_when_anonymous': True,
}


class PrivacyBlockedError(PermissionError):
    """Raised when fail-closed anti-tracing or reciprocity policy blocks a connection."""


def _parse_bool(val):
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ('1', 'true', 'yes', 'on'):
            return True
        if low in ('0', 'false', 'no', 'off', ''):
            return False
    raise ValueError('expected boolean')


def _parse_port(val, allow_zero=False):
    if isinstance(val, bool) or not isinstance(val, (int, str)):
        raise ValueError('invalid port')
    p = int(val)
    lo = 0 if allow_zero else 1
    if p < lo or p > 65535:
        raise ValueError('port out of range')
    return p


def _parse_loopback_or_host(val, loopback_only=True):
    if not isinstance(val, str) or not val.strip():
        raise ValueError('invalid host')
    host = val.strip()
    if loopback_only:
        if host != 'localhost':
            ip = ipaddress.ip_address(host)
            if not ip.is_loopback:
                raise ValueError('proxy host must be loopback for safety')
    return host


def _validate_multihop_hops(hops):
    if hops is None:
        return []
    if not isinstance(hops, list):
        raise ValueError('multihop_hops must be a list')
    if len(hops) == 0:
        return []
    if not 2 <= len(hops) <= 4:
        raise ValueError('multihop_hops must be empty or contain 2..4 distinct community hops')
    from ziokt.peer_proxy import target_address, target_key
    cleaned = []
    seen = set()
    for hop in hops:
        if not isinstance(hop, dict) or not {'host', 'port', 'tls_config'} <= set(hop):
            raise ValueError('each multihop entry requires host, port, tls_config')
        extra = set(hop) - {'host', 'port', 'tls_config', 'server_fingerprint'}
        if extra:
            raise ValueError(f'unexpected multihop hop keys: {sorted(extra)}')
        host, port = target_address(hop['host'], int(hop['port']))
        ck = target_key(host, port)
        if ck in seen:
            raise ValueError('duplicate hop in multihop_hops rejected')
        seen.add(ck)
        tls_cfg = hop['tls_config']
        if not isinstance(tls_cfg, str) or not Path(tls_cfg).is_absolute() or '..' in Path(tls_cfg).parts:
            raise ValueError('hop tls_config must be a clean absolute path')
        entry = {'host': host, 'port': port, 'tls_config': tls_cfg}
        if 'server_fingerprint' in hop and hop['server_fingerprint']:
            fp = str(hop['server_fingerprint']).strip().lower()
            if not HEX64.fullmatch(fp):
                raise ValueError('hop server_fingerprint must be 64-hex SHA-256')
            entry['server_fingerprint'] = fp
        cleaned.append(entry)
    return cleaned


def _validate_relay_targets(targets):
    if targets is None:
        return []
    if not isinstance(targets, list) or len(targets) > 64:
        raise ValueError('multihop_relay_targets must be a list of at most 64 targets')
    from ziokt.peer_proxy import target_address, target_key
    cleaned = []
    seen = set()
    for t in targets:
        if not isinstance(t, dict) or not {'host', 'port'} <= set(t) or (set(t) - {'host', 'port', 'carrier'}):
            raise ValueError('each relay target requires {host, port[, carrier]}')
        host, port = target_address(t['host'], int(t['port']))
        ck = target_key(host, port)
        if ck in seen:
            continue
        seen.add(ck)
        entry = {'host': host, 'port': port}
        if t.get('carrier') is not None:
            from ziokt.carrier import validate_carrier
            validate_carrier(t['carrier'], host)
            entry['carrier'] = t['carrier']
        cleaned.append(entry)
    return cleaned


def _validate_allowed_networks(nets):
    if nets is None:
        return []
    if not isinstance(nets, (list, tuple)) or len(nets) > 8:
        raise ValueError('multihop_relay_allowed_networks must contain at most 8 CIDR subnets')
    cleaned = []
    for item in nets:
        if not isinstance(item, str):
            raise ValueError('CIDR network string required')
        net = str(ipaddress.ip_network(item.strip(), strict=True))
        if net not in cleaned:
            cleaned.append(net)
    return cleaned


def _validate_abs_optional_path(val, field_name):
    if val is None or val == '':
        return ''
    if not isinstance(val, str) or len(val) > 512:
        raise ValueError(f'invalid {field_name}')
    p = Path(val.strip())
    if not p.is_absolute() or '..' in p.parts:
        raise ValueError(f'{field_name} must be an absolute path without traversal')
    return str(p)


def _resolve_root(data_dir=None) -> Path:
    return (Path(data_dir) if data_dir is not None else Path(os.getenv('ZC_DATA', '/var/lib/zhicang'))).resolve()


def config_path(data_dir=None):
    override = os.getenv('ZC_PRIVACY_FILE', '').strip()
    if override:
        return Path(override)
    base = Path(data_dir) if data_dir is not None else Path(os.getenv('ZC_DATA', '/var/lib/zhicang'))
    return base / 'private' / 'privacy.json'


def env_defaults():
    cfg = dict(DEFAULTS)
    cfg['multihop_hops'] = []
    cfg['multihop_relay_allowed_networks'] = list(DEFAULTS['multihop_relay_allowed_networks'])
    cfg['multihop_relay_targets'] = []
    mode = os.getenv('ZC_PRIVACY_MODE', '').strip().lower()
    if mode:
        if mode not in VALID_MODES:
            raise ValueError(f'invalid ZC_PRIVACY_MODE: {mode}')
        cfg['mode'] = mode
    clear = os.getenv('ZC_ALLOW_CLEARNET', '').strip()
    if clear:
        cfg['allow_clearnet_fallback'] = _parse_bool(clear)
    part = os.getenv('ZC_MULTIHOP_PARTICIPATE_RELAY', '').strip()
    if part:
        cfg['multihop_participate_as_relay'] = _parse_bool(part)
    rhost = os.getenv('ZC_MULTIHOP_RELAY_HOST', '').strip()
    if rhost:
        from ziokt.peer_proxy import address
        cfg['multihop_relay_host'] = address(rhost, 0, listening=True)[0]
    if os.getenv('ZC_MULTIHOP_RELAY_PORT'):
        cfg['multihop_relay_port'] = _parse_port(os.getenv('ZC_MULTIHOP_RELAY_PORT'), allow_zero=True)
    ahost = os.getenv('ZC_MULTIHOP_RELAY_ANNOUNCE_HOST', '').strip()
    if ahost:
        from ziokt.peer_proxy import target_address
        cfg['multihop_relay_announce_host'] = target_address(ahost, 1)[0]
    disc = os.getenv('ZC_MULTIHOP_DISCOVERY', '').strip()
    if disc:
        cfg['multihop_discovery_config'] = _validate_abs_optional_path(disc, 'ZC_MULTIHOP_DISCOVERY')
    hops_file = os.getenv('ZC_MULTIHOP_HOPS_FILE', '').strip()
    if hops_file:
        p = Path(_validate_abs_optional_path(hops_file, 'ZC_MULTIHOP_HOPS_FILE'))
        if p.is_file():
            cfg['multihop_hops'] = _validate_multihop_hops(json.loads(p.read_bytes()))
    if os.getenv('ZC_MULTIHOP_HOP_COUNT'):
        hc = int(os.getenv('ZC_MULTIHOP_HOP_COUNT'))
        if not 2 <= hc <= 4:
            raise ValueError('ZC_MULTIHOP_HOP_COUNT must be 2..4')
        cfg['multihop_hop_count'] = hc
    if os.getenv('ZC_TOR_SOCKS_PORT'):
        cfg['tor_socks_port'] = _parse_port(os.getenv('ZC_TOR_SOCKS_PORT'))
    if os.getenv('ZC_I2P_SAM_PORT'):
        cfg['i2p_sam_port'] = _parse_port(os.getenv('ZC_I2P_SAM_PORT'))
    if os.getenv('ZC_SOCKS5_PORT'):
        cfg['socks5_port'] = _parse_port(os.getenv('ZC_SOCKS5_PORT'), allow_zero=True)
    if os.getenv('ZC_SOCKS5_HOST'):
        cfg['socks5_host'] = os.getenv('ZC_SOCKS5_HOST').strip()
    return cfg


def validate(updates, base=None):
    if not isinstance(updates, dict):
        raise ValueError('privacy config must be an object')
    cfg = dict(env_defaults() if base is None else base)
    for k, v in updates.items():
        if k not in DEFAULTS:
            raise ValueError(f'unknown privacy key: {k}')
        if k == 'mode':
            if v not in VALID_MODES:
                raise ValueError(f'mode must be one of {VALID_MODES}')
            cfg[k] = v
        elif k in (
            'allow_clearnet_fallback',
            'force_anonymous_bt',
            'remote_dns_only',
            'bind_loopback_when_anonymous',
            'multihop_fallback_to_onion',
            'multihop_participate_as_relay',
        ):
            cfg[k] = _parse_bool(v)
        elif k == 'multihop_relay_host':
            from ziokt.peer_proxy import address
            cfg[k] = address(str(v).strip(), 0, listening=True)[0]
        elif k == 'multihop_relay_port':
            cfg[k] = _parse_port(v, allow_zero=True)
        elif k == 'multihop_relay_announce_host':
            s = '' if v is None else str(v).strip()
            if s:
                from ziokt.peer_proxy import target_address
                s = target_address(s, 1)[0]
            cfg[k] = s
        elif k == 'multihop_relay_max_connections':
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError('invalid multihop_relay_max_connections')
            n = int(v)
            if not 1 <= n <= 32:
                raise ValueError('multihop_relay_max_connections must be 1..32')
            cfg[k] = n
        elif k == 'multihop_relay_max_bytes':
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError('invalid multihop_relay_max_bytes')
            n = int(v)
            if not 1024 <= n <= 128 * 1024 * 1024:
                raise ValueError('multihop_relay_max_bytes must be 1024..134217728')
            cfg[k] = n
        elif k == 'multihop_relay_max_seconds':
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError('invalid multihop_relay_max_seconds')
            n = int(v)
            if not 1 <= n <= 120:
                raise ValueError('multihop_relay_max_seconds must be 1..120')
            cfg[k] = n
        elif k == 'multihop_relay_allowed_networks':
            cfg[k] = _validate_allowed_networks(v)
        elif k == 'multihop_relay_targets':
            cfg[k] = _validate_relay_targets(v)
        elif k == 'multihop_hops':
            cfg[k] = _validate_multihop_hops(v)
        elif k == 'multihop_discovery_config':
            cfg[k] = _validate_abs_optional_path(v, k)
        elif k == 'multihop_entry_carrier':
            if v is not None and (not isinstance(v, dict) or v.get('kind') not in {'tor-socks5', 'i2p-sam', 'shadow6-stream'}):
                raise ValueError('multihop_entry_carrier must be None or a reviewed tor-socks5/i2p-sam/shadow6-stream carrier')
            cfg[k] = v
        elif k == 'multihop_hop_count':
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError('invalid multihop_hop_count')
            hc = int(v)
            if not 2 <= hc <= 4:
                raise ValueError('multihop_hop_count must be 2..4')
            cfg[k] = hc
        elif k == 'multihop_deadline_seconds':
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError('invalid multihop_deadline_seconds')
            dl = int(v)
            if not 1 <= dl <= 120:
                raise ValueError('multihop_deadline_seconds must be 1..120')
            cfg[k] = dl
        elif k in ('tor_socks_port', 'tor_control_port', 'i2p_sam_port', 'i2p_http_port'):
            cfg[k] = _parse_port(v, allow_zero=False)
        elif k in ('socks5_port', 'multihop_socks_bridge_port'):
            cfg[k] = _parse_port(v, allow_zero=True)
        elif k in ('tor_socks_host', 'tor_control_host', 'i2p_sam_host', 'i2p_http_host'):
            cfg[k] = _parse_loopback_or_host(v, loopback_only=True)
        elif k == 'socks5_host':
            cfg[k] = _parse_loopback_or_host(v, loopback_only=False)
        elif k in ('tor_control_cookie', 'socks5_username', 'socks5_password'):
            if not isinstance(v, str) or len(v) > 512:
                raise ValueError(f'invalid {k}')
            cfg[k] = v.strip()
    return cfg


def load(data_dir=None, path=None):
    base = env_defaults()
    target = Path(path) if path is not None else config_path(data_dir)
    if not target.exists():
        return base
    try:
        return validate(json.loads(target.read_bytes()), base=base)
    except (OSError, ValueError):
        return base


def save(updates, data_dir=None, path=None):
    target = Path(path) if path is not None else config_path(data_dir)
    with lock:
        merged = validate(updates, base=load(data_dir=data_dir, path=target))
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(merged, sort_keys=True, separators=(',', ':')).encode('utf-8'))
        if target.parent.name != 'private':
            try:
                target.parent.chmod(0o755)
                tmp.chmod(0o644)
            except OSError:
                pass
        tmp.replace(target)
    return status(data_dir=data_dir, path=target)


# ---------------------------------------------------------------------------
# Reciprocal Ziokt Community Multi-Hop Relay & PeerDirectory Mesh
# ---------------------------------------------------------------------------

def _ensure_private_dir(path: Path) -> Path:
    from ziokt.protocol import make_private
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    make_private(path)
    return path


def _write_private_bytes(path: Path, data: bytes) -> Path:
    from ziokt.protocol import make_private
    _ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix='.mh-')
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as f:
            make_private(tmp)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        make_private(path)
    finally:
        tmp.unlink(missing_ok=True)
    return path


def _evict_cached_directory(disc_path):
    try:
        from ziokt import peer_directory
        key = str(disc_path)
        with peer_directory._cache_lock:
            entry = peer_directory._directories.pop(key, None)
            if entry is not None:
                try:
                    entry[1].close()
                except Exception:
                    pass
    except Exception:
        pass


def _pick_free_port(host='127.0.0.1'):
    fam = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def multihop_dir(data_dir=None) -> Path:
    return _resolve_root(data_dir) / 'private' / 'multihop'


def _load_peers_list(mh_dir: Path) -> list:
    p = mh_dir / 'peers.json'
    if not p.is_file():
        return []
    try:
        raw = json.loads(p.read_bytes())
        return raw if isinstance(raw, list) else []
    except (OSError, ValueError):
        return []


def _load_shared_mesh(mh_dir: Path):
    p = mh_dir / 'community-mesh.json'
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_bytes())
        return doc if isinstance(doc, dict) and doc.get('policy') and doc.get('owner') else None
    except (OSError, ValueError):
        return None


def _desired_sans(bind_host: str, announce_host: str):
    from cryptography import x509
    ips = {ipaddress.ip_address('127.0.0.1'), ipaddress.ip_address('::1')}
    dns = set()
    for h in (bind_host, announce_host):
        if not h or h in ('0.0.0.0', '::'):
            continue
        try:
            ips.add(ipaddress.ip_address(h))
        except ValueError:
            dns.add(h)
    entries = [x509.IPAddress(ip) for ip in sorted(ips, key=str)]
    entries += [x509.DNSName(d) for d in sorted(dns)]
    return entries, ips, dns


def _cert_covers_sans(cert, ips, dns) -> bool:
    from cryptography import x509
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    cur_ips = set(san.get_values_for_type(x509.IPAddress))
    cur_dns = set(san.get_values_for_type(x509.DNSName))
    return ips.issubset(cur_ips) and dns.issubset(cur_dns)


def _rebuild_ca_bundle(mh_dir: Path, ca_self_pem: bytes, peers: list, shared_mesh) -> Path:
    seen = []
    for raw in [ca_self_pem] + list((shared_mesh or {}).get('ca_pems') or []) + [p.get('ca_pem', '') for p in peers]:
        txt = raw.decode('ascii') if isinstance(raw, bytes) else str(raw or '')
        txt = txt.strip()
        if not txt:
            continue
        # Split concatenated PEM blocks cleanly
        blocks = re.findall(r'-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----', txt)
        for blk in blocks:
            norm = blk.strip() + '\n'
            if norm not in seen:
                seen.append(norm)
    bundle = ''.join(seen).encode('ascii')
    if len(bundle) > 65536:
        raise ValueError('CA bundle exceeds Ziokt 64 KiB TLS trust budget')
    return _write_private_bytes(mh_dir / 'ca-bundle.pem', bundle)


def ensure_multihop_relay_material(data_dir=None, cfg=None):
    """Auto-provision persistent Ed25519 + mTLS 1.3 credentials for this node's community relay."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from ziokt import security

    c = load(data_dir=data_dir) if cfg is None else cfg
    root = _resolve_root(data_dir)
    _ensure_private_dir(root / 'private')
    mh = _ensure_private_dir(root / 'private' / 'multihop')

    # 1. Persistent Ed25519 signing key for ziokt.peer-advert.v1 & Peer Cards
    skey_path = mh / 'relay-signing.key'
    if not skey_path.is_file():
        _write_private_bytes(skey_path, os.urandom(32))
    signing_key = skey_path.read_bytes()
    public_key = security.sign({}, signing_key, 'Ziokt/peer-discovery/v1')['public_key']

    # 2. Persistent local ECDSA P-256 CA
    ca_key_path = mh / 'ca.key'
    ca_self_path = mh / 'ca-self.pem'
    now = dt.datetime.now(dt.timezone.utc)
    if ca_key_path.is_file() and ca_self_path.is_file():
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate(ca_self_path.read_bytes())
    else:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'Zhicang-Relay-CA-{public_key[:12]}')])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=10))
            .not_valid_after(now + dt.timedelta(days=365 * 5))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        _write_private_bytes(ca_key_path, ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        _write_private_bytes(ca_self_path, ca_cert.public_bytes(serialization.Encoding.PEM))

    # 3. Persistent TLS 1.3 leaf cert with accurate SANs
    bind_host = c.get('multihop_relay_host', '127.0.0.1')
    announce_host = c.get('multihop_relay_announce_host') or ('127.0.0.1' if bind_host in ('0.0.0.0', '::') else bind_host)
    san_entries, ips, dns = _desired_sans(bind_host, announce_host)
    cert_path = mh / 'relay.crt'
    key_path = mh / 'relay.key'
    need_leaf = True
    leaf_cert = None
    if cert_path.is_file() and key_path.is_file():
        try:
            leaf_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            if _cert_covers_sans(leaf_cert, ips, dns):
                need_leaf = False
        except Exception:
            need_leaf = True
    if need_leaf:
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'zhicang-relay-{public_key[:16]}')])
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_name)
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=10))
            .not_valid_after(now + dt.timedelta(days=365 * 5))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        _write_private_bytes(key_path, leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        _write_private_bytes(cert_path, leaf_cert.public_bytes(serialization.Encoding.PEM))

    cert_fp = hashlib.sha256(leaf_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    peers = _load_peers_list(mh)
    shared_mesh = _load_shared_mesh(mh)
    ca_bundle_path = _rebuild_ca_bundle(mh, ca_self_path.read_bytes(), peers, shared_mesh)

    return {
        'dir': mh,
        'public_key': public_key,
        'signing_key_path': str(skey_path),
        'cert_path': str(cert_path),
        'key_path': str(key_path),
        'ca_self_path': str(ca_self_path),
        'ca_bundle_path': str(ca_bundle_path),
        'cert_fingerprint': cert_fp,
        'peers': peers,
        'shared_mesh': shared_mesh,
    }


def _sync_local_policy_file(mh_dir: Path, signing_key: bytes, self_pub: str, peers: list, shared_mesh):
    from ziokt.community import create_policy, policy_document
    from ziokt.protocol import encoded

    if shared_mesh is not None:
        pol_path = mh_dir / 'community-policy.json'
        pol_env = shared_mesh['policy']
        owner = shared_mesh['owner']
        doc = policy_document(pol_env, owner)
        raw = encoded(pol_env)
        if not pol_path.is_file() or pol_path.read_bytes() != raw:
            _write_private_bytes(pol_path, raw)
        return str(pol_path), owner, doc['community_id']

    pol_path = mh_dir / 'policy.json'
    desired_members = {self_pub: ['discover']}
    for p in peers:
        pk = p.get('public_key', '')
        if HEX64.fullmatch(pk):
            desired_members[pk] = ['discover']

    prev_epoch = -1
    if pol_path.is_file():
        try:
            existing_env = json.loads(pol_path.read_bytes())
            existing_doc = policy_document(existing_env, self_pub)
            prev_epoch = int(existing_doc['epoch'])
            if existing_doc['members'] == desired_members and existing_doc['community_id'] == 'saveanna-multihop':
                return str(pol_path), self_pub, 'saveanna-multihop'
        except Exception:
            prev_epoch = -1

    next_epoch = prev_epoch + 1 if prev_epoch >= 0 else 0
    # Also respect any higher epoch already recorded in PeerDirectory SQLite
    local_scope = hashlib.sha256(f'{self_pub}:saveanna-multihop'.encode('utf-8')).hexdigest()[:16]
    db_file = mh_dir / 'directories' / local_scope / 'peers.sqlite'
    if db_file.is_file():
        try:
            import sqlite3
            conn = sqlite3.connect(db_file)
            try:
                row = conn.execute('SELECT epoch FROM meta WHERE id=1').fetchone()
                if row and int(row[0]) >= next_epoch:
                    next_epoch = int(row[0]) + 1
            finally:
                conn.close()
        except Exception:
            pass

    pol_env = create_policy(signing_key, 'saveanna-multihop', desired_members, epoch=next_epoch, privacy='restricted')
    _write_private_bytes(pol_path, encoded(pol_env))
    return str(pol_path), self_pub, 'saveanna-multihop'


def _effective_allowed_networks(cfg_nets, hosts):
    nets = list(cfg_nets or [])
    for h in hosts:
        if not h or h.endswith(('.onion', '.i2p')):
            continue
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            continue
        if ip.is_global:
            continue
        if any(ip in ipaddress.ip_network(n, strict=True) for n in nets):
            continue
        if ip.is_loopback:
            cidr = '127.0.0.0/8' if ip.version == 4 else '::1/128'
        else:
            cidr = str(ipaddress.ip_network(f'{ip}/24' if ip.version == 4 else f'{ip}/64', strict=False))
        if cidr not in nets and len(nets) < 8:
            nets.append(cidr)
    return nets


def start_multihop_relay(data_dir=None, cfg=None, force=False):
    """Start this node's reciprocal Ziokt Community Multi-Hop relay (`ziokt.peer_proxy` + `PeerDirectory`).

    Every Zhicang user using `ziokt_multihop` automatically runs this bounded, mTLS 1.3
    authenticated relay (holding zero community content keys) and joins the community mesh.
    """
    from ziokt.peer_proxy import proxy_server
    from ziokt.protocol import encoded
    from ziokt.remote import tls_context

    root = _resolve_root(data_dir)
    rkey = str(root)
    c = load(data_dir=root) if cfg is None else cfg

    with _relay_lock:
        if not force and not c.get('multihop_participate_as_relay', True):
            return multihop_relay_status(root, cfg=c)
        if not force and c.get('mode') != 'ziokt_multihop':
            return multihop_relay_status(root, cfg=c)
        prev_port = 0
        if rkey in _relays and _relays[rkey].get('running'):
            if not force:
                return multihop_relay_status(root, cfg=c)
            prev_port = int(_relays[rkey].get('port') or 0)
            stop_multihop_relay(root)

        mat = ensure_multihop_relay_material(root, cfg=c)
        mh = mat['dir']
        signing_key = Path(mat['signing_key_path']).read_bytes()
        shared_mesh = mat['shared_mesh']
        peers = mat['peers']

        pol_path, owner_pub, community_id = _sync_local_policy_file(
            mh, signing_key, mat['public_key'], peers, shared_mesh
        )
        pol_doc = json.loads(Path(pol_path).read_bytes())['payload']
        policy_members = set(pol_doc['members'].keys())

        bind_host = c.get('multihop_relay_host', '127.0.0.1')
        announce_host = c.get('multihop_relay_announce_host') or ('127.0.0.1' if bind_host in ('0.0.0.0', '::') else bind_host)
        want_port = int(c.get('multihop_relay_port', 0) or 0)

        # Build allowed_networks covering announce_host + peer endpoints if local/LAN
        extra_hosts = [announce_host] + [p.get('host', '') for p in peers]
        if shared_mesh:
            extra_hosts += [b.get('host', '') for b in (shared_mesh.get('bootstrap') or [])]
        allowed_nets = _effective_allowed_networks(c.get('multihop_relay_allowed_networks'), extra_hosts)

        # Build bootstrap peers (up to 4 pinned shared-policy community members for live gossip)
        client_tls = {
            'certificate': mat['cert_path'],
            'private_key': mat['key_path'],
            'ca': mat['ca_bundle_path'],
        }
        bootstrap_candidates = list((shared_mesh or {}).get('bootstrap') or [])
        bootstrap = []
        seen_bp = set()
        for bp in bootstrap_candidates:
            pk = bp.get('public_key', '')
            if not HEX64.fullmatch(pk) or pk == mat['public_key'] or pk in seen_bp or pk not in policy_members:
                continue
            if len(bootstrap) >= 4:
                break
            bport = int(bp.get('port') or 0)
            if not 1 <= bport <= 65535:
                continue
            rcfg = {'schema': 'ziokt.remote.v1', **client_tls, 'host': bp['host'], 'port': bport}
            if bp.get('carrier'):
                rcfg['carrier'] = bp['carrier']
            rpath = _write_private_bytes(mh / f'bootstrap-{pk[:16]}.json', encoded(rcfg))
            bootstrap.append({
                'public_key': pk,
                'tls_config': str(rpath),
                'server_fingerprint': bp['server_fingerprint'],
            })
            seen_bp.add(pk)

        # Build trusted_clients & approved targets (up to 64 each)
        trusted_clients = [mat['cert_fingerprint']]
        for p in peers:
            fp = p.get('cert_fingerprint', '')
            if HEX64.fullmatch(fp) and fp not in trusted_clients and len(trusted_clients) < 64:
                trusted_clients.append(fp)
        for fp in (shared_mesh or {}).get('trusted_clients') or []:
            if HEX64.fullmatch(fp) and fp not in trusted_clients and len(trusted_clients) < 64:
                trusted_clients.append(fp)

        targets = []
        seen_t = set()
        raw_targets = (
            [{'host': p['host'], 'port': int(p['port'])} for p in peers if 1 <= int(p.get('port', 0)) <= 65535]
            + list((shared_mesh or {}).get('extra_targets') or [])
            + list(c.get('multihop_relay_targets') or [])
        )
        for t in raw_targets:
            tk = (t['host'], int(t['port']))
            if tk in seen_t or len(targets) >= 64:
                continue
            seen_t.add(tk)
            entry = {'host': t['host'], 'port': int(t['port'])}
            if t.get('carrier') is not None:
                entry['carrier'] = t['carrier']
            targets.append(entry)

        disc_path = mh / 'discovery.json'
        proxy_path = mh / 'proxy.json'
        dir_scope = hashlib.sha256(f'{owner_pub}:{community_id}'.encode('utf-8')).hexdigest()[:16]
        dir_root = _ensure_private_dir(_ensure_private_dir(mh / 'directories') / dir_scope)

        last_err = None
        srv = None
        actual_port = 0
        for attempt in range(4):
            port_try = want_port if want_port > 0 else (prev_port if (attempt == 0 and prev_port > 0) else _pick_free_port(bind_host))
            endpoints = [{'host': announce_host, 'port': port_try, 'fingerprint': mat['cert_fingerprint'], 'service': 'proxy'}]
            disc_cfg = {
                'schema': 'ziokt.discovery.v1',
                'enabled': True,
                'root': str(dir_root),
                'policy': pol_path,
                'owner': owner_pub,
                'signing_key': mat['signing_key_path'],
                'allowed_networks': allowed_nets,
                'native_bindings': {},
                'client_tls': client_tls,
                'hop_count': int(c.get('multihop_hop_count', 2)),
                'endpoints': endpoints,
                'bootstrap': bootstrap,
                'interval': 30,
            }
            _write_private_bytes(disc_path, encoded(disc_cfg))
            proxy_cfg = {
                'schema': 'ziokt.peer-proxy.v1',
                'enabled': True,
                'host': bind_host,
                'port': port_try,
                'trusted_clients': trusted_clients,
                'targets': targets,
                'max_connections': int(c.get('multihop_relay_max_connections', 16)),
                'max_bytes': int(c.get('multihop_relay_max_bytes', 33554432)),
                'max_seconds': int(c.get('multihop_relay_max_seconds', 60)),
                'discovery': str(disc_path),
            }
            _write_private_bytes(proxy_path, encoded(proxy_cfg))
            _evict_cached_directory(disc_path)
            try:
                server_ctx = tls_context(mat['cert_path'], mat['key_path'], mat['ca_bundle_path'], server=True)
                srv = proxy_server(proxy_cfg, server_ctx)
                actual_port = srv.server_address[1]
                break
            except OSError as exc:
                last_err = exc
                _evict_cached_directory(disc_path)
                if want_port > 0:
                    raise
        if srv is None:
            raise OSError(f'failed to bind Ziokt community multi-hop relay: {last_err}')

        # Retrieve live PeerDirectory handle from cache and immediately publish own signed peer-advert.v1
        from ziokt import peer_directory
        with peer_directory._cache_lock:
            entry = peer_directory._directories.get(str(disc_path))
            directory_obj = entry[1] if entry is not None else None
        if directory_obj is not None:
            try:
                directory_obj.advertise(signing_key, disc_cfg['endpoints'], mat['cert_fingerprint'])
            except Exception:
                pass

        t = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.2}, name=f'zhicang-multihop-relay-{actual_port}', daemon=True)
        t.start()
        _relays[rkey] = {
            'running': True,
            'server': srv,
            'thread': t,
            'directory': directory_obj,
            'discovery_config': disc_cfg,
            'discovery_path': str(disc_path),
            'proxy_path': str(proxy_path),
            'host': bind_host,
            'announce_host': announce_host,
            'port': actual_port,
            'public_key': mat['public_key'],
            'cert_fingerprint': mat['cert_fingerprint'],
            'community_id': community_id,
            'shared_mesh': shared_mesh is not None,
            'started_at': int(time.time()),
        }
        return multihop_relay_status(root, cfg=c)


def stop_multihop_relay(data_dir=None):
    """Stop this node's reciprocal Ziokt Community Multi-Hop relay and release its SQLite handles."""
    root = _resolve_root(data_dir)
    rkey = str(root)
    with _relay_lock:
        st = _relays.pop(rkey, None)
        if st is not None:
            srv = st.get('server')
            if srv is not None:
                try:
                    srv.shutdown()
                except Exception:
                    pass
                try:
                    srv.server_close()
                except Exception:
                    pass
            _evict_cached_directory(st.get('discovery_path', ''))
    return multihop_relay_status(root)


def stop_all_multihop_relays():
    with _relay_lock:
        keys = list(_relays.keys())
    for k in keys:
        try:
            stop_multihop_relay(Path(k))
        except Exception:
            pass


atexit.register(stop_all_multihop_relays)


def sync_multihop_directory(data_dir=None, reset_cooldown=True):
    """Run one immediate PeerDirectory gossip/advertisement cycle on this node's running relay."""
    root = _resolve_root(data_dir)
    rkey = str(root)
    with _relay_lock:
        st = _relays.get(rkey)
        directory_obj = st.get('directory') if st else None
    if directory_obj is not None and directory_obj.worker is not None:
        if reset_cooldown:
            try:
                with directory_obj.lock, directory_obj.db:
                    directory_obj.db.execute('UPDATE health SET cooldown=0')
            except Exception:
                pass
        results = directory_obj.worker.cycle()
        out = multihop_relay_status(root)
        out['last_gossip_results'] = results
        return out
    return multihop_relay_status(root)


def multihop_relay_status(data_dir=None, cfg=None):
    """Return non-secret status of this node's reciprocal community multi-hop relay participation."""
    root = _resolve_root(data_dir)
    rkey = str(root)
    c = load(data_dir=root) if cfg is None else cfg
    mh = root / 'private' / 'multihop'
    peers = _load_peers_list(mh)
    shared = _load_shared_mesh(mh)

    with _relay_lock:
        st = _relays.get(rkey)

    discovered_non_self = 0
    total_dir_relays = 0
    if st and st.get('directory') is not None:
        try:
            d = st['directory']
            all_p = d.peers('proxy')
            total_dir_relays = len(all_p)
            discovered_non_self = sum(1 for p in all_p if p['public_key'] != d.local_public)
        except Exception:
            pass

    pub_key = st['public_key'] if st else ''
    cert_fp = st['cert_fingerprint'] if st else ''
    if not pub_key and (mh / 'relay-signing.key').is_file():
        try:
            from ziokt import security
            pub_key = security.sign({}, (mh / 'relay-signing.key').read_bytes(), 'Ziokt/peer-discovery/v1')['public_key']
        except Exception:
            pass
    if not cert_fp and (mh / 'relay.crt').is_file():
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            cert = x509.load_pem_x509_certificate((mh / 'relay.crt').read_bytes())
            cert_fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        except Exception:
            pass

    return {
        'participating': bool(c.get('mode') == 'ziokt_multihop' and c.get('multihop_participate_as_relay', True)),
        'reciprocity_enforced': True,
        'running': bool(st and st.get('running')),
        'host': st['host'] if st else c.get('multihop_relay_host', '127.0.0.1'),
        'announce_host': st['announce_host'] if st else (c.get('multihop_relay_announce_host') or c.get('multihop_relay_host', '127.0.0.1')),
        'port': int(st['port']) if st else int(c.get('multihop_relay_port', 0) or 0),
        'public_key': pub_key,
        'cert_fingerprint': cert_fp,
        'community_id': st['community_id'] if st else ('saveanna-multihop' if shared is None else shared.get('community_id', 'saveanna-multihop')),
        'shared_mesh': bool(st['shared_mesh']) if st else (shared is not None),
        'joined_peer_cards': len(peers),
        'discovered_relays': discovered_non_self,
        'total_directory_relays': total_dir_relays,
        'max_connections': int(c.get('multihop_relay_max_connections', 16)),
        'max_bytes': int(c.get('multihop_relay_max_bytes', 33554432)),
        'max_seconds': int(c.get('multihop_relay_max_seconds', 60)),
    }


def export_multihop_peer_card(data_dir=None, label=''):
    """Export this node's signed Community Multi-Hop Peer Card so peers can reciprocally link with it."""
    from ziokt import security
    root = _resolve_root(data_dir)
    c = load(data_dir=root)
    mat = ensure_multihop_relay_material(root, cfg=c)
    rst = multihop_relay_status(root, cfg=c)
    if not rst['running'] and c.get('mode') == 'ziokt_multihop' and c.get('multihop_participate_as_relay', True):
        rst = start_multihop_relay(root, cfg=c)
    payload = {
        'schema': 'zhicang.multihop-peer-card.v1',
        'public_key': mat['public_key'],
        'host': rst['announce_host'],
        'port': int(rst['port']),
        'cert_fingerprint': mat['cert_fingerprint'],
        'ca_pem': Path(mat['ca_self_path']).read_text(encoding='ascii'),
        'label': str(label or f'zhicang-{mat["public_key"][:8]}')[:64],
        'issued_at': int(time.time()),
    }
    signing_key = Path(mat['signing_key_path']).read_bytes()
    return security.sign(payload, signing_key, PEER_CARD_DOMAIN)


def join_multihop_peer(data_dir, peer_card, auto_restart=True):
    """Verify a peer's signed Multi-Hop Peer Card and admit them reciprocally into this node's relay mesh."""
    from cryptography import x509
    from ziokt import security
    from ziokt.peer_proxy import target_address

    if not isinstance(peer_card, dict) or not isinstance(peer_card.get('public_key'), str):
        raise ValueError('signed peer_card envelope required')
    payload = security.verify(peer_card, peer_card['public_key'], PEER_CARD_DOMAIN)
    if payload.get('schema') != 'zhicang.multihop-peer-card.v1':
        raise ValueError('invalid peer card schema')
    pk = str(payload.get('public_key', '')).lower()
    if pk != peer_card['public_key'] or not HEX64.fullmatch(pk):
        raise ValueError('peer card public_key mismatch')
    host, port = target_address(payload['host'], int(payload['port']))
    fp = str(payload.get('cert_fingerprint', '')).lower()
    if not HEX64.fullmatch(fp):
        raise ValueError('invalid peer cert_fingerprint')
    ca_pem = str(payload.get('ca_pem', '')).strip()
    if not ca_pem or len(ca_pem) > 8192:
        raise ValueError('invalid peer ca_pem')
    x509.load_pem_x509_certificate(ca_pem.encode('ascii'))

    root = _resolve_root(data_dir)
    c = load(data_dir=root)
    mat = ensure_multihop_relay_material(root, cfg=c)
    if pk == mat['public_key']:
        raise ValueError('cannot join own node as a remote multi-hop peer')

    mh = mat['dir']
    peers = [p for p in _load_peers_list(mh) if p.get('public_key') != pk]
    if len(peers) >= 63:
        raise ValueError('peer card table full (max 63)')
    peers.append({
        'public_key': pk,
        'host': host,
        'port': port,
        'cert_fingerprint': fp,
        'ca_pem': ca_pem + '\n',
        'label': str(payload.get('label', ''))[:64],
        'added_at': int(time.time()),
    })
    _write_private_bytes(mh / 'peers.json', json.dumps(peers, sort_keys=True, separators=(',', ':')).encode('utf-8'))
    _rebuild_ca_bundle(mh, Path(mat['ca_self_path']).read_bytes(), peers, mat['shared_mesh'])

    was_running = bool(_relays.get(str(root), {}).get('running'))
    if auto_restart and was_running:
        start_multihop_relay(root, cfg=c, force=True)
    return {'joined': True, 'public_key': pk, 'host': host, 'port': port, 'peer_count': len(peers), 'relay': multihop_relay_status(root, cfg=c)}


def create_community_mesh_policy(owner_priv_key: bytes, member_public_keys, community_id='saveanna-multihop', epoch=0):
    """Create a signed Ziokt community discovery policy authorizing all member relays for live gossip."""
    from ziokt import security
    from ziokt.community import create_policy
    owner_pub = security.sign({}, owner_priv_key, 'Ziokt/community-policy/v1')['public_key']
    members = {owner_pub: ['discover']}
    for pk in member_public_keys:
        if not isinstance(pk, str) or not HEX64.fullmatch(pk):
            raise ValueError(f'invalid member public_key: {pk!r}')
        members[pk] = ['discover']
    pol = create_policy(owner_priv_key, community_id, members, epoch=int(epoch), privacy='restricted')
    return pol, owner_pub


def join_community_mesh(
    data_dir,
    policy_envelope,
    owner_public_key,
    ca_pems=(),
    bootstrap_peers=(),
    allowed_networks=None,
    extra_targets=None,
    trusted_clients=(),
    auto_restart=True,
):
    """Enroll this node into a shared Ziokt Community Multi-Hop `PeerDirectory` gossip mesh."""
    from ziokt.community import policy_document

    doc = policy_document(policy_envelope, owner_public_key)
    root = _resolve_root(data_dir)
    c = load(data_dir=root)
    mat = ensure_multihop_relay_material(root, cfg=c)
    if 'discover' not in doc['members'].get(mat['public_key'], []):
        raise PermissionError('this node relay public_key is not authorized with "discover" right in community policy')

    clean_targets = _validate_relay_targets(list(extra_targets or []))
    clean_bp = []
    for bp in list(bootstrap_peers or [])[:4]:
        from ziokt.peer_proxy import target_address
        host, port = target_address(bp['host'], int(bp['port']))
        pk = str(bp['public_key']).lower()
        fp = str(bp['server_fingerprint']).lower()
        if not (HEX64.fullmatch(pk) and HEX64.fullmatch(fp)):
            raise ValueError('invalid bootstrap peer identity')
        entry = {'public_key': pk, 'host': host, 'port': port, 'server_fingerprint': fp}
        if bp.get('carrier') is not None:
            entry['carrier'] = bp['carrier']
        clean_bp.append(entry)

    mesh_doc = {
        'community_id': doc['community_id'],
        'owner': owner_public_key,
        'policy': policy_envelope,
        'ca_pems': [p.decode('ascii') if isinstance(p, bytes) else str(p) for p in ca_pems],
        'bootstrap': clean_bp,
        'extra_targets': clean_targets,
        'trusted_clients': [str(f).lower() for f in trusted_clients if HEX64.fullmatch(str(f).lower())],
    }
    mh = mat['dir']
    _write_private_bytes(mh / 'community-mesh.json', json.dumps(mesh_doc, sort_keys=True, separators=(',', ':')).encode('utf-8'))
    _rebuild_ca_bundle(mh, Path(mat['ca_self_path']).read_bytes(), mat['peers'], mesh_doc)

    if allowed_networks is not None:
        save({'multihop_relay_allowed_networks': list(allowed_networks)}, data_dir=root)
        c = load(data_dir=root)

    if auto_restart:
        start_multihop_relay(root, cfg=c, force=True)
    return multihop_relay_status(root, cfg=c)


# ---------------------------------------------------------------------------
# Probing & Route Resolution
# ---------------------------------------------------------------------------

def _probe_socks5(host, port, timeout=0.25):
    if not port or port <= 0:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b'\x05\x01\x00')
            rep = s.recv(2)
            return len(rep) == 2 and rep[0] == 5 and rep[1] in (0, 2)
    except OSError:
        return False


def _probe_tcp(host, port, timeout=0.25):
    if not port or port <= 0:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _probe_i2p_sam(host, port, timeout=0.35):
    if not port or port <= 0:
        return False
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b'HELLO VERSION MIN=3.1 MAX=3.1\n')
            data = s.recv(128).decode('ascii', errors='ignore')
            return 'HELLO REPLY' in data and 'RESULT=OK' in data
    except OSError:
        return False


def _probe_multihop(cfg, data_dir=None):
    """Probe Ziokt Community Multi-Hop (external PeerDirectory, local reciprocal mesh, peer cards, or explicit hops)."""
    need = int(cfg.get('multihop_hop_count', 2))
    info = {
        'ready': False,
        'source': 'unconfigured',
        'hop_count': 0,
        'discovered_peers': 0,
        'entry_reachable': False,
        'bridge_running': _bridge_state['running'],
        'bridge_port': _bridge_state['port'] or int(cfg.get('multihop_socks_bridge_port', 0) or 0),
        'error': '',
    }

    # 1. Explicit external Ziokt PeerDirectory config
    disc_path = (cfg.get('multihop_discovery_config') or '').strip()
    if disc_path and Path(disc_path).is_file():
        try:
            from ziokt.peer_directory import load_directory
            directory, dcfg = load_directory(disc_path)
            peers = [p for p in directory.peers('proxy') if p['public_key'] != directory.local_public]
            need_d = int(dcfg.get('hop_count', need))
            info['source'] = 'ziokt_peer_directory'
            info['discovered_peers'] = len(peers)
            info['hop_count'] = need_d
            if len(peers) >= need_d:
                first = peers[0]['endpoint']
                reachable = True if first['host'].endswith(('.onion', '.i2p')) else _probe_tcp(first['host'], int(first['port']), timeout=0.3)
                info['entry_reachable'] = reachable
                info['ready'] = reachable
                return info
        except Exception as exc:
            info['error'] = str(exc)[:120]

    # 2. Local reciprocal relay's own live PeerDirectory (discovered community peers excluding self!)
    if data_dir is not None:
        rkey = str(_resolve_root(data_dir))
        with _relay_lock:
            rst = _relays.get(rkey)
            directory_obj = rst.get('directory') if rst else None
        if directory_obj is not None:
            try:
                peers = [p for p in directory_obj.peers('proxy') if p['public_key'] != directory_obj.local_public]
                info['source'] = 'ziokt_reciprocal_mesh'
                info['discovered_peers'] = len(peers)
                info['hop_count'] = need
                if len(peers) >= need:
                    first = peers[0]['endpoint']
                    reachable = True if first['host'].endswith(('.onion', '.i2p')) else _probe_tcp(first['host'], int(first['port']), timeout=0.3)
                    info['entry_reachable'] = reachable
                    info['ready'] = reachable
                    return info
            except Exception as exc:
                info['error'] = str(exc)[:120]

        # 3. Joined bilateral Peer Cards (peers.json)
        mh = _resolve_root(data_dir) / 'private' / 'multihop'
        cards = [p for p in _load_peers_list(mh) if 1 <= int(p.get('port', 0)) <= 65535]
        if len(cards) >= need:
            info['source'] = 'ziokt_peer_cards'
            info['discovered_peers'] = len(cards)
            info['hop_count'] = need
            first = cards[0]
            reachable = True if first['host'].endswith(('.onion', '.i2p')) else _probe_tcp(first['host'], int(first['port']), timeout=0.3)
            info['entry_reachable'] = reachable
            info['ready'] = reachable
            if reachable:
                return info

    # 4. Explicit static 2..4 hops
    hops = cfg.get('multihop_hops') or []
    if 2 <= len(hops) <= 4:
        info['source'] = 'explicit_peer_multihop'
        info['hop_count'] = len(hops)
        first = hops[0]
        all_tls_ok = all(Path(h['tls_config']).is_file() for h in hops)
        if not all_tls_ok:
            info['error'] = 'missing_hop_tls_config'
            return info
        if first['host'].endswith(('.onion', '.i2p')):
            entry_ok = cfg.get('multihop_entry_carrier') is not None
        else:
            entry_ok = _probe_tcp(first['host'], int(first['port']), timeout=0.3)
        info['entry_reachable'] = entry_ok
        info['ready'] = entry_ok
        if not entry_ok:
            info['error'] = 'entry_hop_unreachable'
    return info


def probe(cfg=None, data_dir=None):
    """Actively probe Ziokt Community Multi-Hop, Tor, Arti, I2P SAM/HTTP, and custom SOCKS5."""
    c = load(data_dir=data_dir) if cfg is None else cfg
    mh = _probe_multihop(c, data_dir=data_dir)
    tor_9050 = _probe_socks5(c['tor_socks_host'], c['tor_socks_port'])
    tor_9150 = False if (tor_9050 or c['tor_socks_port'] == 9150) else _probe_socks5(c['tor_socks_host'], 9150)
    tor_port = c['tor_socks_port'] if tor_9050 else (9150 if tor_9150 else 0)
    i2p_sam = _probe_i2p_sam(c['i2p_sam_host'], c['i2p_sam_port'])
    i2p_http = _probe_tcp(c['i2p_http_host'], c['i2p_http_port'])
    custom_socks = _probe_socks5(c['socks5_host'], c['socks5_port']) if c['socks5_port'] > 0 else False
    tor_ctrl = _probe_tcp(c['tor_control_host'], c['tor_control_port'])

    ziokt_modules = {}
    for mod in (
        'ziokt.peer_proxy',
        'ziokt.peer_directory',
        'ziokt.routes',
        'ziokt.carrier',
        'ziokt.tor_control',
        'ziokt.i2p',
        'ziokt.carbon_net',
        'ziokt.resilient_transport',
    ):
        try:
            __import__(mod)
            ziokt_modules[mod] = True
        except Exception:
            ziokt_modules[mod] = False

    binaries = {name: bool(shutil.which(name)) for name in ('tor', 'arti', 'i2pd', 'i2prouter', 'torsocks', 'proxychains4')}
    return {
        'ziokt_multihop_ready': mh['ready'],
        'ziokt_multihop': mh,
        'tor_socks_ready': bool(tor_port),
        'tor_socks_port_detected': tor_port,
        'tor_control_ready': tor_ctrl,
        'i2p_sam_ready': i2p_sam,
        'i2p_http_ready': i2p_http,
        'custom_socks5_ready': custom_socks,
        'ziokt_modules': ziokt_modules,
        'installed_daemons': binaries,
    }


def _fallback_onion_route(c, p, prefix='auto'):
    if p.get('tor_socks_ready'):
        return {
            'transport': 'tor_socks5',
            'anonymous': True,
            'blocked': False,
            'reason': f'{prefix}_tor_active',
            'proxy_host': c['tor_socks_host'],
            'proxy_port': p['tor_socks_port_detected'],
        }
    if p.get('i2p_sam_ready') or p.get('i2p_http_ready'):
        return {
            'transport': 'i2p',
            'anonymous': True,
            'blocked': False,
            'reason': f'{prefix}_i2p_active',
            'proxy_host': c['i2p_sam_host'] if p.get('i2p_sam_ready') else c['i2p_http_host'],
            'proxy_port': c['i2p_sam_port'] if p.get('i2p_sam_ready') else c['i2p_http_port'],
            'http_proxy_port': c['i2p_http_port'] if p.get('i2p_http_ready') else 0,
            'sam_port': c['i2p_sam_port'] if p.get('i2p_sam_ready') else 0,
        }
    if p.get('custom_socks5_ready'):
        return {
            'transport': 'socks5',
            'anonymous': True,
            'blocked': False,
            'reason': f'{prefix}_socks5_active',
            'proxy_host': c['socks5_host'],
            'proxy_port': c['socks5_port'],
        }
    return None


def effective_route(cfg=None, data_dir=None, probed=None):
    """Resolve the active privacy transport or fail-closed block state.

    Default mode is `ziokt_multihop` (Ziokt native 2..4-hop nested TLS 1.3 peer proxy)
    with reciprocal community relay participation enforced.
    """
    c = load(data_dir=data_dir) if cfg is None else cfg
    p = probe(c, data_dir=data_dir) if probed is None else probed
    mode = c['mode']

    if mode == 'clearnet_opt_in':
        return {
            'transport': 'clearnet',
            'anonymous': False,
            'blocked': False,
            'reason': 'explicit_clearnet_opt_in',
            'proxy_host': '',
            'proxy_port': 0,
        }

    if mode == 'ziokt_multihop':
        mh = p.get('ziokt_multihop') or {}
        if not c.get('multihop_participate_as_relay', True):
            # Reciprocal rule: community multi-hop requires being part of the community multi-hop network!
            if c.get('multihop_fallback_to_onion', True):
                fb = _fallback_onion_route(c, p, prefix='multihop_relay_disabled_fallback')
                if fb is not None:
                    return fb
            if c['allow_clearnet_fallback']:
                return {
                    'transport': 'clearnet',
                    'anonymous': False,
                    'blocked': False,
                    'reason': 'clearnet_fallback_opted_in',
                    'proxy_host': '',
                    'proxy_port': 0,
                }
            return {
                'transport': 'blocked',
                'anonymous': True,
                'blocked': True,
                'reason': 'multihop_requires_reciprocal_relay',
                'proxy_host': '',
                'proxy_port': 0,
            }
        if p.get('ziokt_multihop_ready'):
            bport = int(mh.get('bridge_port') or _bridge_state['port'] or c.get('multihop_socks_bridge_port') or 0)
            return {
                'transport': 'ziokt_multihop',
                'anonymous': True,
                'blocked': False,
                'reason': 'ziokt_multihop_active',
                'multihop_source': mh.get('source', 'explicit_peer_multihop'),
                'hops': int(mh.get('hop_count') or len(c.get('multihop_hops') or []) or c.get('multihop_hop_count', 2)),
                'relay_participating': True,
                'proxy_host': '127.0.0.1' if bport else '',
                'proxy_port': bport,
            }
        if c.get('multihop_fallback_to_onion', True):
            fb = _fallback_onion_route(c, p, prefix='multihop_fallback')
            if fb is not None:
                return fb
        if c['allow_clearnet_fallback']:
            return {
                'transport': 'clearnet',
                'anonymous': False,
                'blocked': False,
                'reason': 'clearnet_fallback_opted_in',
                'proxy_host': '',
                'proxy_port': 0,
            }
        return {
            'transport': 'blocked',
            'anonymous': True,
            'blocked': True,
            'reason': 'no_ziokt_multihop_or_onion_proxy_fail_closed',
            'proxy_host': '',
            'proxy_port': 0,
        }

    if mode == 'tor_strict':
        if p.get('tor_socks_ready'):
            return {
                'transport': 'tor_socks5',
                'anonymous': True,
                'blocked': False,
                'reason': 'tor_active',
                'proxy_host': c['tor_socks_host'],
                'proxy_port': p['tor_socks_port_detected'],
            }
        return {
            'transport': 'blocked',
            'anonymous': True,
            'blocked': True,
            'reason': 'tor_unavailable_fail_closed',
            'proxy_host': '',
            'proxy_port': 0,
        }

    if mode == 'i2p_strict':
        if p.get('i2p_sam_ready') or p.get('i2p_http_ready'):
            return {
                'transport': 'i2p',
                'anonymous': True,
                'blocked': False,
                'reason': 'i2p_active',
                'proxy_host': c['i2p_sam_host'] if p.get('i2p_sam_ready') else c['i2p_http_host'],
                'proxy_port': c['i2p_sam_port'] if p.get('i2p_sam_ready') else c['i2p_http_port'],
                'http_proxy_port': c['i2p_http_port'] if p.get('i2p_http_ready') else 0,
                'sam_port': c['i2p_sam_port'] if p.get('i2p_sam_ready') else 0,
            }
        return {
            'transport': 'blocked',
            'anonymous': True,
            'blocked': True,
            'reason': 'i2p_unavailable_fail_closed',
            'proxy_host': '',
            'proxy_port': 0,
        }

    if mode == 'socks5':
        if p.get('custom_socks5_ready'):
            return {
                'transport': 'socks5',
                'anonymous': True,
                'blocked': False,
                'reason': 'custom_socks5_active',
                'proxy_host': c['socks5_host'],
                'proxy_port': c['socks5_port'],
            }
        return {
            'transport': 'blocked',
            'anonymous': True,
            'blocked': True,
            'reason': 'socks5_unavailable_fail_closed',
            'proxy_host': '',
            'proxy_port': 0,
        }

    # 'auto_onion': Ziokt Multi-Hop -> Tor -> I2P -> custom SOCKS5 -> fail-closed
    if p.get('ziokt_multihop_ready') and c.get('multihop_participate_as_relay', True):
        mh = p.get('ziokt_multihop') or {}
        bport = int(mh.get('bridge_port') or _bridge_state['port'] or c.get('multihop_socks_bridge_port') or 0)
        return {
            'transport': 'ziokt_multihop',
            'anonymous': True,
            'blocked': False,
            'reason': 'auto_ziokt_multihop_active',
            'multihop_source': mh.get('source', 'explicit_peer_multihop'),
            'hops': int(mh.get('hop_count') or c.get('multihop_hop_count', 2)),
            'relay_participating': True,
            'proxy_host': '127.0.0.1' if bport else '',
            'proxy_port': bport,
        }
    fb = _fallback_onion_route(c, p, prefix='auto')
    if fb is not None:
        return fb
    if c['allow_clearnet_fallback']:
        return {
            'transport': 'clearnet',
            'anonymous': False,
            'blocked': False,
            'reason': 'clearnet_fallback_opted_in',
            'proxy_host': '',
            'proxy_port': 0,
        }
    return {
        'transport': 'blocked',
        'anonymous': True,
        'blocked': True,
        'reason': 'no_anonymous_proxy_fail_closed',
        'proxy_host': '',
        'proxy_port': 0,
    }


def resolve_multihop_carrier(cfg, dest_host, dest_port, data_dir=None):
    """Build and strictly validate a Ziokt `peer-multihop` carrier for (dest_host, dest_port)."""
    from ziokt.peer_proxy import target_key, validate_peer_carrier
    from ziokt.protocol import encoded

    need = int(cfg.get('multihop_hop_count', 2))

    # 1. Explicit external Ziokt PeerDirectory config
    disc_path = (cfg.get('multihop_discovery_config') or '').strip()
    if disc_path and Path(disc_path).is_file():
        from ziokt.peer_directory import load_directory
        directory, dcfg = load_directory(disc_path)
        hops = int(dcfg.get('hop_count', need))
        carrier = directory.build_route(hops, dcfg['client_tls'], (dest_host, int(dest_port)), randomize=True)
        if cfg.get('multihop_deadline_seconds') and 'deadline_seconds' not in carrier:
            carrier['deadline_seconds'] = int(cfg['multihop_deadline_seconds'])
        validate_peer_carrier(carrier, dest_host)
        return carrier

    # 2. Local reciprocal relay's own live PeerDirectory (auto-excludes self!)
    if data_dir is not None:
        root = _resolve_root(data_dir)
        rkey = str(root)
        with _relay_lock:
            rst = _relays.get(rkey)
            directory_obj = rst.get('directory') if rst else None
            dcfg_local = rst.get('discovery_config') if rst else None
        if directory_obj is not None and dcfg_local is not None:
            non_self = [p for p in directory_obj.peers('proxy') if p['public_key'] != directory_obj.local_public]
            if len(non_self) >= need:
                carrier = directory_obj.build_route(need, dcfg_local['client_tls'], (dest_host, int(dest_port)), randomize=True)
                if cfg.get('multihop_deadline_seconds') and 'deadline_seconds' not in carrier:
                    carrier['deadline_seconds'] = int(cfg['multihop_deadline_seconds'])
                validate_peer_carrier(carrier, dest_host)
                return carrier

        # 3. Joined bilateral Peer Cards (peers.json)
        mh = root / 'private' / 'multihop'
        cards = [
            p for p in _load_peers_list(mh)
            if 1 <= int(p.get('port', 0)) <= 65535 and target_key(p['host'], int(p['port'])) != target_key(dest_host, int(dest_port))
        ]
        if len(cards) >= need:
            mat = ensure_multihop_relay_material(root, cfg=cfg)
            pool = [p for p in cards if p['public_key'] != mat['public_key']]
            secrets.SystemRandom().shuffle(pool)
            chosen = pool[:need]
            if len(chosen) == need:
                hops_list = []
                for peer in chosen:
                    rcfg = {
                        'schema': 'ziokt.remote.v1',
                        'host': peer['host'],
                        'port': int(peer['port']),
                        'certificate': mat['cert_path'],
                        'private_key': mat['key_path'],
                        'ca': mat['ca_bundle_path'],
                    }
                    rpath = _write_private_bytes(mh / f"peer-tls-{peer['public_key'][:16]}.json", encoded(rcfg))
                    hops_list.append({
                        'host': peer['host'],
                        'port': int(peer['port']),
                        'tls_config': str(rpath),
                        'server_fingerprint': peer['cert_fingerprint'],
                    })
                carrier = {
                    'kind': 'peer-multihop',
                    'hops': hops_list,
                    'deadline_seconds': int(cfg.get('multihop_deadline_seconds', 30)),
                }
                if cfg.get('multihop_entry_carrier') is not None:
                    carrier['entry_carrier'] = cfg['multihop_entry_carrier']
                validate_peer_carrier(carrier, dest_host)
                return carrier

    # 4. Explicit static 2..4 hops
    hops = cfg.get('multihop_hops') or []
    if not 2 <= len(hops) <= 4:
        raise PrivacyBlockedError('Ziokt 社区多跳代理尚未配置 2..4 跳有效节点或 PeerDirectory')
    carrier = {
        'kind': 'peer-multihop',
        'hops': [dict(h) for h in hops],
        'deadline_seconds': int(cfg.get('multihop_deadline_seconds', 30)),
    }
    if cfg.get('multihop_entry_carrier') is not None:
        carrier['entry_carrier'] = cfg['multihop_entry_carrier']
    validate_peer_carrier(carrier, dest_host)
    return carrier


def connect_multihop(dest_host, dest_port, cfg=None, data_dir=None, timeout=None):
    """Open a real Ziokt nested TLS 1.3 multi-hop tunnel while reciprocally participating as a relay."""
    from ziokt.peer_proxy import connect_peer

    c = load(data_dir=data_dir) if cfg is None else cfg
    if not c.get('multihop_participate_as_relay', True):
        raise PrivacyBlockedError('使用 Ziokt 社区多跳代理必须同时作为社区多跳网络中继节点参与（互惠原则）')

    # Ensure this user's own node is actively participating as a relay in the community multi-hop mesh
    if data_dir is not None and c.get('mode') == 'ziokt_multihop':
        rkey = str(_resolve_root(data_dir))
        if not _relays.get(rkey, {}).get('running'):
            try:
                start_multihop_relay(data_dir, cfg=c)
            except Exception:
                pass

    # Ziokt peer_proxy strictly requires literal IP, .onion, or .i2p to prevent silent DNS leaks
    target_host = dest_host
    if not target_host.endswith(('.onion', '.i2p')):
        try:
            ipaddress.ip_address(target_host)
        except ValueError:
            if c.get('remote_dns_only', True):
                raise PrivacyBlockedError(
                    f'Ziokt 多跳代理要求字面 IP / .onion / .i2p 目标以避免本机 DNS 泄露（拒绝明文解析 {target_host}）'
                )
            target_host = socket.gethostbyname(target_host)

    carrier = resolve_multihop_carrier(c, target_host, int(dest_port), data_dir=data_dir)
    budget = min(120, int(timeout if timeout is not None else carrier.get('deadline_seconds', 30)))
    return connect_peer(target_host, int(dest_port), carrier, timeout=budget)


class _InnerMemoryBIOTLS:
    """Wrap a Ziokt TLSStream with an inner HTTPS TLS client session via SSL MemoryBIO."""
    def __init__(self, outer_stream, host, deadline, context=None):
        self.stream = outer_stream
        self.deadline = deadline
        ctx = context if context is not None else ssl.create_default_context()
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing, server_hostname=host)
        self.closed = False
        self.close_requested = False
        self.readers = 0

    def _flush(self):
        while self.outgoing.pending:
            self.stream.sendall(self.outgoing.read(16384))

    def _run(self, op):
        while True:
            rem = self.deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError('inner TLS deadline')
            self.stream.settimeout(rem)
            try:
                res = op()
                self._flush()
                return res
            except ssl.SSLWantWriteError:
                self._flush()
            except ssl.SSLWantReadError:
                self._flush()
                data = self.stream.recv(16384)
                if data:
                    self.incoming.write(data)
                else:
                    self.incoming.write_eof()

    def do_handshake(self):
        self._run(self.tls.do_handshake)

    def sendall(self, data):
        mv = memoryview(data)
        while mv:
            n = self._run(lambda: self.tls.write(mv[:16384]))
            mv = mv[n:]

    def recv(self, size):
        if size == 0:
            return b''
        try:
            return self._run(lambda: self.tls.read(size))
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            return b''

    def settimeout(self, timeout):
        self.stream.settimeout(timeout)

    def close(self):
        self.close_requested = True
        if not self.closed and not self.readers:
            self.closed = True
            self.stream.close()

    def makefile(self, mode='rb', buffering=None):
        if mode != 'rb':
            raise ValueError('read-only HTTP stream required')
        outer = self
        self.readers += 1

        class _Reader(io.RawIOBase):
            def readable(self):
                return True

            def readinto(self, buf):
                data = outer.recv(len(buf))
                buf[:len(data)] = data
                return len(data)

            def close(self):
                if not self.closed:
                    super().close()
                    outer.readers -= 1
                    if outer.close_requested:
                        outer.close()

        return io.BufferedReader(_Reader())


class _MultiHopSocksBridgeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_multihop_bridge(data_dir=None, cfg=None, host='127.0.0.1', port=0):
    """Start loopback-only RFC 1928 SOCKS5 bridge tunneling into Ziokt Community Multi-Hop."""
    _parse_loopback_or_host(host, loopback_only=True)
    with _bridge_lock:
        if _bridge_state['running'] and _bridge_state['server'] is not None:
            return multihop_bridge_status()

        class BridgeHandler(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request
                upstream = None
                try:
                    sock.settimeout(10)
                    hdr = _recv_exact(sock, 2)
                    if hdr[0] != 5:
                        return
                    methods = _recv_exact(sock, hdr[1])
                    if 0 not in methods:
                        sock.sendall(b'\x05\xff')
                        return
                    sock.sendall(b'\x05\x00')
                    req = _recv_exact(sock, 4)
                    if req[0] != 5 or req[1] != 1:
                        sock.sendall(b'\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00')
                        return
                    atyp = req[3]
                    if atyp == 1:
                        dest_host = socket.inet_ntop(socket.AF_INET, _recv_exact(sock, 4))
                    elif atyp == 4:
                        dest_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
                    elif atyp == 3:
                        ln = _recv_exact(sock, 1)[0]
                        dest_host = _recv_exact(sock, ln).decode('ascii')
                    else:
                        sock.sendall(b'\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00')
                        return
                    dest_port = struct.unpack('!H', _recv_exact(sock, 2))[0]

                    active_cfg = load(data_dir=data_dir) if cfg is None else cfg
                    upstream = connect_multihop(dest_host, dest_port, cfg=active_cfg, data_dir=data_dir)
                    sock.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')

                    layers = []
                    cur = upstream
                    while hasattr(cur, 'stream'):
                        layers.append(cur)
                        cur = cur.stream
                    root_sock = cur
                    orig_deadlines = [getattr(l, 'deadline', time.monotonic() + 30) for l in layers]
                    overall_deadline = min(orig_deadlines) if orig_deadlines else (time.monotonic() + 30)

                    def _tls_has_buffered():
                        for l in layers:
                            if getattr(l, 'tls', None) is not None and l.tls.pending() > 0:
                                return True
                            if getattr(l, 'incoming', None) is not None and l.incoming.pending > 0:
                                return True
                        return False

                    while time.monotonic() < overall_deadline:
                        if _tls_has_buffered():
                            rlist = [root_sock]
                            if select.select([sock], [], [], 0)[0]:
                                rlist.insert(0, sock)
                        else:
                            rem = max(0.05, min(0.5, overall_deadline - time.monotonic()))
                            rlist, _, _ = select.select([sock, root_sock], [], [], rem)
                        if sock in rlist:
                            data = sock.recv(16384)
                            if not data:
                                break
                            for l, dl in zip(layers, orig_deadlines):
                                l.deadline = dl
                            upstream.sendall(data)
                        if root_sock in rlist:
                            short_dl = min(overall_deadline, time.monotonic() + 0.15)
                            for l in layers:
                                l.deadline = short_dl
                            try:
                                data = upstream.recv(16384)
                            except (TimeoutError, socket.timeout):
                                continue
                            finally:
                                for l, dl in zip(layers, orig_deadlines):
                                    l.deadline = dl
                            if not data:
                                break
                            sock.sendall(data)
                except Exception:
                    try:
                        sock.sendall(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')
                    except OSError:
                        pass
                finally:
                    if upstream is not None:
                        try:
                            upstream.close()
                        except Exception:
                            pass

        srv = _MultiHopSocksBridgeServer((host, int(port)), BridgeHandler)
        actual_port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, name='zhicang-multihop-bridge', daemon=True)
        t.start()
        _bridge_state.update({
            'running': True,
            'host': host,
            'port': actual_port,
            'server': srv,
            'data_dir': str(data_dir) if data_dir is not None else None,
        })
        return multihop_bridge_status()


def stop_multihop_bridge():
    with _bridge_lock:
        srv = _bridge_state.get('server')
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _bridge_state.update({'running': False, 'port': 0, 'server': None, 'data_dir': None})
        return multihop_bridge_status()


def multihop_bridge_status():
    return {
        'running': bool(_bridge_state['running']),
        'host': _bridge_state['host'],
        'port': int(_bridge_state['port']),
        'protocol': 'RFC 1928 SOCKS5 -> Ziokt peer-multihop (nested TLS 1.3)',
    }


def apply_bt_privacy(bt_cfg, cfg=None, data_dir=None, listen_port=0, probed=None, auto_start_bridge=False):
    """Apply fail-closed Ziokt Multi-Hop / Tor / I2P / SOCKS5 privacy controls to libtorrent."""
    c = load(data_dir=data_dir) if cfg is None else cfg
    route = effective_route(c, data_dir=data_dir, probed=probed)
    out = dict(bt_cfg)

    if route['blocked']:
        out.update({
            'anonymous_mode': True,
            'enable_upnp': False,
            'enable_natpmp': False,
            'enable_lsd': False,
            'enable_dht': False,
            'listen_interfaces': f'127.0.0.1:{listen_port}',
        })
        return out, route

    if route['transport'] == 'ziokt_multihop':
        bport = int(route.get('proxy_port') or 0)
        if not bport and auto_start_bridge:
            bst = start_multihop_bridge(data_dir=data_dir, cfg=c)
            bport = bst['port']
            route = dict(route, proxy_host='127.0.0.1', proxy_port=bport)
        if not bport:
            blocked_route = dict(route, blocked=True, reason='ziokt_multihop_socks_bridge_not_started')
            out.update({
                'anonymous_mode': True,
                'enable_upnp': False,
                'enable_natpmp': False,
                'enable_lsd': False,
                'enable_dht': False,
                'listen_interfaces': f'127.0.0.1:{listen_port}',
            })
            return out, blocked_route
        out.update({
            'anonymous_mode': bool(c['force_anonymous_bt']),
            'proxy_type': 2,
            'proxy_hostname': '127.0.0.1',
            'proxy_port': bport,
            'proxy_hostnames': bool(c['remote_dns_only']),
            'proxy_peer_connections': True,
            'proxy_tracker_connections': True,
            'enable_upnp': False,
            'enable_natpmp': False,
            'enable_lsd': False,
            'enable_dht': False,
            'enable_ip_notifier': False,
        })
        if c['bind_loopback_when_anonymous']:
            out['listen_interfaces'] = f'127.0.0.1:{listen_port}'
        return out, route

    if route['transport'] in ('tor_socks5', 'socks5'):
        has_auth = bool(c['socks5_username']) and route['transport'] == 'socks5'
        out.update({
            'anonymous_mode': bool(c['force_anonymous_bt']),
            'proxy_type': 3 if has_auth else 2,
            'proxy_hostname': route['proxy_host'],
            'proxy_port': int(route['proxy_port']),
            'proxy_hostnames': bool(c['remote_dns_only']),
            'proxy_peer_connections': True,
            'proxy_tracker_connections': True,
            'enable_upnp': False,
            'enable_natpmp': False,
            'enable_lsd': False,
            'enable_dht': False,
            'enable_ip_notifier': False,
        })
        if has_auth:
            out['proxy_username'] = c['socks5_username']
            out['proxy_password'] = c['socks5_password']
        if c['bind_loopback_when_anonymous']:
            out['listen_interfaces'] = f'127.0.0.1:{listen_port}'
        return out, route

    if route['transport'] == 'i2p':
        out.update({
            'anonymous_mode': bool(c['force_anonymous_bt']),
            'i2p_hostname': c['i2p_sam_host'],
            'i2p_port': int(c['i2p_sam_port']),
            'allow_i2p_mixed': False,
            'enable_upnp': False,
            'enable_natpmp': False,
            'enable_lsd': False,
            'enable_dht': False,
            'enable_ip_notifier': False,
        })
        if c['bind_loopback_when_anonymous']:
            out['listen_interfaces'] = f'127.0.0.1:{listen_port}'
        return out, route

    return out, route


def socks5_connect(dest_host, dest_port, proxy_host, proxy_port, username='', password='', timeout=20):
    """Pure-Python RFC 1928 SOCKS5 connector with remote DNS (ATYP=0x03) to prevent DNS leaks."""
    sock = socket.create_connection((proxy_host, int(proxy_port)), timeout=timeout)
    sock.settimeout(timeout)
    try:
        methods = b'\x00\x02' if username else b'\x00'
        sock.sendall(bytes([5, len(methods)]) + methods)
        hdr = _recv_exact(sock, 2)
        if hdr[0] != 5 or hdr[1] == 0xFF:
            raise OSError('SOCKS5 auth negotiation failed')
        if hdr[1] == 2:
            u = username.encode('utf-8')
            p = password.encode('utf-8')
            sock.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
            auth_rep = _recv_exact(sock, 2)
            if auth_rep[1] != 0:
                raise PermissionError('SOCKS5 authentication rejected')
        host_bytes = dest_host.encode('idna')
        if len(host_bytes) > 255:
            raise ValueError('hostname too long for SOCKS5')
        req = b'\x05\x01\x00\x03' + bytes([len(host_bytes)]) + host_bytes + struct.pack('!H', int(dest_port))
        sock.sendall(req)
        rep = _recv_exact(sock, 4)
        if rep[0] != 5 or rep[1] != 0:
            raise OSError(f'SOCKS5 CONNECT failed with code {rep[1]}')
        atyp = rep[3]
        if atyp == 1:
            _recv_exact(sock, 6)
        elif atyp == 3:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln + 2)
        elif atyp == 4:
            _recv_exact(sock, 18)
        else:
            raise OSError(f'unknown SOCKS5 ATYP {atyp}')
        return sock
    except BaseException:
        sock.close()
        raise


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError('unexpected EOF on SOCKS5 socket')
        buf.extend(chunk)
    return bytes(buf)


def _is_loopback_host(host):
    if not host:
        return False
    h = host.strip('[]').lower()
    if h == 'localhost':
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def fetch_url(url, data_dir=None, headers=None, timeout=30, cfg=None, probed=None, method='GET', body=None, bypass_loopback=True):
    """Fetch an HTTP/HTTPS URL through Ziokt Community Multi-Hop / Tor / I2P / SOCKS5 (fail-closed)."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError('only http/https URLs supported')
    host = parsed.hostname or ''
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    hdrs = {'User-Agent': 'Ziokt-Library/1.4.1'}
    if headers:
        hdrs.update(headers)
    req_method = method.upper()
    if req_method not in ('GET', 'POST'):
        raise ValueError('only GET/POST supported')

    if bypass_loopback and _is_loopback_host(host):
        req = urllib.request.Request(url, data=body, headers=hdrs, method=req_method)
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
            return r.read()

    c = load(data_dir=data_dir) if cfg is None else cfg
    route = effective_route(c, data_dir=data_dir, probed=probed)
    if route['blocked']:
        raise PrivacyBlockedError(
            f"反溯源保护已拦截明网外连（{route['reason']}）。请启用本机社区多跳中继并接入 2..4 个社区对等节点，或启动 Tor / I2P，或在隐私设置中显式开启允许明网。"
        )

    if route['transport'] == 'ziokt_multihop':
        stream = connect_multihop(host, port, cfg=c, data_dir=data_dir, timeout=timeout)
        deadline = time.monotonic() + timeout
        conn_cls = http.client.HTTPSConnection if parsed.scheme == 'https' else http.client.HTTPConnection
        conn = conn_cls(host, port, timeout=timeout)
        try:
            if parsed.scheme == 'https':
                inner = _InnerMemoryBIOTLS(stream, host, deadline)
                inner.do_handshake()
                conn.sock = inner
            else:
                conn.sock = stream
            path = parsed.path or '/'
            if parsed.query:
                path += '?' + parsed.query
            conn.request(req_method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            resp_body = resp.read()
            if resp.status >= 400:
                raise OSError(f'HTTP {resp.status} via ziokt_multihop')
            return resp_body
        finally:
            conn.close()

    if route['transport'] == 'clearnet':
        req = urllib.request.Request(url, data=body, headers=hdrs, method=req_method)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()

    if route['transport'] == 'i2p' and route.get('http_proxy_port'):
        proxy_url = f"http://{c['i2p_http_host']}:{route['http_proxy_port']}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy_url, 'https': proxy_url}))
        req = urllib.request.Request(url, data=body, headers=hdrs, method=req_method)
        with opener.open(req, timeout=timeout) as r:
            return r.read()

    if route['transport'] in ('tor_socks5', 'socks5'):
        user = c['socks5_username'] if route['transport'] == 'socks5' else ''
        pwd = c['socks5_password'] if route['transport'] == 'socks5' else ''
        raw_sock = socks5_connect(host, port, route['proxy_host'], route['proxy_port'], user, pwd, timeout=timeout)
        conn_cls = http.client.HTTPSConnection if parsed.scheme == 'https' else http.client.HTTPConnection
        conn = conn_cls(host, port, timeout=timeout)
        try:
            if parsed.scheme == 'https':
                ctx = ssl.create_default_context()
                conn.sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            else:
                conn.sock = raw_sock
            path = parsed.path or '/'
            if parsed.query:
                path += '?' + parsed.query
            conn.request(req_method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            resp_body = resp.read()
            if resp.status >= 400:
                raise OSError(f'HTTP {resp.status} via {route["transport"]}')
            return resp_body
        finally:
            conn.close()

    raise PrivacyBlockedError(f"unsupported privacy transport for HTTP: {route['transport']}")


def public_summary(st):
    """Non-sensitive summary safe for public status pages & MCP."""
    mh = st['probe'].get('ziokt_multihop') or {}
    relay = st.get('multihop_relay') or {}
    return {
        'mode': st['config']['mode'],
        'allow_clearnet_fallback': st['config']['allow_clearnet_fallback'],
        'multihop_fallback_to_onion': st['config'].get('multihop_fallback_to_onion', True),
        'multihop_participate_as_relay': st['config'].get('multihop_participate_as_relay', True),
        'force_anonymous_bt': st['config']['force_anonymous_bt'],
        'remote_dns_only': st['config']['remote_dns_only'],
        'transport': st['route']['transport'],
        'anonymous': st['route']['anonymous'],
        'blocked': st['route']['blocked'],
        'reason': st['route']['reason'],
        'ziokt_multihop_ready': bool(st['probe'].get('ziokt_multihop_ready')),
        'ziokt_multihop_hops': int(mh.get('hop_count', 0)),
        'ziokt_multihop_source': mh.get('source', 'unconfigured'),
        'relay_participating': bool(relay.get('participating')),
        'relay_running': bool(relay.get('running')),
        'relay_port': int(relay.get('port', 0) or 0),
        'relay_discovered_relays': int(relay.get('discovered_relays', 0)),
        'relay_joined_peers': int(relay.get('joined_peer_cards', 0)),
        'reciprocity_enforced': bool(relay.get('reciprocity_enforced', True)),
        'tor_ready': st['probe']['tor_socks_ready'],
        'i2p_ready': st['probe']['i2p_sam_ready'] or st['probe']['i2p_http_ready'],
        'custom_socks5_ready': st['probe']['custom_socks5_ready'],
    }


def status(data_dir=None, path=None):
    eff_dir = data_dir
    if eff_dir is None and path is not None:
        pp = Path(path)
        if pp.parent.name == 'private':
            eff_dir = pp.parent.parent
    c = load(data_dir=eff_dir, path=path)
    p = probe(c, data_dir=eff_dir)
    r = effective_route(c, data_dir=eff_dir, probed=p)
    relay = multihop_relay_status(data_dir=eff_dir, cfg=c)
    safe_cfg = dict(c)
    if safe_cfg.get('socks5_password'):
        safe_cfg['socks5_password'] = '***'
    return {
        'config': safe_cfg,
        'probe': p,
        'route': r,
        'multihop_relay': relay,
        'multihop_bridge': multihop_bridge_status(),
        'guidance': {
            'ziokt_multihop': '默认启用 Ziokt 社区多跳代理（互惠网络：只要使用社区多跳，本机即自动作为受限额保护的 mTLS 1.3 社区中继节点加入网络，零内容密钥暴露）。交换 2 个以上社区对等节点名片或加入社区 PeerDirectory 即可直连多跳；无多跳对端时自动回退至 Tor/I2P，绝不静默暴露真实 IP。',
            'tor_install': 'apt install tor / brew install tor / winget install TorProject.TorBrowser / pkg install tor',
            'arti_install': 'cargo install arti (Rust Tor client on 127.0.0.1:9150)',
            'i2p_install': 'apt install i2pd / brew install i2pd / winget install PurpleI2P.i2pd / pkg install i2pd',
        },
    }
