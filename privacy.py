"""Default fail-closed anonymity & anti-tracing routing layer.

Default proxy mode (v1.4.0): Ziokt Community Multi-Hop Proxy (`ziokt_multihop`),
powered directly by Ziokt's native `peer_proxy` (2..4 nested TLS 1.3 MemoryBIO hops
with pinned certificate fingerprints) and `peer_directory` (signed community peer
discovery + ANO route admission), with automatic fail-closed fallback to Tor / I2P /
SOCKS5 when configured and zero silent clearnet leaks.
"""
import http.client
import io
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import socketserver
import ssl
import struct
import sys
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

HEX64 = re.compile(r'^[0-9a-f]{64}$')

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
    """Raised when fail-closed anti-tracing policy blocks a clearnet connection."""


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


def _validate_abs_optional_path(val, field_name):
    if val is None or val == '':
        return ''
    if not isinstance(val, str) or len(val) > 512:
        raise ValueError(f'invalid {field_name}')
    p = Path(val.strip())
    if not p.is_absolute() or '..' in p.parts:
        raise ValueError(f'{field_name} must be an absolute path without traversal')
    return str(p)


def config_path(data_dir=None):
    override = os.getenv('ZC_PRIVACY_FILE', '').strip()
    if override:
        return Path(override)
    base = Path(data_dir) if data_dir is not None else Path(os.getenv('ZC_DATA', '/var/lib/zhicang'))
    return base / 'private' / 'privacy.json'


def env_defaults():
    cfg = dict(DEFAULTS)
    cfg['multihop_hops'] = []
    mode = os.getenv('ZC_PRIVACY_MODE', '').strip().lower()
    if mode:
        if mode not in VALID_MODES:
            raise ValueError(f'invalid ZC_PRIVACY_MODE: {mode}')
        cfg['mode'] = mode
    clear = os.getenv('ZC_ALLOW_CLEARNET', '').strip()
    if clear:
        cfg['allow_clearnet_fallback'] = _parse_bool(clear)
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
        ):
            cfg[k] = _parse_bool(v)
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


def _probe_multihop(cfg):
    """Probe Ziokt Community Multi-Hop configuration (discovered-peers or explicit 2..4 hops)."""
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
    disc_path = (cfg.get('multihop_discovery_config') or '').strip()
    if disc_path and Path(disc_path).is_file():
        try:
            from ziokt.peer_directory import load_directory
            directory, dcfg = load_directory(disc_path)
            peers = directory.peers('proxy')
            need = int(dcfg.get('hop_count', cfg.get('multihop_hop_count', 2)))
            info['source'] = 'ziokt_peer_directory'
            info['discovered_peers'] = len(peers)
            info['hop_count'] = need
            if len(peers) >= need:
                # Verify first candidate hop is reachable if literal IP
                first = peers[0]['endpoint']
                reachable = True if first['host'].endswith(('.onion', '.i2p')) else _probe_tcp(first['host'], int(first['port']), timeout=0.3)
                info['entry_reachable'] = reachable
                info['ready'] = reachable
            return info
        except Exception as exc:
            info['error'] = str(exc)[:120]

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
    mh = _probe_multihop(c)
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

    Default mode is `ziokt_multihop` (Ziokt native 2..4-hop nested TLS 1.3 peer proxy).
    """
    c = load(data_dir=data_dir) if cfg is None else cfg
    p = probe(c) if probed is None else probed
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
        if p.get('ziokt_multihop_ready'):
            bport = int(mh.get('bridge_port') or _bridge_state['port'] or c.get('multihop_socks_bridge_port') or 0)
            return {
                'transport': 'ziokt_multihop',
                'anonymous': True,
                'blocked': False,
                'reason': 'ziokt_multihop_active',
                'multihop_source': mh.get('source', 'explicit_peer_multihop'),
                'hops': int(mh.get('hop_count') or len(c.get('multihop_hops') or []) or c.get('multihop_hop_count', 2)),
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
    if p.get('ziokt_multihop_ready'):
        mh = p.get('ziokt_multihop') or {}
        bport = int(mh.get('bridge_port') or _bridge_state['port'] or c.get('multihop_socks_bridge_port') or 0)
        return {
            'transport': 'ziokt_multihop',
            'anonymous': True,
            'blocked': False,
            'reason': 'auto_ziokt_multihop_active',
            'multihop_source': mh.get('source', 'explicit_peer_multihop'),
            'hops': int(mh.get('hop_count') or c.get('multihop_hop_count', 2)),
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


def resolve_multihop_carrier(cfg, dest_host, dest_port):
    """Build and strictly validate a Ziokt `peer-multihop` carrier for (dest_host, dest_port)."""
    from ziokt.peer_proxy import validate_peer_carrier

    disc_path = (cfg.get('multihop_discovery_config') or '').strip()
    if disc_path and Path(disc_path).is_file():
        from ziokt.peer_directory import load_directory
        directory, dcfg = load_directory(disc_path)
        hops = int(dcfg.get('hop_count', cfg.get('multihop_hop_count', 2)))
        carrier = directory.build_route(hops, dcfg['client_tls'], (dest_host, int(dest_port)), randomize=True)
        if cfg.get('multihop_deadline_seconds') and 'deadline_seconds' not in carrier:
            carrier['deadline_seconds'] = int(cfg['multihop_deadline_seconds'])
        validate_peer_carrier(carrier, dest_host)
        return carrier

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
    """Open a real Ziokt nested TLS 1.3 multi-hop tunnel via `ziokt.peer_proxy.connect_peer`."""
    from ziokt.peer_proxy import connect_peer

    c = load(data_dir=data_dir) if cfg is None else cfg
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

    carrier = resolve_multihop_carrier(c, target_host, int(dest_port))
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

                    # Single-threaded select pump: strictly respects ziokt.peer_proxy.TLSStream's
                    # single-thread SSLObject/MemoryBIO contract and handles TLS 1.3 control records.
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
            # Fail-closed for BT until loopback SOCKS5 bridge is bound to Ziokt multi-hop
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
            'proxy_type': 2,  # libtorrent socks5 via loopback Ziokt Multi-Hop bridge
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
    hdrs = {'User-Agent': 'Ziokt-Library/1.4'}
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
            f"反溯源保护已拦截明网外连（{route['reason']}）。请配置 Ziokt 社区多跳代理节点，或启动 Tor / I2P，或在隐私设置中显式开启允许明网。"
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
    return {
        'mode': st['config']['mode'],
        'allow_clearnet_fallback': st['config']['allow_clearnet_fallback'],
        'multihop_fallback_to_onion': st['config'].get('multihop_fallback_to_onion', True),
        'force_anonymous_bt': st['config']['force_anonymous_bt'],
        'remote_dns_only': st['config']['remote_dns_only'],
        'transport': st['route']['transport'],
        'anonymous': st['route']['anonymous'],
        'blocked': st['route']['blocked'],
        'reason': st['route']['reason'],
        'ziokt_multihop_ready': bool(st['probe'].get('ziokt_multihop_ready')),
        'ziokt_multihop_hops': int(mh.get('hop_count', 0)),
        'ziokt_multihop_source': mh.get('source', 'unconfigured'),
        'tor_ready': st['probe']['tor_socks_ready'],
        'i2p_ready': st['probe']['i2p_sam_ready'] or st['probe']['i2p_http_ready'],
        'custom_socks5_ready': st['probe']['custom_socks5_ready'],
    }


def status(data_dir=None, path=None):
    c = load(data_dir=data_dir, path=path)
    p = probe(c)
    r = effective_route(c, data_dir=data_dir, probed=p)
    safe_cfg = dict(c)
    if safe_cfg.get('socks5_password'):
        safe_cfg['socks5_password'] = '***'
    return {
        'config': safe_cfg,
        'probe': p,
        'route': r,
        'multihop_bridge': multihop_bridge_status(),
        'guidance': {
            'ziokt_multihop': '默认启用 Ziokt 社区多跳代理（2..4 跳嵌套 TLS 1.3 `ziokt.peer_proxy` / `ziokt.peer_directory`），配置 2..4 个社区代理跳点或 discovery.json 即可直连；无多跳节点时自动回退至 Tor/I2P，绝不静默暴露真实 IP。',
            'tor_install': 'apt install tor / brew install tor / winget install TorProject.TorBrowser / pkg install tor',
            'arti_install': 'cargo install arti (Rust Tor client on 127.0.0.1:9150)',
            'i2p_install': 'apt install i2pd / brew install i2pd / winget install PurpleI2P.i2pd / pkg install i2pd',
        },
    }
