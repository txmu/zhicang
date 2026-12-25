"""Default fail-closed anonymity & anti-tracing routing layer (Tor / I2P SAM / SOCKS5).

Integrates Ziokt's native tor_control and i2p modules alongside pure-Python RFC 1928
SOCKS5 (remote DNS, zero external dependencies) and I2P HTTP/SAM tunnels so BitTorrent,
outbound metadata/migrator fetches, and chain P2P never silently expose a user's real IP.
"""
import http.client
import ipaddress
import json
import os
import shutil
import socket
import ssl
import struct
import threading
import urllib.parse
import urllib.request
from pathlib import Path

lock = threading.Lock()

VALID_MODES = ('auto_onion', 'tor_strict', 'i2p_strict', 'socks5', 'clearnet_opt_in')

DEFAULTS = {
    'mode': 'auto_onion',
    'allow_clearnet_fallback': False,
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


def config_path(data_dir=None):
    override = os.getenv('ZC_PRIVACY_FILE', '').strip()
    if override:
        return Path(override)
    base = Path(data_dir) if data_dir is not None else Path(os.getenv('ZC_DATA', '/var/lib/zhicang'))
    return base / 'private' / 'privacy.json'


def env_defaults():
    cfg = dict(DEFAULTS)
    mode = os.getenv('ZC_PRIVACY_MODE', '').strip().lower()
    if mode:
        if mode not in VALID_MODES:
            raise ValueError(f'invalid ZC_PRIVACY_MODE: {mode}')
        cfg['mode'] = mode
    clear = os.getenv('ZC_ALLOW_CLEARNET', '').strip()
    if clear:
        cfg['allow_clearnet_fallback'] = _parse_bool(clear)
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
        elif k in ('allow_clearnet_fallback', 'force_anonymous_bt', 'remote_dns_only', 'bind_loopback_when_anonymous'):
            cfg[k] = _parse_bool(v)
        elif k in ('tor_socks_port', 'tor_control_port', 'i2p_sam_port', 'i2p_http_port'):
            cfg[k] = _parse_port(v, allow_zero=False)
        elif k == 'socks5_port':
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


def probe(cfg=None, data_dir=None):
    """Actively probe local Tor, Arti/Tor-Browser, I2P SAM/HTTP, and custom SOCKS5 endpoints."""
    c = load(data_dir=data_dir) if cfg is None else cfg
    tor_9050 = _probe_socks5(c['tor_socks_host'], c['tor_socks_port'])
    tor_9150 = False if (tor_9050 or c['tor_socks_port'] == 9150) else _probe_socks5(c['tor_socks_host'], 9150)
    tor_port = c['tor_socks_port'] if tor_9050 else (9150 if tor_9150 else 0)
    i2p_sam = _probe_i2p_sam(c['i2p_sam_host'], c['i2p_sam_port'])
    i2p_http = _probe_tcp(c['i2p_http_host'], c['i2p_http_port'])
    custom_socks = _probe_socks5(c['socks5_host'], c['socks5_port']) if c['socks5_port'] > 0 else False
    tor_ctrl = _probe_tcp(c['tor_control_host'], c['tor_control_port'])

    ziokt_modules = {}
    for mod in ('ziokt.tor_control', 'ziokt.i2p', 'ziokt.carbon_net', 'ziokt.resilient_transport'):
        try:
            __import__(mod)
            ziokt_modules[mod] = True
        except Exception:
            ziokt_modules[mod] = False

    binaries = {name: bool(shutil.which(name)) for name in ('tor', 'arti', 'i2pd', 'i2prouter', 'torsocks', 'proxychains4')}
    return {
        'tor_socks_ready': bool(tor_port),
        'tor_socks_port_detected': tor_port,
        'tor_control_ready': tor_ctrl,
        'i2p_sam_ready': i2p_sam,
        'i2p_http_ready': i2p_http,
        'custom_socks5_ready': custom_socks,
        'ziokt_modules': ziokt_modules,
        'installed_daemons': binaries,
    }


def effective_route(cfg=None, data_dir=None, probed=None):
    """Resolve the active privacy transport or fail-closed block state."""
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

    if mode == 'tor_strict':
        if p['tor_socks_ready']:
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
        if p['i2p_sam_ready'] or p['i2p_http_ready']:
            return {
                'transport': 'i2p',
                'anonymous': True,
                'blocked': False,
                'reason': 'i2p_active',
                'proxy_host': c['i2p_sam_host'] if p['i2p_sam_ready'] else c['i2p_http_host'],
                'proxy_port': c['i2p_sam_port'] if p['i2p_sam_ready'] else c['i2p_http_port'],
                'http_proxy_port': c['i2p_http_port'] if p['i2p_http_ready'] else 0,
                'sam_port': c['i2p_sam_port'] if p['i2p_sam_ready'] else 0,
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
        if p['custom_socks5_ready']:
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

    # Default 'auto_onion': Tor -> I2P -> custom SOCKS5 -> fail-closed unless allow_clearnet_fallback=True
    if p['tor_socks_ready']:
        return {
            'transport': 'tor_socks5',
            'anonymous': True,
            'blocked': False,
            'reason': 'auto_tor_active',
            'proxy_host': c['tor_socks_host'],
            'proxy_port': p['tor_socks_port_detected'],
        }
    if p['i2p_sam_ready'] or p['i2p_http_ready']:
        return {
            'transport': 'i2p',
            'anonymous': True,
            'blocked': False,
            'reason': 'auto_i2p_active',
            'proxy_host': c['i2p_sam_host'] if p['i2p_sam_ready'] else c['i2p_http_host'],
            'proxy_port': c['i2p_sam_port'] if p['i2p_sam_ready'] else c['i2p_http_port'],
            'http_proxy_port': c['i2p_http_port'] if p['i2p_http_ready'] else 0,
            'sam_port': c['i2p_sam_port'] if p['i2p_sam_ready'] else 0,
        }
    if p['custom_socks5_ready']:
        return {
            'transport': 'socks5',
            'anonymous': True,
            'blocked': False,
            'reason': 'auto_socks5_active',
            'proxy_host': c['socks5_host'],
            'proxy_port': c['socks5_port'],
        }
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


def apply_bt_privacy(bt_cfg, cfg=None, data_dir=None, listen_port=0, probed=None):
    """Apply fail-closed Tor/I2P/SOCKS5 privacy controls to a libtorrent session settings dict.

    Returns (updated_cfg, route_dict). When route['blocked'] is True, callers MUST NOT
    start clearnet BitTorrent listeners or connect to clearnet peers.
    """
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

    if route['transport'] in ('tor_socks5', 'socks5'):
        has_auth = bool(c['socks5_username']) and route['transport'] == 'socks5'
        out.update({
            'anonymous_mode': bool(c['force_anonymous_bt']),
            'proxy_type': 3 if has_auth else 2,  # libtorrent socks5_pw=3, socks5=2
            'proxy_hostname': route['proxy_host'],
            'proxy_port': int(route['proxy_port']),
            'proxy_hostnames': bool(c['remote_dns_only']),
            'proxy_peer_connections': True,
            'proxy_tracker_connections': True,
            'enable_upnp': False,
            'enable_natpmp': False,
            'enable_lsd': False,
            'enable_dht': False,  # UDP DHT bypasses SOCKS5 and leaks real IP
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


def fetch_url(url, data_dir=None, headers=None, timeout=30, cfg=None, probed=None):
    """Fetch an HTTP/HTTPS URL through the active privacy route (fail-closed for non-loopback)."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError('only http/https URLs supported')
    host = parsed.hostname or ''
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    hdrs = {'User-Agent': 'Ziokt-Library/1.2'}
    if headers:
        hdrs.update(headers)

    # Loopback requests never leave the machine
    if _is_loopback_host(host):
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
            return r.read()

    c = load(data_dir=data_dir) if cfg is None else cfg
    route = effective_route(c, data_dir=data_dir, probed=probed)
    if route['blocked']:
        raise PrivacyBlockedError(
            f"反溯源保护已拦截明网外连（{route['reason']}）。请启动 Tor / Arti / I2P，或在隐私设置中显式开启允许明网。"
        )

    if route['transport'] == 'clearnet':
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()

    if route['transport'] == 'i2p' and route.get('http_proxy_port'):
        proxy_url = f"http://{c['i2p_http_host']}:{route['http_proxy_port']}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy_url, 'https': proxy_url}))
        req = urllib.request.Request(url, headers=hdrs)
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
            conn.request('GET', path, headers=hdrs)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status >= 400:
                raise OSError(f'HTTP {resp.status} via {route["transport"]}')
            return body
        finally:
            conn.close()

    raise PrivacyBlockedError(f"unsupported privacy transport for HTTP: {route['transport']}")


def public_summary(st):
    """Non-sensitive summary safe for public status pages & MCP."""
    return {
        'mode': st['config']['mode'],
        'allow_clearnet_fallback': st['config']['allow_clearnet_fallback'],
        'force_anonymous_bt': st['config']['force_anonymous_bt'],
        'remote_dns_only': st['config']['remote_dns_only'],
        'transport': st['route']['transport'],
        'anonymous': st['route']['anonymous'],
        'blocked': st['route']['blocked'],
        'reason': st['route']['reason'],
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
        'guidance': {
            'tor_install': 'apt install tor / brew install tor / winget install TorProject.TorBrowser / pkg install tor',
            'arti_install': 'cargo install arti (Rust Tor client on 127.0.0.1:9150)',
            'i2p_install': 'apt install i2pd / brew install i2pd / winget install PurpleI2P.i2pd / pkg install i2pd',
        },
    }
