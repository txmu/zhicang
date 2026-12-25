"""Shared BitTorrent rate-limit, queue, stall-retry, and opt-in NAT policy."""
import ipaddress
import json
import os
from pathlib import Path

DEFAULTS = {
    'upload_limit_kib': 0,
    'download_limit_kib': 0,
    'connections_limit': 0,
    'active_downloads': 0,
    'active_seeds': 0,
    'enable_upnp': False,
    'enable_natpmp': False,
    'enable_lsd': False,
    'enable_dht': True,
    'stall_retry_seconds': 600,
    'external_ip': '',
}

ENV_MAP = {
    'upload_limit_kib': ('ZC_BT_UPLOAD_KIB', int),
    'download_limit_kib': ('ZC_BT_DOWNLOAD_KIB', int),
    'connections_limit': ('ZC_BT_MAX_CONNS', int),
    'active_downloads': ('ZC_BT_ACTIVE_DOWNLOADS', int),
    'active_seeds': ('ZC_BT_ACTIVE_SEEDS', int),
    'enable_upnp': ('ZC_BT_UPNP', bool),
    'enable_natpmp': ('ZC_BT_NATPMP', bool),
    'enable_lsd': ('ZC_BT_LSD', bool),
    'enable_dht': ('ZC_BT_DHT', bool),
    'stall_retry_seconds': ('ZC_BT_STALL_RETRY_SECONDS', int),
    'external_ip': ('ZC_BT_EXTERNAL_IP', str),
}

INT_LIMITS = {
    'upload_limit_kib': 10_485_760,
    'download_limit_kib': 10_485_760,
    'connections_limit': 10_000,
    'active_downloads': 1_000,
    'active_seeds': 10_000,
    'stall_retry_seconds': 86_400,
}


def _parse_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ('1', 'true', 'yes', 'on'):
            return True
        if low in ('0', 'false', 'no', 'off', ''):
            return False
    raise ValueError('expected boolean')


def _parse_int(key, value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f'invalid {key}')
    parsed = int(value)
    if parsed < 0 or parsed > INT_LIMITS[key]:
        raise ValueError(f'{key} out of range')
    return parsed


def _parse_ip(value):
    if not isinstance(value, str):
        raise ValueError('invalid external_ip')
    text = value.strip()
    if not text:
        return ''
    return str(ipaddress.ip_address(text))


def validate(updates, base=None):
    """Validate partial policy dict and return a complete normalized policy."""
    if not isinstance(updates, dict):
        raise ValueError('policy must be an object')
    policy = dict(DEFAULTS if base is None else base)
    for key, value in updates.items():
        if key not in DEFAULTS:
            raise ValueError(f'unknown policy key: {key}')
        if isinstance(DEFAULTS[key], bool):
            policy[key] = _parse_bool(value)
        elif key == 'external_ip':
            policy[key] = _parse_ip(value)
        else:
            policy[key] = _parse_int(key, value)
    return policy


def env_defaults():
    """Build policy defaults overridden by environment variables."""
    updates = {}
    for key, (env_name, kind) in ENV_MAP.items():
        raw = os.getenv(env_name)
        if raw is None:
            continue
        if kind is bool:
            updates[key] = _parse_bool(raw)
        elif kind is int:
            updates[key] = _parse_int(key, raw)
        else:
            updates[key] = _parse_ip(raw)
    return validate(updates)


def policy_path(data_dir=None):
    override = os.getenv('ZC_BT_POLICY_FILE')
    if override:
        return Path(override)
    base = Path(data_dir) if data_dir is not None else Path(os.getenv('ZC_DATA', '/var/lib/zhicang'))
    return base / 'private' / 'bt-policy.json'


def load(path=None, data_dir=None):
    """Load policy from JSON file over env defaults; fall back to env defaults if absent."""
    base = env_defaults()
    target = Path(path) if path is not None else policy_path(data_dir)
    if not target.exists():
        return base
    data = json.loads(target.read_bytes())
    return validate(data, base=base)


def save(updates, path=None, data_dir=None):
    """Validate, merge, and atomically persist policy updates."""
    target = Path(path) if path is not None else policy_path(data_dir)
    current = load(target)
    merged = validate(updates, base=current)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix('.tmp')
    tmp.write_bytes(json.dumps(merged, sort_keys=True, separators=(',', ':')).encode())
    if target.parent.name != 'private':
        try:
            target.parent.chmod(0o755)
            tmp.chmod(0o644)
        except OSError:
            pass
    tmp.replace(target)
    return merged


def session_settings(policy, listen_interfaces=None, data_dir=None, listen_port=0, privacy_cfg=None, probed=None):
    """Map normalized policy + fail-closed Tor/I2P/SOCKS5 privacy settings into libtorrent settings."""
    cfg = {
        'enable_upnp': policy['enable_upnp'],
        'enable_natpmp': policy['enable_natpmp'],
        'enable_lsd': policy['enable_lsd'],
        'enable_dht': policy['enable_dht'],
        'enable_ip_notifier': False,
        'upload_rate_limit': policy['upload_limit_kib'] * 1024,
        'download_rate_limit': policy['download_limit_kib'] * 1024,
    }
    if policy['connections_limit'] > 0:
        cfg['connections_limit'] = policy['connections_limit']
    if policy['active_downloads'] > 0:
        cfg['active_downloads'] = policy['active_downloads']
    if policy['active_seeds'] > 0:
        cfg['active_seeds'] = policy['active_seeds']
    if listen_interfaces is not None:
        cfg['listen_interfaces'] = listen_interfaces
    if privacy_cfg is not None or data_dir is not None:
        import privacy
        cfg, _route = privacy.apply_bt_privacy(cfg, cfg=privacy_cfg, data_dir=data_dir, listen_port=listen_port, probed=probed)
    return cfg


def apply_session(ses, policy, data_dir=None, listen_port=0):
    """Apply updated policy + privacy controls to a live libtorrent session."""
    ses.apply_settings(session_settings(policy, data_dir=data_dir, listen_port=listen_port))


def public_summary(policy):
    """Return safe, non-sensitive summary suitable for public pages and APIs."""
    return {
        'upload_limit_kib': policy['upload_limit_kib'],
        'download_limit_kib': policy['download_limit_kib'],
        'connections_limit': policy['connections_limit'],
        'active_downloads': policy['active_downloads'],
        'active_seeds': policy['active_seeds'],
        'enable_upnp': policy['enable_upnp'],
        'enable_natpmp': policy['enable_natpmp'],
        'enable_lsd': policy['enable_lsd'],
        'enable_dht': policy['enable_dht'],
        'stall_retry_seconds': policy['stall_retry_seconds'],
    }
