"""Elephant integration: opt-in idle-disk content-addressed shard storage & quota controller."""
import hashlib
import json
import os
import re
import shutil
import threading
from pathlib import Path

DEFAULT_MIN_FREE_BYTES = 1_572_864_000  # 1.5 GiB safety floor
MAX_SHARD_BYTES = 16 * 1024 * 1024      # 16 MiB per shard cap
HEX64 = re.compile(r'^[0-9a-f]{64}$')
lock = threading.Lock()


def storage_dir(data_dir):
    override = os.getenv('ZC_ELEPHANT_DIR', '').strip()
    return Path(override) if override else Path(data_dir) / 'elephant'


def shards_dir(data_dir):
    return storage_dir(data_dir) / 'shards'


def config_path(data_dir):
    return Path(data_dir) / 'private' / 'elephant.json'


def _defaults():
    return {
        'enabled': os.getenv('ZC_ELEPHANT_ENABLED', '').strip().lower() in ('1', 'true', 'yes'),
        'budget_bytes': max(0, int(os.getenv('ZC_ELEPHANT_BUDGET_BYTES', '0') or '0')),
        'min_free_bytes': max(0, int(os.getenv('ZC_ELEPHANT_MIN_FREE_BYTES', str(DEFAULT_MIN_FREE_BYTES)) or str(DEFAULT_MIN_FREE_BYTES))),
    }


def load_config(data_dir):
    base = _defaults()
    path = config_path(data_dir)
    if not path.exists():
        return base
    raw = json.loads(path.read_bytes())
    return validate(raw, base=base)


def validate(updates, base=None):
    if not isinstance(updates, dict):
        raise ValueError('elephant config must be an object')
    cfg = dict(_defaults() if base is None else base)
    for k, v in updates.items():
        if k == 'enabled':
            if not isinstance(v, bool):
                raise ValueError('enabled must be boolean')
            cfg['enabled'] = v
        elif k in ('budget_bytes', 'min_free_bytes'):
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError(f'invalid {k}')
            n = int(v)
            if n < 0:
                raise ValueError(f'{k} must be non-negative')
            cfg[k] = n
        else:
            raise ValueError(f'unknown elephant key: {k}')
    return cfg


def save_config(data_dir, updates):
    with lock:
        cfg = validate(updates, base=load_config(data_dir))
        target = config_path(data_dir)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(cfg, sort_keys=True, separators=(',', ':')).encode())
        tmp.replace(target)
    return status(data_dir)


def _dir_used_bytes(path):
    if not path.exists():
        return 0
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                p = Path(root) / name
                if not p.is_symlink():
                    total += p.stat().st_size
            except OSError:
                continue
    return total


def _shard_path(data_dir, sha256_hex):
    if not isinstance(sha256_hex, str) or not HEX64.fullmatch(sha256_hex):
        raise ValueError('invalid shard digest')
    return shards_dir(data_dir) / sha256_hex


def list_shards(data_dir, limit=200):
    sdir = shards_dir(data_dir)
    if not sdir.exists():
        return []
    rows = []
    for p in sdir.iterdir():
        if p.is_symlink() or not p.is_file() or not HEX64.fullmatch(p.name):
            continue
        try:
            st = p.stat()
            rows.append({'sha256': p.name, 'size': st.st_size, 'mtime': int(st.st_mtime)})
        except OSError:
            continue
    rows.sort(key=lambda x: x['mtime'], reverse=True)
    return rows[:max(1, min(int(limit), 1000))]


def put_shard(data_dir, raw_bytes):
    """Store a content-addressed shard if permitted by Elephant quota & safety floor."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        raise ValueError('empty shard')
    if len(raw_bytes) > MAX_SHARD_BYTES:
        raise ValueError(f'shard exceeds {MAX_SHARD_BYTES} bytes')
    digest = hashlib.sha256(raw_bytes).hexdigest()
    with lock:
        target = _shard_path(data_dir, digest)
        if target.exists():
            if target.is_symlink():
                raise ValueError('unsafe shard symlink')
            existing = target.read_bytes()
            if hashlib.sha256(existing).hexdigest() == digest:
                return {'sha256': digest, 'size': len(existing), 'deduplicated': True}
        allowed, reason, _ = check_allocation(data_dir, len(raw_bytes))
        if not allowed:
            raise ValueError(f'elephant allocation denied: {reason}')
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = target.with_suffix('.tmp')
        tmp.write_bytes(raw_bytes)
        tmp.replace(target)
        return {'sha256': digest, 'size': len(raw_bytes), 'deduplicated': False}


def get_shard(data_dir, sha256_hex):
    """Read and SHA-256 verify a stored shard."""
    target = _shard_path(data_dir, sha256_hex)
    if target.is_symlink() or not target.is_file():
        raise FileNotFoundError('shard not found')
    raw = target.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha256_hex:
        raise ValueError('shard integrity mismatch')
    return raw


def verify_shard(data_dir, sha256_hex, offset=0, length=None):
    """Verify shard integrity and optionally hash a requested byte slice."""
    raw = get_shard(data_dir, sha256_hex)
    if type(offset) is not int or offset < 0 or offset > len(raw):
        raise ValueError('invalid offset')
    end = len(raw) if length is None else offset + length
    if type(end) is not int or end < offset or end > len(raw):
        raise ValueError('invalid length')
    chunk = raw[offset:end]
    return {
        'sha256': sha256_hex,
        'size': len(raw),
        'verified': True,
        'slice_offset': offset,
        'slice_length': len(chunk),
        'slice_sha256': hashlib.sha256(chunk).hexdigest(),
    }


def delete_shard(data_dir, sha256_hex):
    with lock:
        target = _shard_path(data_dir, sha256_hex)
        if target.is_symlink():
            raise ValueError('unsafe shard symlink')
        existed = target.exists()
        target.unlink(missing_ok=True)
        return {'sha256': sha256_hex, 'deleted': existed}


def _daemon_status():
    raw_path = os.getenv('ZC_ELEPHANT_STATUS', '').strip()
    if not raw_path:
        return {'configured': False, 'online': False}
    try:
        data = json.loads(Path(raw_path).read_bytes())
        return {'configured': True, 'online': True, 'reported': data}
    except Exception:
        return {'configured': True, 'online': False}


def status(data_dir):
    """Return safe disk usage, quota, shard count, and safety-floor status."""
    cfg = load_config(data_dir)
    target = storage_dir(data_dir)
    probe = target if target.exists() else Path(data_dir)
    usage = shutil.disk_usage(probe if probe.exists() else '/')
    used = _dir_used_bytes(target)
    available_for_budget = max(0, usage.free - cfg['min_free_bytes'])
    effective_budget = min(cfg['budget_bytes'], used + available_for_budget) if cfg['budget_bytes'] > 0 else 0
    can_write = bool(cfg['enabled']) and cfg['budget_bytes'] > 0 and usage.free > cfg['min_free_bytes'] and used < effective_budget
    sdir = shards_dir(data_dir)
    shard_count = sum(1 for p in sdir.iterdir() if not p.is_symlink() and p.is_file() and HEX64.fullmatch(p.name)) if sdir.exists() else 0
    return {
        'engine': 'elephant-idle-disk',
        'enabled': cfg['enabled'],
        'budget_bytes': cfg['budget_bytes'],
        'effective_budget_bytes': effective_budget,
        'used_bytes': used,
        'free_bytes': usage.free,
        'total_bytes': usage.total,
        'min_free_bytes': cfg['min_free_bytes'],
        'shard_count': shard_count,
        'can_accept_shards': can_write,
        'daemon': _daemon_status(),
    }


def check_allocation(data_dir, size_bytes):
    """Check whether a new shard/object of size_bytes fits within Elephant quota & safety floor."""
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
        raise ValueError('invalid size_bytes')
    st = status(data_dir)
    if not st['enabled']:
        return False, 'elephant_disabled', st
    if st['budget_bytes'] <= 0:
        return False, 'budget_not_set', st
    if st['free_bytes'] - size_bytes < st['min_free_bytes']:
        return False, 'below_min_free_floor', st
    if st['used_bytes'] + size_bytes > st['effective_budget_bytes']:
        return False, 'exceeds_effective_budget', st
    return True, 'ok', st
