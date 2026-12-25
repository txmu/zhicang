"""Elephant idle-disk distributed storage & GF(2^8) Reed-Solomon fine-grained cold redundancy.

Enabled by default in v1.2.0 with smart auto-budgeting while strictly enforcing the
1.5 GiB (1,572,864,000 B) system disk safety floor. Supports content-addressed shards
(up to 16 MiB) and fine-grained RS(k, m) erasure-coded stripes (default k=4, m=2,
1 MiB stripes -> 256 KiB shards) capable of self-healing up to m lost/corrupted shards.
"""
import hashlib
import json
import os
import re
import shutil
import threading
import time
from pathlib import Path

import erasure

DEFAULT_MIN_FREE_BYTES = 1_572_864_000  # 1.5 GiB safety floor
DEFAULT_AUTO_BUDGET_CAP = 2 * 1024 * 1024 * 1024  # 2 GiB safe default ceiling on desktop disks
MAX_SHARD_BYTES = 16 * 1024 * 1024      # 16 MiB per shard cap
DEFAULT_STRIPE_BYTES = 1024 * 1024      # 1 MiB fine-grained stripe -> 256 KiB shards at k=4
DEFAULT_RS_K = 4
DEFAULT_RS_M = 2
HEX64 = re.compile(r'^[0-9a-f]{64}$')
lock = threading.Lock()


def storage_dir(data_dir):
    override = os.getenv('ZC_ELEPHANT_DIR', '').strip()
    return Path(override) if override else Path(data_dir) / 'elephant'


def shards_dir(data_dir):
    return storage_dir(data_dir) / 'shards'


def stripes_dir(data_dir):
    return storage_dir(data_dir) / 'stripes'


def config_path(data_dir):
    return Path(data_dir) / 'private' / 'elephant.json'


def _defaults():
    env_en = os.getenv('ZC_ELEPHANT_ENABLED', '1').strip().lower()
    enabled = env_en not in ('0', 'false', 'no', 'off')
    return {
        'enabled': enabled,
        'budget_bytes': max(0, int(os.getenv('ZC_ELEPHANT_BUDGET_BYTES', '0') or '0')),
        'auto_budget': os.getenv('ZC_ELEPHANT_AUTO_BUDGET', '1').strip().lower() not in ('0', 'false', 'no'),
        'min_free_bytes': max(0, int(os.getenv('ZC_ELEPHANT_MIN_FREE_BYTES', str(DEFAULT_MIN_FREE_BYTES)) or str(DEFAULT_MIN_FREE_BYTES))),
        'rs_data_shards': max(1, int(os.getenv('ZC_ELEPHANT_RS_K', str(DEFAULT_RS_K)) or str(DEFAULT_RS_K))),
        'rs_parity_shards': max(1, int(os.getenv('ZC_ELEPHANT_RS_M', str(DEFAULT_RS_M)) or str(DEFAULT_RS_M))),
        'stripe_bytes': max(4096, int(os.getenv('ZC_ELEPHANT_STRIPE_BYTES', str(DEFAULT_STRIPE_BYTES)) or str(DEFAULT_STRIPE_BYTES))),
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
        if k in ('enabled', 'auto_budget'):
            if not isinstance(v, bool):
                raise ValueError(f'{k} must be boolean')
            cfg[k] = v
        elif k in ('budget_bytes', 'min_free_bytes', 'stripe_bytes'):
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError(f'invalid {k}')
            n = int(v)
            if n < 0:
                raise ValueError(f'{k} must be non-negative')
            if k == 'stripe_bytes' and (n < 4096 or n > MAX_SHARD_BYTES):
                raise ValueError('stripe_bytes out of range (4096..16MiB)')
            cfg[k] = n
            if k == 'budget_bytes' and n > 0 and 'auto_budget' not in updates:
                cfg['auto_budget'] = False
        elif k in ('rs_data_shards', 'rs_parity_shards'):
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError(f'invalid {k}')
            n = int(v)
            if n < 1 or n > 64:
                raise ValueError(f'{k} must be 1..64')
            cfg[k] = n
        else:
            raise ValueError(f'unknown elephant key: {k}')
    if cfg['rs_data_shards'] + cfg['rs_parity_shards'] > 255:
        raise ValueError('rs_data_shards + rs_parity_shards must be <= 255')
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


def store_erasure_object(data_dir, raw_bytes, label='', k=None, m=None, stripe_bytes=None):
    """Split payload into fine-grained RS(k, m) erasure-coded shards and store in Elephant pool."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        raise ValueError('empty payload')
    cfg = load_config(data_dir)
    rs_k = int(k or cfg['rs_data_shards'])
    rs_m = int(m or cfg['rs_parity_shards'])
    s_size = int(stripe_bytes or cfg['stripe_bytes'])
    obj_sha = hashlib.sha256(raw_bytes).hexdigest()

    stripes_meta = []
    total_stored_bytes = 0
    for offset in range(0, len(raw_bytes), s_size):
        chunk = bytes(raw_bytes[offset:offset + s_size])
        shards, shard_len, orig_len = erasure.encode(chunk, k=rs_k, m=rs_m)
        shard_records = []
        for idx, sh in enumerate(shards):
            res = put_shard(data_dir, sh)
            total_stored_bytes += res['size']
            shard_records.append({
                'index': idx,
                'role': 'data' if idx < rs_k else 'parity',
                'sha256': res['sha256'],
                'size': res['size'],
            })
        stripes_meta.append({
            'stripe_index': len(stripes_meta),
            'offset': offset,
            'orig_size': orig_len,
            'shard_size': shard_len,
            'chunk_sha256': hashlib.sha256(chunk).hexdigest(),
            'shards': shard_records,
        })

    manifest = {
        'schema': 'zhicang.elephant.erasure.v1',
        'object_sha256': obj_sha,
        'label': (label or '')[:120],
        'size': len(raw_bytes),
        'k': rs_k,
        'm': rs_m,
        'stripe_bytes': s_size,
        'stripe_count': len(stripes_meta),
        'total_shard_bytes': total_stored_bytes,
        'redundancy_ratio': round((rs_k + rs_m) / rs_k, 3),
        'created_at': int(time.time()),
        'stripes': stripes_meta,
    }
    mdir = stripes_dir(data_dir)
    mdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    mpath = mdir / (obj_sha + '.json')
    tmp = mpath.with_suffix('.tmp')
    tmp.write_bytes(json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
    tmp.replace(mpath)
    return manifest


def list_stripes(data_dir, limit=100):
    mdir = stripes_dir(data_dir)
    if not mdir.exists():
        return []
    out = []
    for p in sorted(mdir.glob('*.json'), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_symlink() or not HEX64.fullmatch(p.stem):
            continue
        try:
            doc = json.loads(p.read_bytes())
            out.append({
                'object_sha256': doc['object_sha256'],
                'label': doc.get('label', ''),
                'size': doc['size'],
                'k': doc['k'],
                'm': doc['m'],
                'stripe_count': doc['stripe_count'],
                'redundancy_ratio': doc.get('redundancy_ratio'),
                'created_at': doc.get('created_at'),
            })
        except (OSError, ValueError, KeyError):
            continue
        if len(out) >= limit:
            break
    return out


def recover_erasure_object(data_dir, object_sha256, repair=False):
    """Recover exact original object from any k of (k+m) surviving shards; optionally self-heal lost shards."""
    if not HEX64.fullmatch(object_sha256):
        raise ValueError('invalid object_sha256')
    mpath = stripes_dir(data_dir) / (object_sha256 + '.json')
    if not mpath.is_file():
        raise FileNotFoundError('erasure manifest not found')
    manifest = json.loads(mpath.read_bytes())
    k, m = int(manifest['k']), int(manifest['m'])

    parts = []
    repaired_shards = 0
    missing_before = 0
    for st in manifest['stripes']:
        avail = {}
        missing_indices = []
        for srec in st['shards']:
            idx = int(srec['index'])
            try:
                avail[idx] = get_shard(data_dir, srec['sha256'])
            except (FileNotFoundError, ValueError):
                missing_indices.append((idx, srec['sha256']))
        missing_before += len(missing_indices)
        chunk = erasure.decode(avail, k=k, m=m, orig_size=int(st['orig_size']))
        if hashlib.sha256(chunk).hexdigest() != st['chunk_sha256']:
            raise ValueError(f"stripe {st['stripe_index']} checksum mismatch after RS decode")
        if repair and missing_indices:
            rebuilt_shards, _, _ = erasure.encode(chunk, k=k, m=m)
            for idx, expected_sha in missing_indices:
                sh_bytes = rebuilt_shards[idx]
                if hashlib.sha256(sh_bytes).hexdigest() != expected_sha:
                    raise ValueError('rebuilt shard digest mismatch')
                # Overwrite corrupted file if present, then re-store cleanly
                target = _shard_path(data_dir, expected_sha)
                target.unlink(missing_ok=True)
                put_shard(data_dir, sh_bytes)
                repaired_shards += 1
        parts.append(chunk)

    full = b''.join(parts)
    if hashlib.sha256(full).hexdigest() != object_sha256:
        raise ValueError('recovered object SHA-256 mismatch')
    return full, {'object_sha256': object_sha256, 'missing_detected': missing_before, 'repaired_shards': repaired_shards}


def audit_and_repair_stripes(data_dir, repair=True):
    """Audit all RS(k, m) erasure-coded cold redundancy manifests and self-heal degraded shards."""
    mdir = stripes_dir(data_dir)
    if not mdir.exists():
        return {'objects_checked': 0, 'healthy': 0, 'repaired_objects': 0, 'repaired_shards': 0, 'unrecoverable': 0}
    checked = healthy = repaired_objs = repaired_shards = unrec = 0
    for p in mdir.glob('*.json'):
        if p.is_symlink() or not HEX64.fullmatch(p.stem):
            continue
        checked += 1
        try:
            _, info = recover_erasure_object(data_dir, p.stem, repair=repair)
            if info['missing_detected'] == 0:
                healthy += 1
            elif info['repaired_shards'] > 0:
                repaired_objs += 1
                repaired_shards += info['repaired_shards']
            else:
                healthy += 1
        except Exception:
            unrec += 1
    return {
        'objects_checked': checked,
        'healthy': healthy,
        'repaired_objects': repaired_objs,
        'repaired_shards': repaired_shards,
        'unrecoverable': unrec,
    }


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
    """Return safe disk usage, smart auto-budget, RS erasure pool stats, and safety-floor status."""
    cfg = load_config(data_dir)
    target = storage_dir(data_dir)
    probe = target if target.exists() else Path(data_dir)
    usage = shutil.disk_usage(probe if probe.exists() else '/')
    used = _dir_used_bytes(target)
    available_for_budget = max(0, usage.free - cfg['min_free_bytes'])

    if cfg['budget_bytes'] > 0:
        configured_budget = cfg['budget_bytes']
        effective_budget = min(configured_budget, used + available_for_budget)
    elif cfg.get('auto_budget', True):
        # Smart auto-budget: 25% of free space above the 1.5 GiB safety floor, capped at 2 GiB
        configured_budget = min(DEFAULT_AUTO_BUDGET_CAP, int(available_for_budget * 0.25))
        effective_budget = min(configured_budget, used + available_for_budget)
    else:
        configured_budget = 0
        effective_budget = 0

    can_write = bool(cfg['enabled']) and effective_budget > 0 and usage.free > cfg['min_free_bytes'] and used < effective_budget
    sdir = shards_dir(data_dir)
    shard_count = sum(1 for p in sdir.iterdir() if not p.is_symlink() and p.is_file() and HEX64.fullmatch(p.name)) if sdir.exists() else 0
    mdir = stripes_dir(data_dir)
    stripe_count = sum(1 for p in mdir.glob('*.json') if not p.is_symlink() and HEX64.fullmatch(p.stem)) if mdir.exists() else 0
    return {
        'engine': 'elephant-erasure-pool',
        'enabled': cfg['enabled'],
        'auto_budget': bool(cfg.get('auto_budget', True)),
        'budget_bytes': cfg['budget_bytes'],
        'configured_or_auto_budget_bytes': configured_budget,
        'effective_budget_bytes': effective_budget,
        'used_bytes': used,
        'free_bytes': usage.free,
        'total_bytes': usage.total,
        'min_free_bytes': cfg['min_free_bytes'],
        'rs_data_shards': cfg['rs_data_shards'],
        'rs_parity_shards': cfg['rs_parity_shards'],
        'stripe_bytes': cfg['stripe_bytes'],
        'shard_count': shard_count,
        'stripe_count': stripe_count,
        'reedsolo_installed': erasure.has_reedsolo(),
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
    if st['effective_budget_bytes'] <= 0:
        return False, 'budget_not_set' if not st['auto_budget'] else 'below_min_free_floor', st
    if st['free_bytes'] - size_bytes < st['min_free_bytes']:
        return False, 'below_min_free_floor', st
    if st['used_bytes'] + size_bytes > st['effective_budget_bytes']:
        return False, 'exceeds_effective_budget', st
    return True, 'ok', st
