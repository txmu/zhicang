"""Elephant idle-disk distributed storage, GF(2^8) RS cold redundancy & cross-fault-domain placement (v1.4.0).

Enabled by default with smart auto-budgeting while strictly enforcing the 1.5 GiB
(1,572,864,000 B) system disk safety floor. Supports:
- Content-addressed shards (up to 16 MiB) and fine-grained RS(k, m) erasure-coded stripes
- Automatic RS(4,2) cold redundancy on book ingestion (`auto_erasure_on_ingest=True`)
- Anti-affinity cross-fault-domain placement planner across independent peer nodes / cold drives
- Authenticated shard push (`distribute_erasure_object`) and remote recovery (`fetch_remote=True`)
  routed strictly through `privacy.fetch_url` (Ziokt Multi-Hop / Tor / I2P).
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
import privacy

DEFAULT_MIN_FREE_BYTES = 1_572_864_000  # 1.5 GiB safety floor
DEFAULT_AUTO_BUDGET_CAP = 2 * 1024 * 1024 * 1024  # 2 GiB safe default ceiling on desktop disks
MAX_SHARD_BYTES = 16 * 1024 * 1024      # 16 MiB per shard cap
DEFAULT_STRIPE_BYTES = 1024 * 1024      # 1 MiB fine-grained stripe -> 256 KiB shards at k=4
DEFAULT_AUTO_ERASURE_MAX_BYTES = 32 * 1024 * 1024  # Auto-RS books <= 32 MiB on ingest
DEFAULT_RS_K = 4
DEFAULT_RS_M = 2
HEX64 = re.compile(r'^[0-9a-f]{64}$')
DOMAIN_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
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


def domains_path(data_dir):
    return Path(data_dir) / 'private' / 'elephant-domains.json'


def _defaults():
    env_en = os.getenv('ZC_ELEPHANT_ENABLED', '1').strip().lower()
    enabled = env_en not in ('0', 'false', 'no', 'off')
    auto_ing = os.getenv('ZC_ELEPHANT_AUTO_RS', '1').strip().lower() not in ('0', 'false', 'no', 'off')
    return {
        'enabled': enabled,
        'budget_bytes': max(0, int(os.getenv('ZC_ELEPHANT_BUDGET_BYTES', '0') or '0')),
        'auto_budget': os.getenv('ZC_ELEPHANT_AUTO_BUDGET', '1').strip().lower() not in ('0', 'false', 'no'),
        'auto_erasure_on_ingest': auto_ing,
        'auto_erasure_max_bytes': DEFAULT_AUTO_ERASURE_MAX_BYTES,
        'min_free_bytes': max(0, int(os.getenv('ZC_ELEPHANT_MIN_FREE_BYTES', str(DEFAULT_MIN_FREE_BYTES)) or str(DEFAULT_MIN_FREE_BYTES))),
        'rs_data_shards': max(1, int(os.getenv('ZC_ELEPHANT_RS_K', str(DEFAULT_RS_K)) or str(DEFAULT_RS_K))),
        'rs_parity_shards': max(1, int(os.getenv('ZC_ELEPHANT_RS_M', str(DEFAULT_RS_M)) or str(DEFAULT_RS_M))),
        'stripe_bytes': max(4096, int(os.getenv('ZC_ELEPHANT_STRIPE_BYTES', str(DEFAULT_STRIPE_BYTES)) or str(DEFAULT_STRIPE_BYTES))),
        'local_fault_domain': os.getenv('ZC_FAULT_DOMAIN', 'local').strip() or 'local',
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
        if k in ('enabled', 'auto_budget', 'auto_erasure_on_ingest'):
            if not isinstance(v, bool):
                raise ValueError(f'{k} must be boolean')
            cfg[k] = v
        elif k in ('budget_bytes', 'min_free_bytes', 'stripe_bytes', 'auto_erasure_max_bytes'):
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise ValueError(f'invalid {k}')
            n = int(v)
            if n < 0:
                raise ValueError(f'{k} must be non-negative')
            if k == 'stripe_bytes' and (n < 4096 or n > MAX_SHARD_BYTES):
                raise ValueError('stripe_bytes out of range (4096..16MiB)')
            if k == 'auto_erasure_max_bytes' and n > 256 * 1024 * 1024:
                raise ValueError('auto_erasure_max_bytes exceeds 256 MiB')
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
        elif k == 'local_fault_domain':
            if not isinstance(v, str) or not DOMAIN_ID_RE.fullmatch(v.strip()):
                raise ValueError('invalid local_fault_domain')
            cfg[k] = v.strip()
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
        tmp.write_bytes(json.dumps(cfg, sort_keys=True, separators=(',', ':')).encode('utf-8'))
        tmp.replace(target)
    return status(data_dir)


# ---- Cross-Fault-Domain Registry & Anti-Affinity Placement Scheduler ----

def list_fault_domains(data_dir, include_tokens=False):
    p = domains_path(data_dir)
    if not p.is_file():
        return []
    try:
        rows = json.loads(p.read_bytes())
        if not isinstance(rows, list):
            return []
        out = []
        for r in rows:
            item = dict(r)
            if not include_tokens and item.get('token'):
                item['token'] = '***'
            out.append(item)
        return out
    except (OSError, ValueError):
        return []


def register_fault_domain(data_dir, domain_id, fault_domain, endpoint, kind='http_peer', token='', capacity_bytes=0, active=True):
    """Register an independent fault-domain storage peer (remote HTTP/Onion peer or cold mount dir)."""
    if not isinstance(domain_id, str) or not DOMAIN_ID_RE.fullmatch(domain_id.strip()):
        raise ValueError('invalid domain_id')
    if not isinstance(fault_domain, str) or not DOMAIN_ID_RE.fullmatch(fault_domain.strip()):
        raise ValueError('invalid fault_domain')
    if kind not in ('http_peer', 'dir_replica'):
        raise ValueError('kind must be http_peer or dir_replica')
    ep = str(endpoint or '').strip()
    if kind == 'http_peer':
        if not (ep.startswith('http://') or ep.startswith('https://')) or len(ep) > 300:
            raise ValueError('http_peer endpoint must be http:// or https:// URL')
    else:
        p = Path(ep)
        if not p.is_absolute() or '..' in p.parts:
            raise ValueError('dir_replica endpoint must be a clean absolute directory path')
        if p.resolve() == shards_dir(data_dir).resolve():
            raise ValueError('dir_replica must be distinct from local shards directory')
    rec = {
        'id': domain_id.strip(),
        'fault_domain': fault_domain.strip(),
        'kind': kind,
        'endpoint': ep.rstrip('/') if kind == 'http_peer' else str(Path(ep)),
        'token': str(token or '').strip()[:256],
        'capacity_bytes': max(0, int(capacity_bytes or 0)),
        'active': bool(active),
        'updated_at': int(time.time()),
    }
    with lock:
        cur = list_fault_domains(data_dir, include_tokens=True)
        cur = [x for x in cur if x.get('id') != rec['id']]
        cur.append(rec)
        dp = domains_path(data_dir)
        dp.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = dp.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(cur, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
        tmp.replace(dp)
    safe = dict(rec)
    if safe.get('token'):
        safe['token'] = '***'
    return safe


def remove_fault_domain(data_dir, domain_id):
    with lock:
        cur = list_fault_domains(data_dir, include_tokens=True)
        nxt = [x for x in cur if x.get('id') != domain_id]
        dp = domains_path(data_dir)
        dp.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = dp.with_suffix('.tmp')
        tmp.write_bytes(json.dumps(nxt, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
        tmp.replace(dp)
    return {'deleted': domain_id, 'remaining': len(nxt)}


def compute_resilience(shard_domains, k: int, m: int):
    """Compute exact simultaneous fault-domain failures survived by an RS(k, m) stripe."""
    counts = {}
    for fd in shard_domains:
        counts[fd] = counts.get(fd, 0) + 1
    total_shards = len(shard_domains)
    desc = sorted(counts.values(), reverse=True)
    survives = 0
    lost = 0
    for c in desc:
        if total_shards - (lost + c) >= k:
            lost += c
            survives += 1
        else:
            break
    distinct = len(counts)
    max_per_domain = desc[0] if desc else 0
    compliant = distinct >= 2 and survives >= 1
    return {
        'distinct_fault_domains': distinct,
        'shards_per_domain': counts,
        'max_shards_per_domain': max_per_domain,
        'survives_domain_failures': survives,
        'cross_domain_compliant': compliant,
        'warning': '' if compliant else 'single_fault_domain_only',
    }


def plan_stripe_placement(data_dir, shard_count: int, k: int, m: int, include_local=True):
    """Build an anti-affinity placement list of length `shard_count` spreading across distinct fault domains."""
    cfg = load_config(data_dir)
    local_fd = cfg.get('local_fault_domain', 'local')
    candidates = []
    if include_local:
        candidates.append({'id': 'local', 'fault_domain': local_fd, 'kind': 'local', 'endpoint': str(shards_dir(data_dir))})
    for dom in list_fault_domains(data_dir, include_tokens=True):
        if dom.get('active', True):
            candidates.append(dom)
    if not candidates:
        candidates.append({'id': 'local', 'fault_domain': local_fd, 'kind': 'local', 'endpoint': str(shards_dir(data_dir))})

    # Group candidates by fault_domain and interleave round-robin to maximize fault-domain spread
    by_fd = {}
    for c in candidates:
        by_fd.setdefault(c['fault_domain'], []).append(c)
    fd_order = sorted(by_fd.keys(), key=lambda fd: (0 if fd == local_fd else 1, fd))
    fd_cursor = {fd: 0 for fd in fd_order}

    plan = []
    for i in range(shard_count):
        fd = fd_order[i % len(fd_order)]
        pool = by_fd[fd]
        node = pool[fd_cursor[fd] % len(pool)]
        fd_cursor[fd] += 1
        plan.append({
            'shard_index': i,
            'target_id': node['id'],
            'fault_domain': node['fault_domain'],
            'kind': node['kind'],
            'endpoint': node['endpoint'],
        })
    resilience = compute_resilience([p['fault_domain'] for p in plan], k, m)
    return {'plan': plan, 'resilience': resilience}


def _push_shard_to_domain(dom: dict, sha256_hex: str, raw_bytes: bytes, data_dir):
    if dom['kind'] == 'dir_replica':
        sdir = Path(dom['endpoint']) / 'shards'
        sdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        dest = sdir / sha256_hex
        if dest.is_symlink():
            raise ValueError('unsafe remote dir_replica symlink')
        tmp = dest.with_suffix('.tmp')
        tmp.write_bytes(raw_bytes)
        tmp.replace(dest)
        if hashlib.sha256(dest.read_bytes()).hexdigest() != sha256_hex:
            raise ValueError('dir_replica readback checksum mismatch')
        return {'verified': True, 'sha256': sha256_hex, 'size': len(raw_bytes)}

    if dom['kind'] == 'http_peer':
        url = dom['endpoint'].rstrip('/') + '/api/elephant-put'
        headers = {'Content-Type': 'application/octet-stream'}
        if dom.get('token'):
            headers['Authorization'] = 'Bearer ' + dom['token']
        raw_resp = privacy.fetch_url(url, data_dir=data_dir, headers=headers, method='POST', body=raw_bytes, timeout=30)
        res = json.loads(raw_resp.decode('utf-8'))
        if res.get('sha256') != sha256_hex:
            raise ValueError('remote peer returned mismatched shard digest')
        return {'verified': True, 'sha256': sha256_hex, 'size': len(raw_bytes)}
    raise ValueError(f"unsupported domain kind: {dom['kind']}")


def _fetch_shard_from_domain(dom: dict, sha256_hex: str, data_dir) -> bytes:
    if dom['kind'] == 'dir_replica':
        src = Path(dom['endpoint']) / 'shards' / sha256_hex
        if src.is_symlink() or not src.is_file():
            raise FileNotFoundError('shard absent on dir_replica')
        raw = src.read_bytes()
    elif dom['kind'] == 'http_peer':
        url = dom['endpoint'].rstrip('/') + f'/api/elephant-shard/{sha256_hex}'
        headers = {}
        if dom.get('token'):
            headers['Authorization'] = 'Bearer ' + dom['token']
        raw = privacy.fetch_url(url, data_dir=data_dir, headers=headers, method='GET', timeout=30)
    else:
        raise ValueError(f"unsupported domain kind: {dom['kind']}")
    if hashlib.sha256(raw).hexdigest() != sha256_hex:
        raise ValueError('remote shard checksum mismatch')
    return raw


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


def store_erasure_object(data_dir, raw_bytes, label='', k=None, m=None, stripe_bytes=None, distribute=False):
    """Split payload into fine-grained RS(k, m) erasure-coded shards and optionally distribute across fault domains."""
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
                'replicas': [{'target_id': 'local', 'fault_domain': cfg.get('local_fault_domain', 'local')}],
            })
        stripes_meta.append({
            'stripe_index': len(stripes_meta),
            'offset': offset,
            'orig_size': orig_len,
            'shard_size': shard_len,
            'chunk_sha256': hashlib.sha256(chunk).hexdigest(),
            'shards': shard_records,
        })

    local_res = compute_resilience([cfg.get('local_fault_domain', 'local')] * (rs_k + rs_m), rs_k, rs_m)
    manifest = {
        'schema': 'zhicang.elephant.erasure.v2',
        'object_sha256': obj_sha,
        'label': (label or '')[:120],
        'size': len(raw_bytes),
        'k': rs_k,
        'm': rs_m,
        'stripe_bytes': s_size,
        'stripe_count': len(stripes_meta),
        'total_shard_bytes': total_stored_bytes,
        'redundancy_ratio': round((rs_k + rs_m) / rs_k, 3),
        'resilience': local_res,
        'created_at': int(time.time()),
        'stripes': stripes_meta,
    }
    mdir = stripes_dir(data_dir)
    mdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    mpath = mdir / (obj_sha + '.json')
    tmp = mpath.with_suffix('.tmp')
    tmp.write_bytes(json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
    tmp.replace(mpath)
    if distribute and list_fault_domains(data_dir):
        dist = distribute_erasure_object(data_dir, obj_sha)
        manifest['distribution'] = dist
        manifest['resilience'] = dist['resilience']
    return manifest


def distribute_erasure_object(data_dir, object_sha256, prune_non_assigned_local=False):
    """Distribute RS(k, m) shards across registered distinct fault domains using anti-affinity scheduling."""
    if not HEX64.fullmatch(object_sha256):
        raise ValueError('invalid object_sha256')
    mpath = stripes_dir(data_dir) / (object_sha256 + '.json')
    if not mpath.is_file():
        raise FileNotFoundError('erasure manifest not found')
    manifest = json.loads(mpath.read_bytes())
    k, m = int(manifest['k']), int(manifest['m'])
    domains_by_id = {d['id']: d for d in list_fault_domains(data_dir, include_tokens=True) if d.get('active', True)}
    planned = plan_stripe_placement(data_dir, k + m, k, m, include_local=True)

    pushed = 0
    failed = []
    worst_resilience = None

    for st in manifest['stripes']:
        assigned_domains = []
        for srec in st['shards']:
            idx = int(srec['index'])
            target = planned['plan'][idx]
            replicas = list(srec.get('replicas') or [{'target_id': 'local', 'fault_domain': load_config(data_dir).get('local_fault_domain', 'local')}])
            tid = target['target_id']
            if tid != 'local' and tid in domains_by_id:
                dom = domains_by_id[tid]
                try:
                    raw_sh = get_shard(data_dir, srec['sha256'])
                    _push_shard_to_domain(dom, srec['sha256'], raw_sh, data_dir)
                    pushed += 1
                    if not any(r.get('target_id') == tid for r in replicas):
                        replicas.append({'target_id': tid, 'fault_domain': dom['fault_domain'], 'verified_at': int(time.time())})
                    if prune_non_assigned_local:
                        delete_shard(data_dir, srec['sha256'])
                        replicas = [r for r in replicas if r.get('target_id') != 'local']
                except Exception as exc:
                    failed.append({'stripe': st['stripe_index'], 'shard': idx, 'target_id': tid, 'error': str(exc)[:120]})
            srec['replicas'] = replicas
            # Primary domain for anti-affinity survivability scoring: prefer remote assigned domain if replicated
            primary_fd = target['fault_domain'] if any(r.get('target_id') == tid for r in replicas) else replicas[0]['fault_domain']
            assigned_domains.append(primary_fd)

        st_res = compute_resilience(assigned_domains, k, m)
        if worst_resilience is None or st_res['survives_domain_failures'] < worst_resilience['survives_domain_failures']:
            worst_resilience = st_res

    manifest['resilience'] = worst_resilience or planned['resilience']
    manifest['distributed_at'] = int(time.time())
    tmp = mpath.with_suffix('.tmp')
    tmp.write_bytes(json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
    tmp.replace(mpath)
    return {
        'object_sha256': object_sha256,
        'pushed_shards': pushed,
        'failed': failed,
        'resilience': manifest['resilience'],
    }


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
                'resilience': doc.get('resilience'),
                'created_at': doc.get('created_at'),
            })
        except (OSError, ValueError, KeyError):
            continue
        if len(out) >= limit:
            break
    return out


def recover_erasure_object(data_dir, object_sha256, repair=False, fetch_remote=True):
    """Recover exact original object from local + remote fault-domain shards and RS(k,m); optionally self-heal."""
    if not HEX64.fullmatch(object_sha256):
        raise ValueError('invalid object_sha256')
    mpath = stripes_dir(data_dir) / (object_sha256 + '.json')
    if not mpath.is_file():
        raise FileNotFoundError('erasure manifest not found')
    manifest = json.loads(mpath.read_bytes())
    k, m = int(manifest['k']), int(manifest['m'])
    domains_by_id = {d['id']: d for d in list_fault_domains(data_dir, include_tokens=True) if d.get('active', True)}

    parts = []
    repaired_shards = 0
    fetched_remote = 0
    missing_before = 0
    for st in manifest['stripes']:
        avail = {}
        missing_local = []
        for srec in st['shards']:
            idx = int(srec['index'])
            try:
                avail[idx] = get_shard(data_dir, srec['sha256'])
            except (FileNotFoundError, ValueError):
                got_remote = None
                if fetch_remote:
                    for rep in srec.get('replicas') or []:
                        tid = rep.get('target_id')
                        if tid and tid != 'local' and tid in domains_by_id:
                            try:
                                got_remote = _fetch_shard_from_domain(domains_by_id[tid], srec['sha256'], data_dir)
                                break
                            except Exception:
                                continue
                if got_remote is not None:
                    avail[idx] = got_remote
                    fetched_remote += 1
                    if repair:
                        target = _shard_path(data_dir, srec['sha256'])
                        target.unlink(missing_ok=True)
                        put_shard(data_dir, got_remote)
                        repaired_shards += 1
                else:
                    missing_local.append((idx, srec['sha256']))
        missing_before += len(missing_local)
        chunk = erasure.decode(avail, k=k, m=m, orig_size=int(st['orig_size']))
        if hashlib.sha256(chunk).hexdigest() != st['chunk_sha256']:
            raise ValueError(f"stripe {st['stripe_index']} checksum mismatch after RS decode")
        if repair and missing_local:
            rebuilt_shards, _, _ = erasure.encode(chunk, k=k, m=m)
            for idx, expected_sha in missing_local:
                sh_bytes = rebuilt_shards[idx]
                if hashlib.sha256(sh_bytes).hexdigest() != expected_sha:
                    raise ValueError('rebuilt shard digest mismatch')
                target = _shard_path(data_dir, expected_sha)
                target.unlink(missing_ok=True)
                put_shard(data_dir, sh_bytes)
                repaired_shards += 1
        parts.append(chunk)

    full = b''.join(parts)
    if hashlib.sha256(full).hexdigest() != object_sha256:
        raise ValueError('recovered object SHA-256 mismatch')
    return full, {
        'object_sha256': object_sha256,
        'missing_detected': missing_before,
        'fetched_from_remote': fetched_remote,
        'repaired_shards': repaired_shards,
        'resilience': manifest.get('resilience'),
    }


def audit_and_repair_stripes(data_dir, repair=True):
    """Audit all RS(k, m) erasure-coded cold redundancy manifests and self-heal degraded shards."""
    mdir = stripes_dir(data_dir)
    if not mdir.exists():
        return {'objects_checked': 0, 'healthy': 0, 'repaired_objects': 0, 'repaired_shards': 0, 'fetched_from_remote': 0, 'unrecoverable': 0}
    checked = healthy = repaired_objs = repaired_shards = fetched_rem = unrec = 0
    for p in mdir.glob('*.json'):
        if p.is_symlink() or not HEX64.fullmatch(p.stem):
            continue
        checked += 1
        try:
            _, info = recover_erasure_object(data_dir, p.stem, repair=repair, fetch_remote=True)
            fetched_rem += info.get('fetched_from_remote', 0)
            if info['missing_detected'] == 0 and info.get('fetched_from_remote', 0) == 0:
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
        'fetched_from_remote': fetched_rem,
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
    """Return safe disk usage, smart auto-budget, RS erasure pool stats, and fault-domain resilience."""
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
    doms = list_fault_domains(data_dir)
    planned = plan_stripe_placement(data_dir, cfg['rs_data_shards'] + cfg['rs_parity_shards'], cfg['rs_data_shards'], cfg['rs_parity_shards'])
    return {
        'engine': 'elephant-erasure-pool',
        'enabled': cfg['enabled'],
        'auto_budget': bool(cfg.get('auto_budget', True)),
        'auto_erasure_on_ingest': bool(cfg.get('auto_erasure_on_ingest', True)),
        'auto_erasure_max_bytes': int(cfg.get('auto_erasure_max_bytes', DEFAULT_AUTO_ERASURE_MAX_BYTES)),
        'local_fault_domain': cfg.get('local_fault_domain', 'local'),
        'fault_domains': doms,
        'fault_domain_count': planned['resilience']['distinct_fault_domains'],
        'placement_resilience': planned['resilience'],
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
