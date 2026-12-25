"""Long-term archival preservation primitives:
- RFC 8493 BagIt v1.0 export & offline verification (Library of Congress standard)
- Bit-rot scrubbing with signed audit reports (inspired by OCFL / ZFS scrub)
- OPDS 1.2 Atom XML catalog feed (Calibre / KOReader / Kiwix compatible)
- Prometheus / OpenMetrics 0.0.4 read-only observability metrics
"""
import datetime as dt
import hashlib
import io
import json
import re
import time
import zipfile
from pathlib import Path
from urllib.parse import quote
from xml.sax.saxutils import escape

SCRUB_DOMAIN = 'Ziokt/Zhicang/scrub/v1'
DANGER_NAMES = ('dead', 'critical', 'endangered', 'healthy')
DANGER_LABELS_ZH = ('零做种', '濒危', '勉强', '健康')
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def export_bagit_zip(lib, book_id, version='1.0.0'):
    """Package one verified archived item into a standard RFC 8493 BagIt v1.0 ZIP."""
    row = lib.one('select * from books where id=?', book_id)
    h = row['id']
    if not HEX64.fullmatch(h):
        raise ValueError('invalid book digest')
    payload = lib.read(h)
    if _sha256(payload) != h or len(payload) != row['size']:
        raise ValueError('payload integrity check failed before BagIt export')

    bagit_txt = b'BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n'
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    def _clean_tag(val):
        return re.sub(r'[\r\n]+', ' ', str(val or '')).strip()
    bag_info = '\n'.join([
        'Source-Organization: Zhicang (Ziokt Library)',
        f'Bagging-Date: {today}',
        f'External-Identifier: sha256:{h}',
        f'External-Description: {_clean_tag(row["title"])}',
        f'License: {_clean_tag(row["license"])}',
        f'Source-Provenance: {_clean_tag(row["source"])}',
        f'Payload-Oxum: {len(payload)}.1',
        f'Bag-Software-Agent: Zhicang/{version} (RFC 8493 BagIt)',
        '',
    ]).encode('utf-8')
    data_rel = f'data/{h}'
    manifest = f'{h}  {data_rel}\n'.encode('utf-8')
    tag_entries = [
        ('bagit.txt', bagit_txt),
        ('bag-info.txt', bag_info),
        ('manifest-sha256.txt', manifest),
    ]
    tagmanifest = ''.join(f'{_sha256(content)}  {name}\n' for name, content in tag_entries).encode('utf-8')

    buf = io.BytesIO()
    prefix = f'bag-{h[:16]}/'
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for name, content in tag_entries:
            zf.writestr(prefix + name, content)
        zf.writestr(prefix + 'tagmanifest-sha256.txt', tagmanifest)
        zf.writestr(prefix + data_rel, payload)
    return buf.getvalue(), f'zhicang-bag-{h[:16]}.zip'


def verify_bagit_zip(raw_bytes):
    """Offline RFC 8493 BagIt v1.0 ZIP validator with strict path and symlink safety."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        raise ValueError('empty BagIt archive')
    with zipfile.ZipFile(io.BytesIO(raw_bytes), 'r') as zf:
        members = {}
        prefixes = set()
        for info in zf.infolist():
            name = info.filename
            if name.endswith('/'):
                continue
            # Reject symlinks, absolute paths, and traversal
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError('symlink rejected in BagIt archive')
            parts = name.split('/')
            if name.startswith('/') or '..' in parts or '' in parts:
                raise ValueError('unsafe path in BagIt archive')
            if len(parts) >= 2:
                prefixes.add(parts[0] + '/')
            members[name] = info
        root = next(iter(prefixes)) if len(prefixes) == 1 and all(k.startswith(next(iter(prefixes))) for k in members) else ''
        rel_map = {k[len(root):]: k for k in members}

        def read_rel(rel):
            if rel not in rel_map:
                raise ValueError(f'missing required BagIt file: {rel}')
            return zf.read(rel_map[rel])

        bagit_txt = read_rel('bagit.txt').decode('utf-8')
        if 'BagIt-Version:' not in bagit_txt:
            raise ValueError('invalid bagit.txt')

        # Verify tagmanifest-sha256.txt if present (mandatory for our exported bags)
        tag_raw = read_rel('tagmanifest-sha256.txt').decode('utf-8')
        tag_checked = 0
        for line in tag_raw.splitlines():
            if not line.strip():
                continue
            expected, path = line.split(None, 1)
            path = path.strip()
            if not HEX64.fullmatch(expected.lower()):
                raise ValueError('invalid tagmanifest digest')
            if _sha256(read_rel(path)) != expected.lower():
                raise ValueError(f'tagmanifest mismatch: {path}')
            tag_checked += 1
        if tag_checked == 0:
            raise ValueError('empty tagmanifest')

        # Verify payload manifest-sha256.txt
        manifest_raw = read_rel('manifest-sha256.txt').decode('utf-8')
        payload_files = {}
        total_bytes = 0
        for line in manifest_raw.splitlines():
            if not line.strip():
                continue
            expected, path = line.split(None, 1)
            path = path.strip()
            if not path.startswith('data/') or not HEX64.fullmatch(expected.lower()):
                raise ValueError(f'invalid payload manifest entry: {path}')
            data = read_rel(path)
            if _sha256(data) != expected.lower():
                raise ValueError(f'payload digest mismatch: {path}')
            payload_files[path] = {'sha256': expected.lower(), 'size': len(data)}
            total_bytes += len(data)
        if not payload_files:
            raise ValueError('empty payload manifest')

        # Reject unlisted files under data/
        listed = set(payload_files)
        actual_data = {r for r in rel_map if r.startswith('data/')}
        if actual_data != listed:
            raise ValueError('unlisted files in data/')

        # Verify Payload-Oxum if declared in bag-info.txt
        bag_info = {}
        if 'bag-info.txt' in rel_map:
            for line in read_rel('bag-info.txt').decode('utf-8').splitlines():
                if ':' in line:
                    k, v = line.split(':', 1)
                    bag_info[k.strip()] = v.strip()
            oxum = bag_info.get('Payload-Oxum')
            if oxum and oxum != f'{total_bytes}.{len(payload_files)}':
                raise ValueError('Payload-Oxum mismatch')

        return {
            'valid': True,
            'standard': 'RFC-8493-BagIt-1.0',
            'payload_files': len(payload_files),
            'payload_bytes': total_bytes,
            'tag_files_verified': tag_checked,
            'bag_info': bag_info,
            'digests': payload_files,
        }


def scrub(lib, repair=False):
    """Run full bit-rot scrub across all private archived items and sign the audit report."""
    from ziokt import security
    t0 = time.monotonic()
    books = lib.all('select id,title,size from books order by rowid asc')
    results = []
    ok = repaired = damaged = 0
    for b in books:
        res = lib.check(b['id'], repair=bool(repair))
        if res['status'] == 'ok':
            ok += 1
            if res.get('repaired'):
                repaired += 1
        else:
            damaged += 1
        results.append({'id': b['id'], 'status': res['status'], 'repaired': bool(res.get('repaired'))})
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    payload = {
        'checked_at': int(time.time()),
        'total': len(books),
        'ok': ok,
        'repaired': repaired,
        'damaged': damaged,
        'repair_requested': bool(repair),
        'elapsed_ms': elapsed_ms,
        'items': results,
    }
    key_path = lib.dir / 'instance.key'
    receipt = security.sign(payload, key_path.read_bytes(), SCRUB_DOMAIN) if key_path.exists() else None
    report = dict(payload, receipt=receipt)
    target = lib.dir / 'scrub-report.json'
    tmp = target.with_suffix('.tmp')
    tmp.write_bytes(json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode())
    tmp.replace(target)
    return report


def last_scrub(lib_dir):
    path = Path(lib_dir) / 'scrub-report.json'
    if not path.exists():
        return None
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


def public_scrub_summary(lib_dir):
    """Return aggregate scrub health counters without exposing private book digests."""
    rec = last_scrub(lib_dir)
    if not rec:
        return {'checked_at': None, 'status': 'never_scrubbed'}
    return {
        'status': 'ok' if rec.get('damaged', 0) == 0 else 'damaged',
        'checked_at': rec.get('checked_at'),
        'total': rec.get('total', 0),
        'ok': rec.get('ok', 0),
        'repaired': rec.get('repaired', 0),
        'damaged': rec.get('damaged', 0),
        'repair_requested': bool(rec.get('repair_requested')),
        'elapsed_ms': rec.get('elapsed_ms', 0),
        'signed': bool(rec.get('receipt')),
    }


def render_opds(snapshot, base_url, query='', level=None, is_metadata=None, page=0, page_size=50):
    """Render an OPDS 1.2 Atom XML catalog of the public SaveAnna resource snapshot."""
    stats = snapshot['stats']
    rows = snapshot['rows']
    q = (query or '').strip().lower()
    page = max(0, int(page))
    page_size = max(1, min(int(page_size), 200))

    filtered = []
    for r in rows:
        if q and q not in (str(r[0]) + ' ' + str(r[1])).lower():
            continue
        if level is not None and level != '' and int(r[5]) != int(level):
            continue
        if is_metadata is not None and is_metadata != '' and int(r[6]) != (1 if str(is_metadata) in ('1', 'true', 'True') else 0):
            continue
        filtered.append(r)

    total = len(filtered)
    start = page * page_size
    chunk = filtered[start:start + page_size]
    updated = escape(str(stats['scrape_time']))
    base = base_url.rstrip('/')

    def feed_link(p):
        params = [f'page={p}', f'limit={page_size}']
        if q:
            params.append('q=' + quote(q))
        if level is not None and level != '':
            params.append(f'level={int(level)}')
        if is_metadata is not None and is_metadata != '':
            params.append(f'is_metadata={int(1 if str(is_metadata) in ("1","true","True") else 0)}')
        return escape(f'{base}/opds?' + '&'.join(params))

    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<feed xmlns="http://www.w3.org/2005/Atom" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:opds="http://opds-spec.org/2010/catalog">',
        f'  <id>urn:zhicang:opds:saveanna</id>',
        '  <title>知藏 · SaveAnna 公共资源目录 (OPDS 1.2)</title>',
        f'  <subtitle>共 {total} 条匹配记录（全库 {stats["total"]} 条 · {stats["total_tb"]} TB）</subtitle>',
        f'  <updated>{updated}</updated>',
        '  <author><name>Zhicang / Ziokt Library</name></author>',
        f'  <link rel="self" href="{feed_link(page)}" type="application/atom+xml;profile=opds-catalog;kind=acquisition"/>',
        f'  <link rel="start" href="{escape(base + "/opds")}" type="application/atom+xml;profile=opds-catalog;kind=acquisition"/>',
    ]
    if page > 0:
        parts.append(f'  <link rel="previous" href="{feed_link(page - 1)}" type="application/atom+xml;profile=opds-catalog;kind=acquisition"/>')
    if start + page_size < total:
        parts.append(f'  <link rel="next" href="{feed_link(page + 1)}" type="application/atom+xml;profile=opds-catalog;kind=acquisition"/>')

    for idx, r in enumerate(chunk, start=start + 1):
        name, source, gb, seeders, prev, lv, meta = r
        lv_idx = int(lv) if 0 <= int(lv) <= 3 else 0
        kind = 'metadata' if meta else 'content'
        eid = hashlib.sha256(f'{source}:{name}'.encode('utf-8')).hexdigest()[:24]
        parts.extend([
            '  <entry>',
            f'    <id>urn:zhicang:pack:{eid}</id>',
            f'    <title>{escape(str(name))}</title>',
            f'    <updated>{updated}</updated>',
            f'    <author><name>{escape(str(source))}</name></author>',
            f'    <category term="{DANGER_NAMES[lv_idx]}" label="{DANGER_LABELS_ZH[lv_idx]}"/>',
            f'    <category term="{kind}" label="{"元数据" if meta else "内容"}"/>',
            f'    <dcterms:extent>{escape(str(gb))} GB</dcterms:extent>',
            f'    <summary type="text">来源: {escape(str(source))} | 状态: {DANGER_LABELS_ZH[lv_idx]} | 做种数: {int(seeders)} | 容量: {escape(str(gb))} GB | 类型: {"元数据" if meta else "内容"}</summary>',
            '  </entry>',
        ])

    parts.append('</feed>\n')
    return '\n'.join(parts).encode('utf-8')


def render_metrics(snapshot=None, mesh=None, contrib=None, attest_summary=None,
                   elephant_status=None, scrub_report=None, free_bytes=None, version='1.0.0'):
    """Render Prometheus / OpenMetrics 0.0.4 read-only public metrics."""
    lines = [
        '# HELP zhicang_info Zhicang build version indicator.',
        '# TYPE zhicang_info gauge',
        f'zhicang_info{{version="{version}"}} 1',
    ]
    if snapshot and 'stats' in snapshot:
        s = snapshot['stats']
        lines.extend([
            '# HELP zhicang_catalog_records Public catalog resource packs by health state.',
            '# TYPE zhicang_catalog_records gauge',
            f'zhicang_catalog_records{{state="total"}} {int(s.get("total", 0))}',
            f'zhicang_catalog_records{{state="dead"}} {int(s.get("dead", 0))}',
            f'zhicang_catalog_records{{state="critical"}} {int(s.get("critical", 0))}',
            f'zhicang_catalog_records{{state="endangered"}} {int(s.get("endangered", 0))}',
            f'zhicang_catalog_records{{state="healthy"}} {int(s.get("healthy", 0))}',
            '# HELP zhicang_catalog_tb Public catalog size in TB by health state.',
            '# TYPE zhicang_catalog_tb gauge',
            f'zhicang_catalog_tb{{state="total"}} {float(s.get("total_tb", 0))}',
            f'zhicang_catalog_tb{{state="dead"}} {float(s.get("dead_tb", 0))}',
            f'zhicang_catalog_tb{{state="critical"}} {float(s.get("critical_tb", 0))}',
        ])
    if mesh:
        chain = re.sub(r'[^A-Za-z0-9_-]', '', str(mesh.get('chain', 'SaveAnna')))
        lines.extend([
            '# HELP zhicang_chain_height Local observed SaveAnna chain block height.',
            '# TYPE zhicang_chain_height gauge',
            f'zhicang_chain_height{{chain="{chain}"}} {int(mesh.get("height", 0))}',
            '# HELP zhicang_dht_nodes Active BitTorrent DHT routing table nodes.',
            '# TYPE zhicang_dht_nodes gauge',
            f'zhicang_dht_nodes{{chain="{chain}"}} {int(mesh.get("dht", 0))}',
            '# HELP zhicang_history_seeding Number of historical catalog snapshots actively seeding.',
            '# TYPE zhicang_history_seeding gauge',
            f'zhicang_history_seeding{{chain="{chain}"}} {int(mesh.get("history_seeding", 0))}',
            '# HELP zhicang_mesh_uploaded_bytes Catalog swarm uploaded bytes in current session.',
            '# TYPE zhicang_mesh_uploaded_bytes counter',
            f'zhicang_mesh_uploaded_bytes{{chain="{chain}"}} {int(mesh.get("uploaded", 0))}',
        ])
    if contrib and 'budget' in contrib:
        lines.extend([
            '# HELP zhicang_contribution_done_bytes Save Anna metadata plan downloaded bytes.',
            '# TYPE zhicang_contribution_done_bytes gauge',
            f'zhicang_contribution_done_bytes {int(contrib.get("done", 0))}',
            '# HELP zhicang_contribution_uploaded_bytes Save Anna metadata plan uploaded bytes.',
            '# TYPE zhicang_contribution_uploaded_bytes counter',
            f'zhicang_contribution_uploaded_bytes {int(contrib.get("uploaded", 0))}',
            '# HELP zhicang_contribution_stalled_jobs Number of stalled metadata contribution jobs.',
            '# TYPE zhicang_contribution_stalled_jobs gauge',
            f'zhicang_contribution_stalled_jobs {int(contrib.get("stalled", 0))}',
        ])
    if attest_summary:
        lines.extend([
            '# HELP zhicang_attestation_witnesses Max distinct non-self witnesses for a single target.',
            '# TYPE zhicang_attestation_witnesses gauge',
            f'zhicang_attestation_witnesses {int(attest_summary.get("witness_count", 0))}',
            f'zhicang_attestation_observers {int(attest_summary.get("distinct_observers", 0))}',
        ])
    if elephant_status:
        lines.extend([
            '# HELP zhicang_elephant_enabled Whether Elephant idle-disk storage is enabled.',
            '# TYPE zhicang_elephant_enabled gauge',
            f'zhicang_elephant_enabled {1 if elephant_status.get("enabled") else 0}',
            f'zhicang_elephant_used_bytes {int(elephant_status.get("used_bytes", 0))}',
            f'zhicang_elephant_effective_budget_bytes {int(elephant_status.get("effective_budget_bytes", 0))}',
            f'zhicang_elephant_shards {int(elephant_status.get("shard_count", 0))}',
        ])
    if scrub_report:
        lines.extend([
            '# HELP zhicang_scrub_items Last bit-rot scrub item counts.',
            '# TYPE zhicang_scrub_items gauge',
            f'zhicang_scrub_items{{status="ok"}} {int(scrub_report.get("ok", 0))}',
            f'zhicang_scrub_items{{status="repaired"}} {int(scrub_report.get("repaired", 0))}',
            f'zhicang_scrub_items{{status="damaged"}} {int(scrub_report.get("damaged", 0))}',
        ])
    if free_bytes is not None:
        lines.extend([
            '# HELP zhicang_disk_free_bytes Available free bytes on local storage volume.',
            '# TYPE zhicang_disk_free_bytes gauge',
            f'zhicang_disk_free_bytes {int(free_bytes)}',
        ])
    return ('\n'.join(lines) + '\n').encode('utf-8')
