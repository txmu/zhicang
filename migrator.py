"""Universal mass-market mover & migrator + mature open-source ecosystem integrations.

Turns Zhicang into an everyday digital-library moving & migration tool across Windows,
macOS, Linux, and BSD:
- Import from: Local Folder (EPUB/PDF/MOBI/AZW3/DJVU/CBZ/ZIM/TXT/MD/HTML), Calibre
  (metadata.db), Zotero (zotero.sqlite), qBittorrent/BitComet (.torrent bencode),
  RFC 8493 BagIt ZIP (with full SHA-256 verification), OPDS 1.2 feeds (via privacy.py),
  and Zhicang cross-platform instance bundles (.zcmigrate.zip).
- Export to: Calibre-ready folder + Dublin Core metadata.opf, BibTeX (.bib), and
  cross-platform Zhicang Instance Migration ZIP (.zcmigrate.zip).
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

import elephant
import privacy

SUPPORTED_EXTS = {
    '.pdf', '.epub', '.mobi', '.azw3', '.djvu', '.cbz', '.cbr',
    '.zim', '.txt', '.md', '.html', '.htm', '.fb2', '.rtf', '.zst',
}


def _safe_xml(raw: bytes, max_bytes: int = 2 * 1024 * 1024):
    if len(raw) > max_bytes or b'\x00' in raw or b'<!doctype' in raw.lower() or b'<!entity' in raw.lower():
        raise ValueError('XML declarations, external entities, or oversized XML rejected')
    return ET.fromstring(raw)


def _safe_zip_member(z: zipfile.ZipFile, name: str, max_bytes: int = 256 * 1024 * 1024) -> bytes:
    if not name or name.startswith(('/', '\\')) or '\\' in name or '\x00' in name or '..' in name.split('/'):
        raise ValueError(f'unsafe archive path: {name}')
    info = z.getinfo(name)
    if (info.flag_bits & 1) or info.file_size > max_bytes:
        raise ValueError(f'archive member rejected: {name}')
    return z.read(name)


def _extract_epub_meta(path: Path):
    """Extract Dublin Core title & creator from an EPUB ZIP without external libraries."""
    try:
        with zipfile.ZipFile(path, 'r') as z:
            cxml = _safe_xml(_safe_zip_member(z, 'META-INF/container.xml', 524288), 524288)
            rf = cxml.find('.//{*}rootfile')
            if rf is None or not rf.attrib.get('full-path'):
                return None, ''
            opf_raw = _safe_zip_member(z, rf.attrib['full-path'], 2 * 1024 * 1024)
            opf = _safe_xml(opf_raw, 2 * 1024 * 1024)
            t_el = opf.find('.//{http://purl.org/dc/elements/1.1/}title')
            a_el = opf.find('.//{http://purl.org/dc/elements/1.1/}creator')
            title = (t_el.text or '').strip() if t_el is not None else ''
            author = (a_el.text or '').strip() if a_el is not None else ''
            return title or None, author
    except Exception:
        return None, ''


def _extract_html_title(path: Path):
    try:
        head = path.read_bytes()[:8192].decode('utf-8', errors='ignore')
        m = re.search(r'<title[^>]*>(.*?)</title>', head, re.I | re.S)
        return re.sub(r'\s+', ' ', m.group(1)).strip()[:160] if m else None
    except Exception:
        return None


def _ingest_file(lib, data_dir, path: Path, title: str, license_str: str, source: str, encode_rs: bool = False):
    size = path.stat().st_size
    if size <= 0:
        return None
    meta = {
        'title': (title or path.stem)[:200],
        'license': (license_str or 'User-Authorized Migration')[:120],
        'source': (source or f'Migrator ({path.name})')[:200],
        'authorized': True,
    }
    with path.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    existing = lib.all('select id from books where id=?', digest)
    if existing:
        rec = {'id': digest}
        dedup = True
    else:
        with path.open('rb') as f:
            rec = lib.ingest(meta, f, size)
        dedup = False
    rs_info = None
    if encode_rs and size <= 16 * 1024 * 1024:
        try:
            raw = path.read_bytes()
            rs_info = elephant.store_erasure_object(data_dir, raw, label=meta['title'])
        except Exception:
            rs_info = None
    return {'id': rec['id'], 'title': meta['title'], 'size': size, 'deduplicated': dedup, 'erasure_encoded': rs_info is not None}


def import_folder(lib, data_dir, folder_path, license_str='User-Authorized Archive', source_prefix='Folder Migration',
                  recursive=True, max_files=200, encode_rs=False):
    """Batch-import supported ebooks & documents from any local folder into Zhicang."""
    root = Path(folder_path).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f'folder not found: {root}')
    it = root.rglob('*') if recursive else root.iterdir()
    imported = []
    skipped = 0
    errors = []
    for p in sorted(it):
        if len(imported) >= max(1, min(int(max_files), 1000)):
            break
        if p.is_symlink() or not p.is_file() or p.suffix.lower() not in SUPPORTED_EXTS:
            continue
        title, author = None, ''
        if p.suffix.lower() == '.epub':
            title, author = _extract_epub_meta(p)
        elif p.suffix.lower() in ('.html', '.htm'):
            title = _extract_html_title(p)
        full_title = f'{title} — {author}' if (title and author) else (title or p.stem)
        try:
            res = _ingest_file(lib, data_dir, p, full_title, license_str, f'{source_prefix}: {p.relative_to(root)}', encode_rs=encode_rs)
            if res:
                imported.append(res)
            else:
                skipped += 1
        except Exception as exc:
            errors.append({'file': str(p.name), 'error': str(exc)})
    return {'mode': 'folder', 'root': str(root), 'imported_count': len(imported), 'skipped': skipped, 'errors': errors[:20], 'items': imported[:50]}


def import_calibre(lib, data_dir, calibre_dir, license_str='Calibre Library Migration', max_books=200, encode_rs=False):
    """Migrate books directly from a Calibre library folder (reads metadata.db SQLite)."""
    root = Path(calibre_dir).expanduser().resolve()
    db_file = root / 'metadata.db'
    if not db_file.is_file():
        raise FileNotFoundError(f'Calibre metadata.db not found in {root}')
    imported = []
    errors = []
    with contextlib.closing(sqlite3.connect(db_file.as_uri() + '?mode=ro', uri=True, timeout=5)) as conn:
        rows = conn.execute(
            '''SELECT b.id, b.title, b.path,
                      COALESCE((SELECT group_concat(a.name, ', ')
                                FROM books_authors_link l JOIN authors a ON a.id=l.author
                                WHERE l.book=b.id), '') AS authors
               FROM books b ORDER BY b.id ASC LIMIT ?''',
            (max(1, min(int(max_books), 1000)),),
        ).fetchall()
        for bid, title, rel_path, authors in rows:
            drows = conn.execute('SELECT format, name FROM data WHERE book=?', (bid,)).fetchall()
            book_dir = (root / rel_path).resolve()
            if not book_dir.is_relative_to(root):
                continue
            for fmt, fname in drows:
                cand = book_dir / f'{fname}.{fmt.lower()}'
                if not cand.is_file() or cand.is_symlink():
                    continue
                full_title = f'{title} ({authors})' if authors else title
                try:
                    res = _ingest_file(lib, data_dir, cand, full_title, license_str, f'Calibre/{fmt.upper()}', encode_rs=encode_rs)
                    if res:
                        imported.append(res)
                except Exception as exc:
                    errors.append({'title': title, 'error': str(exc)})
    return {'mode': 'calibre', 'root': str(root), 'imported_count': len(imported), 'errors': errors[:20], 'items': imported[:50]}


def import_zotero(lib, data_dir, zotero_dir, license_str='Zotero Library Migration', max_items=200, encode_rs=False):
    """Migrate PDF/EPUB/HTML attachments directly from a Zotero data directory (zotero.sqlite + storage/)."""
    root = Path(zotero_dir).expanduser().resolve()
    db_file = root / 'zotero.sqlite'
    storage = root / 'storage'
    if not db_file.is_file():
        raise FileNotFoundError(f'Zotero zotero.sqlite not found in {root}')
    imported = []
    errors = []
    with contextlib.closing(sqlite3.connect(db_file.as_uri() + '?mode=ro&immutable=1', uri=True, timeout=5)) as conn:
        rows = conn.execute(
            '''SELECT i.key, ia.path,
                      COALESCE((SELECT v.value FROM itemData id
                                JOIN fields f ON f.fieldID=id.fieldID AND f.fieldName='title'
                                JOIN itemDataValues v ON v.valueID=id.valueID
                                WHERE id.itemID=COALESCE(ia.parentItemID, ia.itemID) LIMIT 1), i.key)
               FROM itemAttachments ia
               JOIN items i ON i.itemID=ia.itemID
               WHERE ia.path IS NOT NULL
               LIMIT ?''',
            (max(1, min(int(max_items), 1000)),),
        ).fetchall()
        for key, raw_path, title in rows:
            if not isinstance(raw_path, str) or not raw_path.startswith('storage:'):
                continue
            fname = raw_path[len('storage:'):].lstrip('/\\')
            cand = (storage / key / fname).resolve()
            if not cand.is_relative_to(root) or not cand.is_file() or cand.is_symlink():
                continue
            try:
                res = _ingest_file(lib, data_dir, cand, title, license_str, f'Zotero/{key}', encode_rs=encode_rs)
                if res:
                    imported.append(res)
            except Exception as exc:
                errors.append({'key': key, 'error': str(exc)})
    return {'mode': 'zotero', 'root': str(root), 'imported_count': len(imported), 'errors': errors[:20], 'items': imported[:50]}


# ---- Pure-Python Bencode parser for qBittorrent / BitComet .torrent scanning ----

def _bdecode(data: bytes, idx: int = 0):
    c = data[idx:idx + 1]
    if c == b'i':
        end = data.index(b'e', idx + 1)
        return int(data[idx + 1:end]), end + 1
    if c == b'l':
        idx += 1
        out = []
        while data[idx:idx + 1] != b'e':
            val, idx = _bdecode(data, idx)
            out.append(val)
        return out, idx + 1
    if c == b'd':
        idx += 1
        out = {}
        while data[idx:idx + 1] != b'e':
            k, idx = _bdecode(data, idx)
            val_start = idx
            v, idx = _bdecode(data, idx)
            out[k] = v
            if k == b'info':
                out[b'__raw_info__'] = data[val_start:idx]
        return out, idx + 1
    if c.isdigit():
        colon = data.index(b':', idx)
        ln = int(data[idx:colon])
        start = colon + 1
        return data[start:start + ln], start + ln
    raise ValueError(f'invalid bencode at offset {idx}')


def parse_torrent_file(path: Path):
    """Parse a .torrent file in pure Python (extracts BTIH v1, name, total size, trackers, file count)."""
    raw = path.read_bytes()
    doc, _ = _bdecode(raw, 0)
    if not isinstance(doc, dict) or b'info' not in doc:
        raise ValueError('not a valid .torrent dictionary')
    info = doc[b'info']
    btih = hashlib.sha1(doc[b'__raw_info__']).hexdigest()
    name = (info.get(b'name') or path.stem.encode()).decode('utf-8', errors='replace')
    if b'files' in info:
        files = info[b'files']
        total_size = sum(int(f.get(b'length', 0)) for f in files)
        file_count = len(files)
    else:
        total_size = int(info.get(b'length', 0))
        file_count = 1
    trackers = []
    if b'announce' in doc and isinstance(doc[b'announce'], bytes):
        trackers.append(doc[b'announce'].decode('utf-8', errors='replace'))
    return {
        'file': path.name,
        'name': name,
        'btih': btih,
        'magnet': f'magnet:?xt=urn:btih:{btih}',
        'total_size': total_size,
        'file_count': file_count,
        'trackers': trackers[:5],
    }


def scan_qbittorrent_torrents(bt_backup_dir, limit=200):
    """Scan a qBittorrent BT_backup / BitComet torrents folder to generate a SaveAnna/Zhicang migration manifest."""
    root = Path(bt_backup_dir).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f'BT_backup folder not found: {root}')
    torrents = []
    errors = []
    for p in sorted(root.glob('*.torrent'))[:max(1, min(int(limit), 1000))]:
        if p.is_symlink() or not p.is_file():
            continue
        try:
            torrents.append(parse_torrent_file(p))
        except Exception as exc:
            errors.append({'file': p.name, 'error': str(exc)})
    return {'mode': 'qbittorrent-scan', 'root': str(root), 'count': len(torrents), 'errors': errors[:20], 'torrents': torrents}


def import_bagit(lib, data_dir, bag_zip_path, license_str='RFC 8493 BagIt Import', encode_rs=False):
    """Verify an RFC 8493 BagIt ZIP manifest-sha256.txt and restore all payload files into Zhicang."""
    src = Path(bag_zip_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f'BagIt ZIP not found: {src}')
    imported = []
    with zipfile.ZipFile(src, 'r') as z:
        names = z.namelist()
        manifest_name = next((n for n in names if n.endswith('manifest-sha256.txt')), None)
        if not manifest_name:
            raise ValueError('not a valid RFC 8493 BagIt archive (missing manifest-sha256.txt)')
        prefix = manifest_name[:-len('manifest-sha256.txt')]
        bag_info = {}
        info_name = prefix + 'bag-info.txt'
        if info_name in names:
            for line in z.read(info_name).decode('utf-8', errors='replace').splitlines():
                if ':' in line:
                    k, v = line.split(':', 1)
                    bag_info[k.strip()] = v.strip()

        for line in z.read(manifest_name).decode('utf-8').splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            expected_sha, rel = parts[0].strip().lower(), parts[1].strip()
            member = prefix + rel
            if member not in names:
                raise ValueError(f'BagIt missing payload member: {rel}')
            raw = _safe_zip_member(z, member)
            if hashlib.sha256(raw).hexdigest() != expected_sha:
                raise ValueError(f'BagIt SHA-256 checksum mismatch for {rel}')
            title = bag_info.get('External-Description') or Path(rel).stem
            lic = bag_info.get('Rights-License') or license_str
            if lib.all('select id from books where id=?', expected_sha):
                rec = {'id': expected_sha}
                dedup = True
            else:
                rec = lib.ingest(
                    {'title': title[:200], 'license': lic[:120], 'source': f'BagIt ({src.name})', 'authorized': True},
                    io.BytesIO(raw),
                    len(raw),
                )
                dedup = False
            rs_ok = False
            if encode_rs and len(raw) <= 16 * 1024 * 1024:
                try:
                    elephant.store_erasure_object(data_dir, raw, label=title[:120])
                    rs_ok = True
                except Exception:
                    pass
            imported.append({'id': rec['id'], 'title': title, 'size': len(raw), 'verified_sha256': expected_sha, 'deduplicated': dedup, 'erasure_encoded': rs_ok})
    return {'mode': 'bagit-import', 'archive': src.name, 'imported_count': len(imported), 'items': imported}


def parse_opds_feed(xml_bytes: bytes):
    """Parse an OPDS 1.2 Atom XML feed into structured book entries."""
    root = _safe_xml(xml_bytes, max_bytes=4 * 1024 * 1024)
    entries = []
    for ent in root.findall('.//{http://www.w3.org/2005/Atom}entry'):
        title_el = ent.find('{http://www.w3.org/2005/Atom}title')
        author_el = ent.find('{http://www.w3.org/2005/Atom}author/{http://www.w3.org/2005/Atom}name')
        summary_el = ent.find('{http://www.w3.org/2005/Atom}summary')
        links = []
        for lk in ent.findall('{http://www.w3.org/2005/Atom}link'):
            rel = lk.attrib.get('rel', '')
            if 'acquisition' in rel or lk.attrib.get('href'):
                links.append({'rel': rel, 'type': lk.attrib.get('type', ''), 'href': lk.attrib.get('href', '')})
        entries.append({
            'title': (title_el.text or '').strip() if title_el is not None else '',
            'author': (author_el.text or '').strip() if author_el is not None else '',
            'summary': (summary_el.text or '').strip()[:240] if summary_el is not None else '',
            'links': links,
        })
    return {'mode': 'opds-1.2', 'count': len(entries), 'entries': entries[:200]}


def fetch_opds_feed(data_dir, url: str):
    """Fetch and parse a remote OPDS 1.2 feed strictly through privacy.py anonymous routing."""
    raw = privacy.fetch_url(url, data_dir=data_dir, timeout=30)
    res = parse_opds_feed(raw)
    res['url'] = url
    return res


def export_calibre_dir(lib, dest_dir, book_ids=None):
    """Export Zhicang private books to a Calibre-compatible directory with Dublin Core metadata.opf."""
    out = Path(dest_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    rows = lib.all('select * from books order by rowid asc')
    if book_ids:
        wanted = set(book_ids)
        rows = [r for r in rows if r['id'] in wanted]
    exported = []
    for r in rows:
        safe_title = re.sub(r'[\\/:*?"<>|]+', '_', r['title']).strip()[:80] or r['id'][:12]
        bdir = out / f"{safe_title} ({r['id'][:8]})"
        bdir.mkdir(parents=True, exist_ok=True)
        data_file = bdir / f"{safe_title}.bin"
        with lib.checked(r['id']) as src, data_file.open('wb') as dst:
            shutil.copyfileobj(src, dst)
        opf = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<package xmlns="http://www.idpf.org/2007/opf" unique-identifier="uuid_id" version="2.0">\n'
            '  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:opf="http://www.idpf.org/2007/opf">\n'
            f'    <dc:title>{xml_escape(r["title"])}</dc:title>\n'
            f'    <dc:creator opf:role="aut">{xml_escape(r.get("source") or "Zhicang Archive")}</dc:creator>\n'
            f'    <dc:rights>{xml_escape(r.get("license") or "Authorized")}</dc:rights>\n'
            f'    <dc:identifier opf:scheme="SHA256">{r["id"]}</dc:identifier>\n'
            '  </metadata>\n'
            '</package>\n'
        )
        (bdir / 'metadata.opf').write_text(opf, encoding='utf-8')
        exported.append({'id': r['id'], 'title': r['title'], 'path': str(bdir)})
    return {'mode': 'calibre-export', 'dest': str(out), 'exported_count': len(exported), 'items': exported}


def export_bibtex(lib, book_ids=None) -> str:
    """Export Zhicang private books as standard BibTeX (.bib) bibliography."""
    rows = lib.all('select * from books order by rowid asc')
    if book_ids:
        wanted = set(book_ids)
        rows = [r for r in rows if r['id'] in wanted]
    blocks = []
    for r in rows:
        cite = 'zhicang_' + r['id'][:10]
        title = r['title'].replace('{', '').replace('}', '')
        src = (r.get('source') or 'Zhicang Archive').replace('{', '').replace('}', '')
        lic = (r.get('license') or 'Authorized').replace('{', '').replace('}', '')
        blocks.append(
            f'@misc{{{cite},\n'
            f'  title = {{{title}}},\n'
            f'  howpublished = {{{src}}},\n'
            f'  note = {{SHA-256: {r["id"]}; License: {lic}; Size: {r["size"]} bytes}}\n'
            '}'
        )
    return '\n\n'.join(blocks) + ('\n' if blocks else '')


def export_instance_bundle(data_dir, lib, dest_zip=None):
    """Export a portable cross-platform Zhicang Instance Migration ZIP (never includes private keys!)."""
    root = Path(data_dir)
    books = lib.all('select * from books order by rowid asc')
    manifest = {
        'schema': 'zhicang.instance-migration.v1',
        'exported_at': int(time.time()),
        'books': [
            {
                'id': b['id'],
                'title': b['title'],
                'license': b['license'],
                'source': b['source'],
                'size': b['size'],
                'file': f"books/{b['id']}.bin",
            }
            for b in books
        ],
        'configs': [],
    }

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=5) as z:
        for b in books:
            with lib.checked(b['id']) as src:
                z.writestr(f"books/{b['id']}.bin", src.read())
        # Include non-secret user configs (NEVER admin.key, instance.key, or passwords!)
        for cfg_name in ('bt-policy.json', 'elephant.json', 'governance.json'):
            p = root / 'private' / cfg_name
            if p.is_file():
                z.writestr(f'configs/{cfg_name}', p.read_bytes())
                manifest['configs'].append(cfg_name)
        priv_p = root / 'private' / 'privacy.json'
        if priv_p.is_file():
            try:
                pdoc = json.loads(priv_p.read_bytes())
                pdoc['socks5_password'] = ''
                pdoc['tor_control_cookie'] = ''
                z.writestr('configs/privacy.json', json.dumps(pdoc, sort_keys=True, separators=(',', ':')).encode('utf-8'))
                manifest['configs'].append('privacy.json')
            except (OSError, ValueError):
                pass
        z.writestr('migration-manifest.json', json.dumps(manifest, ensure_ascii=False, indent=2).encode('utf-8'))

    raw = buf.getvalue()
    if dest_zip is not None:
        out = Path(dest_zip).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)
        return {'mode': 'instance-export', 'path': str(out), 'bytes': len(raw), 'books_count': len(books), 'configs': manifest['configs']}
    return raw


def import_instance_bundle(data_dir, lib, bundle_zip_path, restore_configs=True, encode_rs=False):
    """Restore a cross-platform .zcmigrate.zip bundle onto Linux, Windows, macOS, or BSD."""
    src = Path(bundle_zip_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f'migration bundle not found: {src}')
    root = Path(data_dir)
    restored_books = []
    restored_configs = []
    with zipfile.ZipFile(src, 'r') as z:
        manifest = json.loads(z.read('migration-manifest.json').decode('utf-8'))
        if manifest.get('schema') != 'zhicang.instance-migration.v1':
            raise ValueError('unsupported migration bundle schema')
        for b in manifest.get('books', []):
            raw = _safe_zip_member(z, b['file'])
            if hashlib.sha256(raw).hexdigest() != b['id']:
                raise ValueError(f"bundle payload corrupted for {b['id']}")
            if lib.all('select id from books where id=?', b['id']):
                rec = {'id': b['id']}
                dedup = True
            else:
                rec = lib.ingest(
                    {'title': b['title'], 'license': b['license'], 'source': b['source'], 'authorized': True},
                    io.BytesIO(raw),
                    len(raw),
                )
                dedup = False
            if encode_rs and len(raw) <= 16 * 1024 * 1024:
                try:
                    elephant.store_erasure_object(data_dir, raw, label=b['title'][:120])
                except Exception:
                    pass
            restored_books.append({'id': rec['id'], 'title': b['title'], 'size': len(raw), 'deduplicated': dedup})
        if restore_configs:
            for cfg_name in manifest.get('configs', []):
                if cfg_name not in ('bt-policy.json', 'elephant.json', 'governance.json', 'privacy.json'):
                    continue
                member = f'configs/{cfg_name}'
                if member in z.namelist():
                    dest = root / 'private' / cfg_name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(z.read(member))
                    restored_configs.append(cfg_name)
    return {
        'mode': 'instance-import',
        'restored_books': len(restored_books),
        'restored_configs': restored_configs,
        'items': restored_books[:50],
    }


def ecosystem_tools():
    """Detect installed mature open-source tools & libraries integrated with Zhicang."""
    py_mods = {}
    for mod in ('PySide6', 'PyQt6', 'tkinter', 'libtorrent', 'cryptography', 'reedsolo', 'socks', 'playwright', 'pypdfium2', 'PIL', 'pypdf'):
        try:
            __import__(mod)
            py_mods[mod] = True
        except Exception:
            py_mods[mod] = False
    cli_tools = {
        name: bool(shutil.which(name))
        for name in ('tor', 'arti', 'i2pd', 'aria2c', 'rclone', 'qbittorrent', 'calibredb', 'kiwix-serve', 'git', 'pdftotext')
    }
    return {
        'python_libraries': py_mods,
        'external_cli_tools': cli_tools,
        'builtin_standards': [
            'Ziokt Content Fabric Multi-Format Reader (EPUB / PDF / CBZ Comic / Markdown / HTML / TXT)',
            'Ziokt Library AEAD-Encrypted Bookmarks, Notes, Reading Progress & Collections',
            'Ziokt Netnews Discussion Spaces & RFC 3977 Loopback NNTP Server',
            'RSS 2.0 / Atom 1.0 / JSON Feed 1.1 / OPML 2.0 & Anonymous Feed Reader',
            'RFC 8493 BagIt (Import + Export)',
            'Calibre metadata.db + Dublin Core OPF (Import + Export)',
            'Zotero zotero.sqlite (Import)',
            'qBittorrent / BitComet .torrent Bencode Scanner',
            'OPDS 1.2 Atom XML (Server + Anonymous Client Import)',
            'BibTeX (.bib Export)',
            'GF(2^8) Cauchy Reed-Solomon RS(4,2) Cold Redundancy',
            'RFC 1928 SOCKS5 Remote-DNS + Tor + I2P SAM 3.1',
            'Prometheus OpenMetrics',
            'MCP JSON-RPC 2.0',
            'SQLite FTS5 BM25 (Swarmholler)',
            'Cross-Platform Instance Bundle (.zcmigrate.zip)',
        ],
    }
