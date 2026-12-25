"""Ziokt Library Multi-Format Reader, Personal Annotations, Netnews/NNTP & RSS/Atom Hub.

Unifies native Ziokt Content Fabric capabilities across Linux, Windows, macOS, and BSD:
- Multi-format reading: EPUB, PDF (multi-tier + pure-Python stdlib parser), CBZ Comic,
  Markdown, HTML, TXT, and ZIP+Text, with cover extraction.
- AEAD-encrypted personal reading experience (PersonalLibrary): bookmarks, notes,
  reading progress, and collections (藏书夹).
- Ziokt Netnews (Usenet-style threaded discussion spaces) + optional loopback RFC 3977 NNTP.
- Native RSS 2.0, Atom 1.0, JSON Feed 1.1, OPML 2.0 + fail-closed anonymous RSS/Atom reader.
"""
import base64
import hashlib
import io
import json
import os
import posixpath
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).parent / 'native'))
from ziokt import content_feeds
from ziokt.library_formats import (
    IGNORED_METADATA,
    IMAGE_EXTENSIONS,
    epub_cover,
    reader as ziokt_text_reader,
    sniff_format,
)
from ziokt.library_personal import PersonalLibrary
from ziokt.library_metadata import display as localized_display, language as canonical_language, validate as validate_localized

import i18n
import library
import privacy

OWNER = library.OWNER
MAX_BOOK_READ_BYTES = 256 * 1024 * 1024
MAX_COMIC_PAGE_BYTES = 32 * 1024 * 1024
MAX_COMIC_PIXELS = 32_000_000

FORMAT_LABELS = {
    'application/epub+zip': 'EPUB',
    'application/pdf': 'PDF',
    'application/vnd.comicbook+zip': '漫画 CBZ',
    'application/x-cbz': '漫画 CBZ',
    'text/markdown': 'Markdown',
    'text/html': 'HTML',
    'text/plain': 'TXT',
    'application/zip+text': '文本包 ZIP',
}

READABLE_FORMATS = set(FORMAT_LABELS)

DEFAULT_GROUPS = (
    ('saveanna.general', '安娜档案馆分布式保存与志愿者协作综合讨论区'),
    ('saveanna.endangered', '零做种与濒危资源包协同抢救、做种认领与验证'),
    ('zhicang.library', '知藏数字馆藏整理、读书笔记交流与多格式编目讨论'),
    ('zhicang.governance', 'SaveAnna 联邦验证者提案、共识升级与社区自治'),
)

_nntp_lock = threading.Lock()
_nntp_state = {'running': False, 'host': '127.0.0.1', 'port': None, 'server': None}


def _safe_xml(raw: bytes, max_bytes: int = 1024 * 1024):
    if len(raw) > max_bytes or b'\x00' in raw or b'<!doctype' in raw.lower() or b'<!entity' in raw.lower():
        raise ValueError('bounded entity-free XML required')
    return ET.fromstring(raw)


def _natural_key(s: str):
    return [int(t) if t.isdigit() else t.casefold() for t in re.split(r'([0-9]+)', s)]


def _personal(lib) -> PersonalLibrary:
    inst = getattr(lib, '_personal_library', None)
    if inst is None:
        inst = PersonalLibrary(lib.fabric)
        lib._personal_library = inst
    return inst


# ---- Image header inspection (100% pure-Python PNG / JPEG / GIF / WEBP) ----

def inspect_image_header(data: bytes):
    """Return (mime, width, height) using pure-Python header parsing, enforcing pixel bounds."""
    n = len(data)
    if n < 16:
        raise ValueError('image too small')
    if data[:8] == b'\x89PNG\r\n\x1a\n' and data[12:16] == b'IHDR' and n >= 24:
        w, h = struct.unpack('>II', data[16:24])
        mime = 'image/png'
    elif data[:6] in (b'GIF87a', b'GIF89a'):
        w, h = struct.unpack('<HH', data[6:10])
        mime = 'image/gif'
    elif data[:4] == b'RIFF' and data[8:12] == b'WEBP' and n >= 30:
        chunk = data[12:16]
        if chunk == b'VP8 ' and n >= 30:
            w, h = struct.unpack('<HH', data[26:30])
            w &= 0x3FFF
            h &= 0x3FFF
        elif chunk == b'VP8L' and n >= 25:
            b0, b1, b2, b3 = data[21:25]
            w = 1 + (((b1 & 0x3F) << 8) | b0)
            h = 1 + (((b3 & 0x0F) << 10) | (b2 << 2) | ((b1 & 0xC0) >> 6))
        elif chunk == b'VP8X' and n >= 30:
            w = 1 + int.from_bytes(data[24:27], 'little')
            h = 1 + int.from_bytes(data[27:30], 'little')
        else:
            raise ValueError('unsupported WEBP chunk')
        mime = 'image/webp'
    elif data[:2] == b'\xff\xd8':
        idx = 2
        w = h = 0
        sof = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
        while idx + 4 <= n:
            if data[idx] != 0xFF:
                idx += 1
                continue
            while idx < n and data[idx] == 0xFF:
                idx += 1
            if idx >= n:
                break
            marker = data[idx]
            idx += 1
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                continue
            if idx + 2 > n:
                break
            seg_len = struct.unpack('>H', data[idx:idx + 2])[0]
            if seg_len < 2 or idx + seg_len > n:
                break
            if marker in sof and seg_len >= 7:
                h, w = struct.unpack('>HH', data[idx + 3:idx + 7])
                break
            idx += seg_len
        if w <= 0 or h <= 0:
            raise ValueError('invalid JPEG header')
        mime = 'image/jpeg'
    else:
        raise ValueError('unsupported image format')
    if w <= 0 or h <= 0 or w * h > MAX_COMIC_PIXELS:
        raise ValueError(f'image dimensions out of bounds: {w}x{h}')
    return mime, w, h


# ---- Pure-Python + Multi-Tier Cross-Platform PDF Reader ----

def _decode_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        c = raw[i]
        if c == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            if nxt in b'01234567':
                oct_digits = bytes([nxt])
                i += 2
                for _ in range(2):
                    if i < n and raw[i] in b'01234567':
                        oct_digits += bytes([raw[i]])
                        i += 1
                    else:
                        break
                out.append(int(oct_digits, 8) & 0xFF)
                continue
            esc_map = {ord('n'): 10, ord('r'): 13, ord('t'): 9, ord('b'): 8, ord('f'): 12}
            if nxt in (10, 13):
                i += 2
                if nxt == 13 and i < n and raw[i] == 10:
                    i += 1
                continue
            out.append(esc_map.get(nxt, nxt))
            i += 2
        else:
            out.append(c)
            i += 1
    b = bytes(out)
    if b.startswith(b'\xfe\xff'):
        return b[2:].decode('utf-16-be', errors='replace')
    if b.startswith(b'\xff\xfe'):
        return b[2:].decode('utf-16-le', errors='replace')
    try:
        return b.decode('utf-8')
    except UnicodeDecodeError:
        return b.decode('latin-1', errors='replace')


def _decode_pdf_hex(hex_bytes: bytes) -> str:
    cleaned = re.sub(rb'\s+', b'', hex_bytes)
    if len(cleaned) % 2 == 1:
        cleaned += b'0'
    try:
        b = bytes.fromhex(cleaned.decode('ascii'))
    except ValueError:
        return ''
    if b.startswith(b'\xfe\xff'):
        return b[2:].decode('utf-16-be', errors='replace')
    if len(b) >= 2 and len(b) % 2 == 0 and b'\x00' in b:
        try:
            return b.decode('utf-16-be')
        except UnicodeDecodeError:
            pass
    try:
        return b.decode('utf-8')
    except UnicodeDecodeError:
        return b.decode('latin-1', errors='replace')


def _extract_pdf_stream_text(stream_data: bytes) -> str:
    """Extract readable text from a PDF content stream (handles Tj, TJ, ', ", Td/TD/T*)."""
    pieces = []
    # Tokenize literal strings (...), hex strings <...>, arrays [...], and PDF operators
    i = 0
    n = len(stream_data)
    tokens = []
    while i < n:
        ch = stream_data[i]
        if ch in b' \t\r\n\x0c\x00':
            i += 1
            continue
        if ch == ord('%'):
            while i < n and stream_data[i] not in (10, 13):
                i += 1
            continue
        if ch == ord('('):
            depth = 1
            i += 1
            buf = bytearray()
            while i < n and depth > 0:
                b = stream_data[i]
                if b == 0x5C and i + 1 < n:
                    buf.extend(stream_data[i:i + 2])
                    i += 2
                    continue
                if b == ord('('):
                    depth += 1
                    buf.append(b)
                elif b == ord(')'):
                    depth -= 1
                    if depth > 0:
                        buf.append(b)
                else:
                    buf.append(b)
                i += 1
            tokens.append(('str', _decode_pdf_literal(bytes(buf))))
            continue
        if ch == ord('<') and (i + 1 >= n or stream_data[i + 1] != ord('<')):
            end = stream_data.find(b'>', i + 1)
            if end == -1:
                break
            tokens.append(('str', _decode_pdf_hex(stream_data[i + 1:end])))
            i = end + 1
            continue
        if ch in (ord('['), ord(']')):
            tokens.append(('sym', chr(ch)))
            i += 1
            continue
        if ch == ord('<') and i + 1 < n and stream_data[i + 1] == ord('<'):
            tokens.append(('sym', '<<'))
            i += 2
            continue
        if ch == ord('>') and i + 1 < n and stream_data[i + 1] == ord('>'):
            tokens.append(('sym', '>>'))
            i += 2
            continue
        start = i
        while i < n and stream_data[i] not in b' \t\r\n\x0c\x00()<>[]/%':
            i += 1
        if i > start:
            tokens.append(('op', stream_data[start:i].decode('latin-1', errors='ignore')))
        else:
            i += 1

    stack = []
    in_array = None
    for kind, val in tokens:
        if kind == 'sym' and val == '[':
            in_array = []
            continue
        if kind == 'sym' and val == ']':
            if in_array is not None:
                stack.append(('arr', in_array))
                in_array = None
            continue
        if in_array is not None:
            in_array.append((kind, val))
            continue
        if kind != 'op':
            stack.append((kind, val))
            continue
        if val in ('Tj', "'"):
            if val == "'":
                pieces.append('\n')
            if stack and stack[-1][0] == 'str':
                pieces.append(stack[-1][1])
            stack.clear()
        elif val == '"':
            pieces.append('\n')
            if stack and stack[-1][0] == 'str':
                pieces.append(stack[-1][1])
            stack.clear()
        elif val == 'TJ':
            if stack and stack[-1][0] == 'arr':
                parts = []
                for ak, av in stack[-1][1]:
                    if ak == 'str':
                        parts.append(av)
                    elif ak == 'op':
                        try:
                            if float(av) <= -180:
                                parts.append(' ')
                        except ValueError:
                            pass
                pieces.append(''.join(parts))
            stack.clear()
        elif val in ('Td', 'TD', 'T*'):
            if val == 'T*':
                pieces.append('\n')
            elif len(stack) >= 2:
                try:
                    ty = float(stack[-1][1])
                    if abs(ty) > 0.5:
                        pieces.append('\n')
                except (ValueError, TypeError):
                    pass
            stack.clear()
        elif val == 'ET':
            pieces.append('\n')
            stack.clear()
        else:
            if len(stack) > 16:
                stack = stack[-8:]
    text = ''.join(pieces)
    text = re.sub(r'[ \t]+\n', '\n', text)
    text = re.sub(r'\n{3,}', '\n\n', text)
    return text.strip()


def _parse_pdf_stdlib(raw: bytes):
    """Pure-Python PDF parser returning list of per-page extracted texts."""
    if not raw.startswith(b'%PDF-'):
        raise ValueError('invalid PDF signature')
    objects = {}
    for m in re.finditer(rb'(\d+)\s+(\d+)\s+obj\b(.*?)endobj', raw, re.DOTALL):
        obj_num = int(m.group(1))
        objects[obj_num] = m.group(3)

    def decode_obj_stream(obj_body: bytes) -> bytes:
        sm = re.search(rb'<<(.*?)>>\s*stream(?:\r\n|\n)(.*?)(?:\r\n|\n)?endstream', obj_body, re.DOTALL)
        if not sm:
            return b''
        header_bytes, payload = sm.group(1), sm.group(2)
        if b'/FlateDecode' in header_bytes:
            d = zlib.decompressobj()
            out = d.decompress(payload, 4 * 1024 * 1024)
            return out
        return payload[:4 * 1024 * 1024]

    page_objs = []
    for num, body in objects.items():
        head = body.split(b'stream', 1)[0]
        if re.search(rb'/Type\s*/Page(?![sA-Za-z])', head):
            page_objs.append((num, head, body))

    pages_text = []
    for _num, head, body in page_objs:
        refs = []
        arr_m = re.search(rb'/Contents\s*\[(.*?)\]', head, re.DOTALL)
        if arr_m:
            refs = [int(x) for x in re.findall(rb'(\d+)\s+\d+\s+R', arr_m.group(1))]
        else:
            ref_m = re.search(rb'/Contents\s+(\d+)\s+\d+\s+R', head)
            if ref_m:
                refs = [int(ref_m.group(1))]
        chunks = []
        if refs:
            for rnum in refs:
                if rnum in objects:
                    try:
                        chunks.append(decode_obj_stream(objects[rnum]))
                    except Exception:
                        pass
        else:
            try:
                chunks.append(decode_obj_stream(body))
            except Exception:
                pass
        combined = b'\n'.join(c for c in chunks if c)
        pages_text.append(_extract_pdf_stream_text(combined) if combined else '')

    if not pages_text:
        # Fallback if PDF uses cross-reference object streams (/Type /ObjStm)
        fallback_chunks = []
        for body in objects.values():
            try:
                st = decode_obj_stream(body)
                if b'BT' in st and b'ET' in st:
                    txt = _extract_pdf_stream_text(st)
                    if txt:
                        fallback_chunks.append(txt)
            except Exception:
                continue
        pages_text = fallback_chunks or ['']
    return pages_text


def _pdf_extract_all(raw: bytes):
    """Multi-tier cross-platform PDF page/text/raster reader."""
    # Tier 1: pypdfium2 (also supports raster rendering!)
    try:
        import pypdfium2 as pdfium
        doc = pdfium.PdfDocument(raw)
        try:
            count = len(doc)
            texts = []
            for idx in range(min(count, 2000)):
                pg = doc[idx]
                tp = pg.get_textpage()
                texts.append(tp.get_text_bounded().strip())
                tp.close()
                pg.close()
            return {'engine': 'pypdfium2', 'pages': texts or [''], 'has_raster': True}
        finally:
            doc.close()
    except Exception:
        pass

    # Tier 2: pypdf
    try:
        import pypdf
        rdr = pypdf.PdfReader(io.BytesIO(raw))
        texts = [(p.extract_text() or '').strip() for p in rdr.pages[:2000]]
        return {'engine': 'pypdf', 'pages': texts or [''], 'has_raster': False}
    except Exception:
        pass

    # Tier 3: pdftotext CLI + stdlib page splitting
    if shutil.which('pdftotext'):
        try:
            with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as tf:
                tf.write(raw)
                tpath = Path(tf.name)
            try:
                proc = subprocess.run(['pdftotext', str(tpath), '-'], capture_output=True, timeout=15)
                if proc.returncode == 0 and proc.stdout:
                    pages = [p.strip() for p in proc.stdout.decode('utf-8', errors='replace').split('\x0c')]
                    if pages and pages[-1] == '':
                        pages.pop()
                    if pages:
                        return {'engine': 'pdftotext', 'pages': pages, 'has_raster': False}
            finally:
                tpath.unlink(missing_ok=True)
        except Exception:
            pass

    # Tier 4: 100% Pure-Python Stdlib PDF parser (guaranteed on Win/macOS/Linux/BSD!)
    return {'engine': 'stdlib-pdf', 'pages': _parse_pdf_stdlib(raw), 'has_raster': False}


def _pdf_raster_page(raw: bytes, page_index: int):
    try:
        import pypdfium2 as pdfium
        doc = pdfium.PdfDocument(raw)
        try:
            if not 0 <= page_index < len(doc):
                return None
            pg = doc[page_index]
            bmp = pg.render(scale=1.5)
            pil_img = bmp.to_pil()
            buf = io.BytesIO()
            pil_img.save(buf, format='PNG')
            pg.close()
            return base64.b64encode(buf.getvalue()).decode('ascii')
        finally:
            doc.close()
    except Exception:
        return None


# ---- CBZ Comic Archive Reader ----

def _open_comic_archive(raw: bytes):
    if len(raw) > MAX_BOOK_READ_BYTES:
        raise ValueError('comic archive exceeds 64 MiB reader limit')
    zf = zipfile.ZipFile(io.BytesIO(raw))
    try:
        infos = zf.infolist()
        if len(infos) > 2048 or sum(e.file_size for e in infos) > 128 * 1024 * 1024:
            raise ValueError('comic archive expansion limit exceeded')
        seen = set()
        pages = []
        comic_info = {}
        for e in infos:
            if e.filename in seen:
                raise ValueError('duplicate archive member')
            seen.add(e.filename)
            if (e.flag_bits & 1) or e.file_size > MAX_COMIC_PAGE_BYTES or e.file_size > max(4096, e.compress_size * 200):
                raise ValueError('comic archive member budget exceeded')
            if e.filename.startswith('/') or '\\' in e.filename or '\x00' in e.filename or '..' in e.filename.split('/'):
                raise ValueError('unsafe comic archive path')
            if e.filename.endswith('/'):
                continue
            base = posixpath.basename(e.filename)
            low = base.lower()
            if low == 'comicinfo.xml' and e.file_size <= 262144:
                try:
                    croot = _safe_xml(zf.read(e.filename), 262144)
                    for tag in ('Title', 'Series', 'Number', 'Writer', 'Penciller', 'Summary', 'Year', 'Manga'):
                        el = croot.find(tag)
                        if el is not None and el.text and el.text.strip():
                            comic_info[tag.lower()] = el.text.strip()[:500]
                except Exception:
                    pass
                continue
            if low in IGNORED_METADATA or low.startswith('.') or any(p.startswith('__MACOSX') for p in e.filename.split('/')):
                continue
            if posixpath.splitext(low)[1] in IMAGE_EXTENSIONS:
                pages.append(e.filename)
        pages.sort(key=_natural_key)
        if not pages:
            raise ValueError('CBZ archive contains no readable image pages')
        return zf, pages, comic_info
    except BaseException:
        zf.close()
        raise


# ---- Book Synchronization & Unified Multi-Format Reader API ----

def sync_books(lib):
    """Ensure every book in registry.db has an up-to-date Ziokt Content Fabric book record (O(1) cached fast-path)."""
    rows = lib.all('select id, title, license, source, oid from books order by rowid desc')
    cache = getattr(lib, '_synced_book_formats', None)
    if cache is None:
        cache = {}
        lib._synced_book_formats = cache
    formats = {}
    need_db_check = [b for b in rows if (b['id'], b['oid']) not in cache]
    if not need_db_check:
        for b in rows:
            formats[b['id']] = cache[(b['id'], b['oid'])]
        return formats

    with lib.lock:
        f = lib.fabric
        with f.lock:
            existing = {
                r['id']: (r['event'], json.loads(r['body']), r['visibility'])
                for r in f.db.execute("SELECT id, event, body, visibility FROM records WHERE kind='book' AND deleted=0").fetchall()
            }
        for b in rows:
            bid = b['id']
            key = (bid, b['oid'])
            if key in cache:
                formats[bid] = cache[key]
                continue
            rec = existing.get(bid)
            need_write = False
            expected = None
            vis = 'private'
            if rec is not None:
                event_id, body, vis = rec
                stored_fmt = body.get('format', '')
                if stored_fmt and stored_fmt != 'application/octet-stream':
                    formats[bid] = stored_fmt
                    cache[key] = stored_fmt
                    continue
                ufs_path = lib.dir / 'ufs' / bid
                mime = library.detect_book_mime(ufs_path, b['title']) if ufs_path.is_file() else 'application/octet-stream'
                formats[bid] = mime
                if mime != 'application/octet-stream':
                    need_write = True
                    expected = event_id
                else:
                    cache[key] = mime
            else:
                ufs_path = lib.dir / 'ufs' / bid
                mime = library.detect_book_mime(ufs_path, b['title']) if ufs_path.is_file() else 'application/octet-stream'
                formats[bid] = mime
                need_write = True
            if need_write:
                try:
                    with f.transaction():
                        obj = f.db.execute('SELECT metadata FROM objects WHERE id=?', (b['oid'],)).fetchone()
                        if obj:
                            om = json.loads(obj['metadata'])
                            if om.get('mime') in ('', 'application/octet-stream') and mime != 'application/octet-stream':
                                om['mime'] = mime
                                f.db.execute('UPDATE objects SET metadata=? WHERE id=?', (json.dumps(om, separators=(',', ':')), b['oid']))
                    payload = {
                        'id': bid,
                        'title': b['title'],
                        'work_id': bid,
                        'edition_id': bid,
                        'file_id': b['oid'],
                        'format': mime,
                        'license': b['license'] or 'Authorized',
                        'provenance': b['source'] or 'Zhicang',
                        'visibility': vis,
                    }
                    if expected is not None:
                        payload['expected_event'] = expected
                    f.create_book(OWNER, payload)
                    cache[key] = mime
                except Exception:
                    pass
    return formats


def list_books(lib, query: str = '', locale: str = ''):
    """List library books enriched with format badges, localized bibliography, reading progress, and annotation counts."""
    formats = sync_books(lib)
    _personal(lib)
    loc = i18n.normalize_locale(locale, data_dir=lib.root) if locale else ''
    rows = lib.all('select * from books order by rowid desc')
    q = (query or '').strip()
    matched_ids = None
    if q:
        matched_ids = set()
        try:
            res = lib.fabric.search(OWNER, q[:200], kind='book', limit=100, locale=loc)
            matched_ids.update(item['id'] for item in res.get('items', []))
        except Exception:
            pass
        ql = q.lower()
        for r in rows:
            if ql in (r['title'] + ' ' + (r['source'] or '') + ' ' + (r['license'] or '')).lower():
                matched_ids.add(r['id'])

    counts = {}
    fabric_bodies = {}
    fabric_vis = {}
    with lib.fabric.lock:
        for book_id, kind, cnt in lib.fabric.db.execute(
            "SELECT book, kind, count(*) FROM library_personal WHERE owner=? AND deleted=0 AND kind IN ('bookmark','note') GROUP BY book, kind",
            (OWNER,),
        ).fetchall():
            counts.setdefault(book_id, {})[kind] = cnt
        prog_rows = {
            t: json.loads(s)
            for t, s in lib.fabric.db.execute(
                "SELECT target, settings FROM subscriptions WHERE owner=? AND kind='reader'",
                (OWNER,),
            ).fetchall()
        }
        for rid, rbody, rvis in lib.fabric.db.execute(
            "SELECT id, body, visibility FROM records WHERE owner=? AND kind='book' AND deleted=0",
            (OWNER,),
        ).fetchall():
            if rid.startswith('pub-'):
                b_obj = json.loads(rbody)
                orig_id = b_obj.get('work_id') or ''
                if orig_id and rvis == 'public':
                    fabric_vis[orig_id] = 'public'
            else:
                fabric_bodies[rid] = json.loads(rbody)
                if rid not in fabric_vis:
                    fabric_vis[rid] = rvis

    eff_loc = loc or i18n.DEFAULT_LOCALE
    fmt_label_cache = {}
    out = []
    for r in rows:
        bid = r['id']
        if matched_ids is not None and bid not in matched_ids:
            continue
        mime = formats.get(bid, 'application/octet-stream')
        if mime not in fmt_label_cache:
            fmt_label_cache[mime] = i18n.format_label(mime, eff_loc, data_dir=lib.root)
        fbody = fabric_bodies.get(bid, {})
        disp = localized_display(fbody, loc) if (loc and fbody) else fbody
        out.append({
            **r,
            'display_title': disp.get('title') or r['title'],
            'subtitle': disp.get('subtitle', ''),
            'authors': disp.get('authors', []),
            'language': fbody.get('language', ''),
            'visibility': fabric_vis.get(bid, 'private'),
            'localized_metadata': fbody.get('localized_metadata', {}),
            'metadata_locale': disp.get('metadata_locale', 'default'),
            'format': mime,
            'format_label': fmt_label_cache[mime],
            'readable': mime in READABLE_FORMATS,
            'progress': prog_rows.get(bid, {}),
            'bookmark_count': counts.get(bid, {}).get('bookmark', 0),
            'note_count': counts.get(bid, {}).get('note', 0),
        })
    return {'books': out, 'count': len(out), 'locale': loc or i18n.DEFAULT_LOCALE, 'collections': list_collections(lib)['items']}


def set_book_visibility(lib, book_id: str, visibility: str):
    """Explicitly control whether a book appears in unauthenticated local feeds (`private` vs `public`).

    Respects Ziokt ContentFabric's immutable-visibility invariant: private book records remain
    strictly private, while publishing creates a clean separate public catalog record (`pub-...`)
    and unpublishing withdraws it.
    """
    vis = str(visibility or '').strip().lower()
    if vis not in ('private', 'public'):
        raise ValueError('visibility must be private or public')
    sync_books(lib)
    prefix = f'pub-{book_id[:40]}-'
    with lib.lock:
        f = lib.fabric
        with f.lock:
            rec = f.db.execute("SELECT event, body, visibility FROM records WHERE id=? AND kind='book' AND deleted=0", (book_id,)).fetchone()
            pub_rows = f.db.execute(
                "SELECT id, deleted FROM records WHERE owner=? AND kind='book' AND id LIKE ? ORDER BY rowid ASC",
                (OWNER, prefix + '%'),
            ).fetchall()
        if rec is None:
            raise ValueError('book record not found')
        active_pubs = [r['id'] for r in pub_rows if not r['deleted']]
        if vis == 'private':
            if not active_pubs:
                return {'id': book_id, 'visibility': 'private', 'changed': False}
            for pid in active_pubs:
                f.withdraw(OWNER, pid)
            return {'id': book_id, 'visibility': 'private', 'changed': True, 'withdrawn': active_pubs}
        # vis == 'public'
        if active_pubs:
            return {'id': book_id, 'visibility': 'public', 'public_record_id': active_pubs[-1], 'changed': False}
        body = json.loads(rec['body'])
        allowed = {
            'work_id', 'edition_id', 'file_id', 'title', 'subtitle', 'authors', 'translators',
            'editors', 'publisher', 'year', 'language', 'isbn', 'doi', 'tags', 'description',
            'cover', 'pages', 'format', 'license', 'provenance', 'relations', 'text', 'rights',
            'bibliography_version', 'localized_metadata',
        }
        pub_id = f'{prefix}{len(pub_rows) + 1}'
        payload = {k: v for k, v in body.items() if k in allowed}
        payload['id'] = pub_id
        payload['work_id'] = book_id
        payload['visibility'] = 'public'
        f.create_book(OWNER, payload)
        return {'id': book_id, 'visibility': 'public', 'public_record_id': pub_id, 'changed': True}


def set_book_localized_metadata(lib, book_id: str, localized: dict, primary_language: str = ''):
    """Attach validated BCP-47 multilingual bibliography (title/subtitle/authors/description) to a book."""
    sync_books(lib)
    validated = validate_localized(localized)
    with lib.lock:
        f = lib.fabric
        with f.lock:
            rec = f.db.execute("SELECT event, body, visibility FROM records WHERE id=? AND kind='book' AND deleted=0", (book_id,)).fetchone()
        if rec is None:
            raise ValueError('book record not found')
        body = json.loads(rec['body'])
        allowed = {
            'work_id', 'edition_id', 'file_id', 'title', 'subtitle', 'authors', 'translators',
            'editors', 'publisher', 'year', 'language', 'isbn', 'doi', 'tags', 'description',
            'cover', 'pages', 'format', 'license', 'provenance', 'relations', 'text', 'rights',
        }
        payload = {k: v for k, v in body.items() if k in allowed}
        payload['id'] = book_id
        payload['visibility'] = rec['visibility']
        payload['bibliography_version'] = 2
        payload['localized_metadata'] = validated
        if primary_language:
            payload['language'] = canonical_language(primary_language)
        payload['expected_event'] = rec['event']
        return f.create_book(OWNER, payload)


def _load_book_source(lib, book_id: str):
    formats = sync_books(lib)
    row = lib.one('select * from books where id=?', book_id)
    if row['size'] > MAX_BOOK_READ_BYTES:
        raise ValueError('单文件超过 256 MiB 在线阅读上限，请导出本地打开')
    raw = lib.read(book_id)
    mime = formats.get(book_id) or sniff_format(raw, filename=row['title'])
    if mime == 'application/x-cbz':
        mime = 'application/vnd.comicbook+zip'
    return row, raw, mime


def read_manifest(lib, book_id: str, offset: int = 0, limit: int = 128):
    row, raw, mime = _load_book_source(lib, book_id)
    limit = max(1, min(int(limit), 128))
    offset = max(0, int(offset))
    progress = lib.fabric.state(OWNER, 'reader', book_id)['settings']
    if mime in {'application/epub+zip', 'text/plain', 'text/markdown', 'text/html', 'application/zip+text'}:
        m = ziokt_text_reader(raw, mime, 'manifest', offset=offset, limit=limit)
        return {
            **m,
            'book_id': book_id,
            'title': row['title'],
            'license': row['license'],
            'source': row['source'],
            'size': row['size'],
            'kind': 'ebook',
            'format': mime,
            'format_label': FORMAT_LABELS.get(mime, mime),
            'progress': progress,
        }
    if mime == 'application/vnd.comicbook+zip':
        zf, pages, comic_info = _open_comic_archive(raw)
        zf.close()
        return {
            'book_id': book_id,
            'title': row['title'],
            'license': row['license'],
            'source': row['source'],
            'size': row['size'],
            'kind': 'comic',
            'format': mime,
            'format_label': '漫画 CBZ',
            'chapter_count': len(pages),
            'chapters': [
                {'index': i, 'title': f'第 {i + 1} 页 · {posixpath.basename(p)}'}
                for i, p in enumerate(pages)
                if offset <= i < offset + limit
            ],
            'next_offset': offset + limit if offset + limit < len(pages) else None,
            'comic_info': comic_info,
            'progress': progress,
            'scripts_executed': False,
        }
    if mime == 'application/pdf':
        pdf_info = _pdf_extract_all(raw)
        pages = pdf_info['pages']
        return {
            'book_id': book_id,
            'title': row['title'],
            'license': row['license'],
            'source': row['source'],
            'size': row['size'],
            'kind': 'pdf',
            'pdf_engine': pdf_info['engine'],
            'has_raster': pdf_info['has_raster'],
            'raw_pdf_available': True,
            'format': mime,
            'format_label': 'PDF',
            'chapter_count': len(pages),
            'chapters': [
                {'index': i, 'title': f'第 {i + 1} 页'}
                for i in range(len(pages))
                if offset <= i < offset + limit
            ],
            'next_offset': offset + limit if offset + limit < len(pages) else None,
            'progress': progress,
            'scripts_executed': False,
        }
    raise ValueError(f'暂不支持在线解析格式: {mime}')


def read_chapter(lib, book_id: str, chapter: int = 0, offset: int = 0, limit: int = 12000, fragment: str = ''):
    row, raw, mime = _load_book_source(lib, book_id)
    chapter = max(0, int(chapter))
    offset = max(0, int(offset))
    limit = max(256, min(int(limit), 16384))
    if mime in {'application/epub+zip', 'text/plain', 'text/markdown', 'text/html', 'application/zip+text'}:
        res = ziokt_text_reader(raw, mime, 'chapter', chapter=chapter, offset=offset, limit=limit, fragment=fragment or '')
        return {**res, 'book_id': book_id, 'book_title': row['title'], 'kind': 'ebook', 'format': mime}
    if mime == 'application/vnd.comicbook+zip':
        zf, pages, comic_info = _open_comic_archive(raw)
        with zf:
            if chapter >= len(pages):
                raise ValueError('漫画页码超出范围')
            img_raw = zf.read(pages[chapter])
        img_mime, w, h = inspect_image_header(img_raw)
        return {
            'book_id': book_id,
            'book_title': row['title'],
            'kind': 'comic',
            'format': mime,
            'chapter': chapter,
            'chapter_count': len(pages),
            'title': f'第 {chapter + 1} / {len(pages)} 页 · {posixpath.basename(pages[chapter])}',
            'mime': img_mime,
            'width': w,
            'height': h,
            'image_base64': base64.b64encode(img_raw).decode('ascii'),
            'text': f'[漫画第 {chapter + 1}/{len(pages)} 页 · {w}×{h} · {img_mime}]',
            'comic_info': comic_info,
            'offset': 0,
            'next_offset': None,
            'total_characters': 0,
            'scripts_executed': False,
        }
    if mime == 'application/pdf':
        pdf_info = _pdf_extract_all(raw)
        pages = pdf_info['pages']
        if chapter >= len(pages):
            raise ValueError('PDF 页码超出范围')
        page_text = pages[chapter]
        img_b64 = _pdf_raster_page(raw, chapter) if pdf_info['has_raster'] else None
        display_text = page_text if page_text else '（本页为扫描图像或特殊矢量字形，可在嵌入式沙箱 PDF 视图中查看版面）'
        return {
            'book_id': book_id,
            'book_title': row['title'],
            'kind': 'pdf',
            'pdf_engine': pdf_info['engine'],
            'format': mime,
            'chapter': chapter,
            'chapter_count': len(pages),
            'title': f'第 {chapter + 1} / {len(pages)} 页',
            'text': display_text[offset:offset + limit],
            'image_base64': img_b64,
            'mime': 'image/png' if img_b64 else None,
            'raw_pdf_available': True,
            'offset': offset,
            'next_offset': offset + limit if offset + limit < len(display_text) else None,
            'total_characters': len(display_text),
            'scripts_executed': False,
        }
    raise ValueError(f'暂不支持在线解析格式: {mime}')


def read_cover(lib, book_id: str):
    _row, raw, mime = _load_book_source(lib, book_id)
    if mime == 'application/epub+zip':
        cov = epub_cover(raw)
        if cov:
            img_mime, w, h = inspect_image_header(cov)
            return {'state': 'available', 'mime': img_mime, 'width': w, 'height': h, 'image_base64': base64.b64encode(cov).decode('ascii')}
    elif mime == 'application/vnd.comicbook+zip':
        zf, pages, _ = _open_comic_archive(raw)
        with zf:
            cov = zf.read(pages[0])
        img_mime, w, h = inspect_image_header(cov)
        return {'state': 'available', 'mime': img_mime, 'width': w, 'height': h, 'image_base64': base64.b64encode(cov).decode('ascii')}
    elif mime == 'application/pdf':
        b64 = _pdf_raster_page(raw, 0)
        if b64:
            return {'state': 'available', 'mime': 'image/png', 'image_base64': b64}
    return {'state': 'unavailable', 'image_base64': None}


# ---- AEAD-Encrypted Personal Reading State, Bookmarks, Notes & Collections ----

def save_progress(lib, book_id: str, chapter: int = 0, offset: int = 0, total_chapters: int = 1):
    sync_books(lib)
    chapter = max(0, int(chapter))
    offset = max(0, int(offset))
    total = max(1, int(total_chapters))
    pct = round(min(100.0, ((chapter + 1) / total) * 100.0), 1)
    settings = {'chapter': chapter, 'offset': offset, 'total_chapters': total, 'percent': pct, 'updated_at': int(time.time())}
    return lib.fabric.state(OWNER, 'reader', book_id, settings)


def list_annotations(lib, book_id: str):
    sync_books(lib)
    p = _personal(lib)
    bms = p.list(OWNER, 'bookmark', book_id, limit=100)['items']
    notes = p.list(OWNER, 'note', book_id, limit=100)['items']
    prog = lib.fabric.state(OWNER, 'reader', book_id)['settings']
    return {'book_id': book_id, 'progress': prog, 'bookmarks': bms, 'notes': notes}


def save_bookmark(lib, book_id: str, chapter: int = 0, offset: int = 0, label: str = '', quote: str = '', item_id: str = '', revision: int = 0):
    sync_books(lib)
    p = _personal(lib)
    bid = item_id.strip() if item_id else 'bm-' + secrets.token_hex(10)
    anchor = {'chapter': max(0, int(chapter)), 'offset': max(0, int(offset))}
    if quote:
        anchor['quote'] = str(quote)[:500]
    return p.save(OWNER, 'bookmark', bid, book_id, (label or f'第 {int(chapter) + 1} 章/页')[:200], anchor, revision=int(revision))


def save_note(lib, book_id: str, text_val: str, chapter: int = 0, offset: int = 0, quote: str = '', item_id: str = '', revision: int = 0):
    sync_books(lib)
    p = _personal(lib)
    nid = item_id.strip() if item_id else 'nt-' + secrets.token_hex(10)
    anchor = {'chapter': max(0, int(chapter)), 'offset': max(0, int(offset))}
    if quote:
        anchor['quote'] = str(quote)[:1000]
    return p.save(OWNER, 'note', nid, book_id, str(text_val).strip()[:8000], anchor, revision=int(revision))


def delete_annotation(lib, kind: str, item_id: str, revision=None):
    p = _personal(lib)
    if revision is None:
        with lib.fabric.lock:
            row = p._row(OWNER, kind, item_id)
            if row is None:
                raise PermissionError('entry not found')
            revision = row['revision']
    return p.delete(OWNER, kind, item_id, int(revision))


def list_collections(lib):
    p = _personal(lib)
    cols = p.collections(OWNER, limit=100)['items']
    enriched = []
    for c in cols:
        detail = p.collection_get(OWNER, c['id'], limit=100)
        enriched.append({
            'id': c['id'],
            'name': c.get('name', c['id']),
            'revision': c['revision'],
            'book_ids': [it['id'] for it in detail.get('items', [])],
            'books': [{'id': it['id'], 'title': it.get('title', '')} for it in detail.get('items', [])],
        })
    return {'items': enriched}


def manage_collection(lib, action: str, collection_id: str = '', name: str = '', book_id: str = '', revision=None):
    sync_books(lib)
    p = _personal(lib)
    if action == 'create':
        cid = collection_id.strip() if collection_id else 'col-' + secrets.token_hex(8)
        return p.collection_manage(OWNER, cid, 'create', 0, name=str(name).strip())
    cid = collection_id.strip()
    if revision is None:
        with lib.fabric.lock:
            row = p._row(OWNER, 'collection', cid)
            if row is None or row['deleted']:
                raise PermissionError('collection unavailable')
            revision = row['revision']
    return p.collection_manage(OWNER, cid, action, int(revision), name=str(name).strip(), book=str(book_id).strip())


# ---- Ziokt Netnews Discussion Spaces + Optional Loopback RFC 3977 NNTP ----

def ensure_default_groups(lib):
    """Bootstrap default SaveAnna & Zhicang discussion newsgroups idempotently."""
    if getattr(lib, '_newsgroups_ready', False):
        return
    f = lib.fabric
    for gname, desc in DEFAULT_GROUPS:
        with f.lock:
            exists = f.db.execute('SELECT 1 FROM groups WHERE name=?', (gname,)).fetchone()
        if not exists:
            f.create_group(OWNER, gname, description=desc, visibility='public', posting='members')
        f.state(OWNER, 'newsgroup', gname, {'subscribed': True})
    stats = f.article_numbers(OWNER, 'saveanna.general')
    if stats['count'] == 0:
        f.post(
            OWNER,
            ['saveanna.general'],
            '欢迎来到知藏 · SaveAnna 分布式讨论新闻组 (Ziokt Netnews)',
            (
                '本讨论空间基于 Ziokt Content Fabric 原生 Netnews 协议构建：\n'
                '1. 支持按主题线索（References）回复、已读/未读状态同步及馆藏附件关联；\n'
                '2. 每个新闻组自动生成标准 Atom 1.0 / RSS 2.0 / JSON Feed 1.1 与 OPML 2.0 订阅源；\n'
                '3. 支持开启本机回环 RFC 3977 NNTP 端口（127.0.0.1），可直接用 Thunderbird / Pan / Slrn 连接阅读；\n'
                '4. 请在 saveanna.endangered 协同认领零做种与濒危元数据，在 zhicang.library 交流馆藏读书笔记。'
            ),
            sender='zhicang-librarian@saveanna.ziokt',
        )
    lib._newsgroups_ready = True


def list_groups(lib):
    ensure_default_groups(lib)
    _load_news_peers(lib)
    f = lib.fabric
    groups = f.groups(OWNER)['items']
    now_ts = int(time.time())
    unread_by_group = {}
    with f.lock:
        for gname, cnt in f.db.execute(
            """SELECT a.name, count(*)
               FROM group_articles a
               JOIN records r ON r.id=a.message
               LEFT JOIN news_readstate nr ON nr.owner=? AND nr.article=r.id
               WHERE r.deleted=0 AND (r.expires=0 OR r.expires>?)
                 AND (r.visibility='public' OR r.owner=?)
                 AND coalesce(nr.is_read, 0)=0
               GROUP BY a.name""",
            (OWNER, now_ts, OWNER),
        ).fetchall():
            unread_by_group[gname] = int(cnt)
    out = []
    for g in groups:
        st = f.article_numbers(OWNER, g['name'])
        out.append({
            **g,
            'count': st['count'],
            'low': st['low'],
            'high': st['high'],
            'unread': unread_by_group.get(g['name'], 0),
            'feed_atom': f"/feeds/netnews.atom?group={g['name']}",
            'feed_rss': f"/feeds/netnews.rss?group={g['name']}",
        })
    return {'groups': out, 'nntp': nntp_status(), 'node_public_key': f.public, 'federated_peers': len(f.peers)}


def create_group(lib, name: str, description: str = '', posting: str = 'members'):
    ensure_default_groups(lib)
    g = lib.fabric.create_group(OWNER, name.strip().lower(), description=description.strip(), visibility='public', posting=posting)
    lib.fabric.state(OWNER, 'newsgroup', g['name'], {'subscribed': True})
    return g


def _thread_order(items):
    by_id = {a['id']: a for a in items}
    children = {}
    roots = []
    for a in items:
        refs = a.get('references') or []
        parent = next((r for r in reversed(refs) if r in by_id and r != a['id']), None)
        if parent:
            children.setdefault(parent, []).append(a)
        else:
            roots.append(a)
    ordered = []

    def visit(node, depth):
        ordered.append({**node, 'depth': min(depth, 8)})
        for ch in children.get(node['id'], []):
            visit(ch, depth + 1)

    for r in roots:
        visit(r, 0)
    return ordered


def list_articles(lib, group: str, low: int = 1, limit: int = 100):
    ensure_default_groups(lib)
    f = lib.fabric
    items = f.articles(OWNER, group, low=max(1, int(low)), limit=max(1, min(int(limit), 500)))['items']
    with f.lock:
        states = {
            art: (bool(ir), rev)
            for art, ir, rev in f.db.execute('SELECT article, is_read, revision FROM news_readstate WHERE owner=?', (OWNER,)).fetchall()
        }
    enriched = []
    for a in _thread_order(items):
        is_read, rev = states.get(a['id'], (False, 0))
        enriched.append({**a, 'is_read': is_read, 'read_revision': rev})
    return {'group': group, 'articles': enriched, 'count': len(enriched)}


def get_article(lib, message_id: str, mark_read: bool = True):
    ensure_default_groups(lib)
    f = lib.fabric
    with f.lock:
        art = f._get(OWNER, message_id, 'article')
    if mark_read:
        st = mark_article_read(lib, message_id, True)
    else:
        st = f.news_readstate(OWNER, message_id)
    return {'id': message_id, **art, 'is_read': st['is_read'], 'read_revision': st['revision']}


def mark_article_read(lib, message_id: str, is_read: bool = True):
    ensure_default_groups(lib)
    f = lib.fabric
    cur = f.news_readstate(OWNER, message_id)
    if cur['is_read'] == bool(is_read):
        return cur
    return f.news_readstate(OWNER, message_id, is_read=bool(is_read), revision=cur['revision'])


def post_article(lib, groups, subject: str, body: str, sender: str = '', references=None, attach_book_ids=None):
    ensure_default_groups(lib)
    sync_books(lib)
    if isinstance(groups, str):
        groups = [g.strip() for g in groups.split(',') if g.strip()]
    refs = list(references or [])
    if isinstance(references, str) and references.strip():
        refs = [r.strip() for r in references.split() if r.strip()]
    attachments = []
    for bid in (attach_book_ids or []):
        row = lib.one('select title, oid from books where id=?', bid)
        safe_name = re.sub(r'[/\\\x00-\x1f\x7f]+', '_', row['title']).strip()[:120] or (bid[:12] + '.bin')
        if safe_name in {'.', '..'}:
            safe_name = bid[:12] + '.bin'
        attachments.append({'id': row['oid'], 'name': safe_name})
    author_hdr = (sender or '').strip() or 'volunteer@saveanna.ziokt'
    art = lib.fabric.post(
        OWNER,
        groups,
        subject.strip(),
        body,
        references=refs,
        attachments=attachments or None,
        sender=author_hdr,
    )
    mark_article_read(lib, art['id'], True)
    return art


def search_articles(lib, query: str, limit: int = 50):
    ensure_default_groups(lib)
    return lib.fabric.search(OWNER, (query or '').strip()[:200], kind='article', limit=max(1, min(int(limit), 100)))


def start_nntp_server(lib, host: str = '127.0.0.1', port: int = 0):
    """Start loopback-only RFC 3977 NNTP server backed by Ziokt Netnews."""
    ensure_default_groups(lib)
    if host not in ('127.0.0.1', '::1', 'localhost'):
        raise ValueError('NNTP server without TLS must bind strictly to loopback')
    from ziokt import netnews_nntp
    with _nntp_lock:
        if _nntp_state['running'] and _nntp_state['server'] is not None:
            return nntp_status()
        tokens = [{
            'account': OWNER,
            'token': lib.key,
            'scopes': ['netnews:read', 'netnews:write'],
            'senders': ['volunteer@saveanna.ziokt', 'zhicang-librarian@saveanna.ziokt'],
        }]
        cfg = {'listen': host, 'port': int(port), 'anonymous_read': True, 'allow_loopback_auth': True}
        srv = netnews_nntp.server(lib.fabric, cfg, tokens)
        actual_port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        _nntp_state.update({'running': True, 'host': host, 'port': actual_port, 'server': srv})
        return nntp_status()


def stop_nntp_server():
    with _nntp_lock:
        srv = _nntp_state.get('server')
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        _nntp_state.update({'running': False, 'port': None, 'server': None})


def nntp_status():
    return {
        'running': _nntp_state['running'],
        'host': _nntp_state['host'],
        'port': _nntp_state['port'],
        'protocol': 'RFC 3977 NNTP (loopback)',
    }


def _news_peers_path(data_dir) -> Path:
    return Path(data_dir) / 'private' / 'netnews-peers.json'


def _load_news_peers(lib):
    """Load persistently pinned Netnews federation peers into lib.fabric.peers."""
    p = _news_peers_path(lib.root)
    peers = []
    if p.is_file():
        try:
            raw = json.loads(p.read_text(encoding='utf-8'))
            if isinstance(raw, list):
                peers = raw
        except (OSError, ValueError):
            peers = []
    for item in peers:
        pk = str(item.get('public_key', '')).strip().lower()
        grps = item.get('groups') or []
        if re.fullmatch(r'[0-9a-f]{64}', pk) and isinstance(grps, list):
            lib.fabric.peers[pk] = {'groups': list(grps)}
    return peers


def list_news_peers(lib, data_dir=None):
    ensure_default_groups(lib)
    base = lib.root if data_dir is None else Path(data_dir)
    peers = _load_news_peers(lib)
    cursors = {}
    with lib.fabric.lock:
        for pk, cur in lib.fabric.db.execute('SELECT peer, cursor FROM cursors').fetchall():
            cursors[pk] = int(cur)
    out = []
    for item in peers:
        pk = item['public_key']
        out.append({**item, 'cursor': cursors.get(pk, 0)})
    return {'node_public_key': lib.fabric.public, 'peers': out, 'count': len(out)}


def register_news_peer(lib, data_dir, public_key: str, groups=None, url: str = '', label: str = ''):
    """Pin an authorized Netnews federation peer (Ed25519 Fabric node key + permitted groups)."""
    ensure_default_groups(lib)
    pk = str(public_key or '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', pk):
        raise ValueError('peer public_key must be 64-hex Ed25519 key')
    if pk == lib.fabric.public:
        raise ValueError('cannot register self as remote Netnews peer')
    if groups is None or (isinstance(groups, list) and not groups):
        grps = [g[0] for g in DEFAULT_GROUPS]
    elif isinstance(groups, str):
        grps = [g.strip().lower() for g in groups.split(',') if g.strip()]
    else:
        grps = [str(g).strip().lower() for g in groups if str(g).strip()]
    if not grps or len(grps) > 32:
        raise ValueError('1..32 permitted newsgroups required')
    from ziokt.content_fabric import GROUP as _GROUP_RE
    for g in grps:
        if not _GROUP_RE.fullmatch(g):
            raise ValueError(f'invalid newsgroup name: {g}')
    ep = str(url or '').strip().rstrip('/')
    if ep and not (ep.startswith('http://') or ep.startswith('https://')):
        raise ValueError('peer url must be http:// or https://')
    entry = {
        'public_key': pk,
        'groups': sorted(set(grps)),
        'url': ep[:300],
        'label': (str(label or '').strip() or f'peer-{pk[:8]}')[:80],
        'updated_at': int(time.time()),
    }
    p = _news_peers_path(data_dir)
    peers = [x for x in _load_news_peers(lib) if x.get('public_key') != pk]
    peers.append(entry)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(peers, ensure_ascii=False, indent=2), encoding='utf-8')
    tmp.replace(p)
    lib.fabric.peers[pk] = {'groups': entry['groups']}
    return entry


def remove_news_peer(lib, data_dir, public_key: str):
    pk = str(public_key or '').strip().lower()
    peers = [x for x in _load_news_peers(lib) if x.get('public_key') != pk]
    p = _news_peers_path(data_dir)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(peers, ensure_ascii=False, indent=2), encoding='utf-8')
    tmp.replace(p)
    lib.fabric.peers.pop(pk, None)
    return {'deleted': pk, 'remaining': len(peers)}


def export_news_events(lib, after: int = 0, limit: int = 64):
    """Export signed public Netnews article events (`Ziokt/ContentFabric/event/v1`) for cross-node sync."""
    ensure_default_groups(lib)
    res = lib.fabric.export(after=max(0, int(after)), limit=max(1, min(int(limit), 64)))
    public_articles = [
        ev for ev in res['events']
        if isinstance(ev, dict)
        and isinstance(ev.get('payload'), dict)
        and ev['payload'].get('kind') == 'article'
        and ev['payload'].get('visibility') == 'public'
    ]
    return {
        'node': res['node'],
        'cursor': res['cursor'],
        'events': public_articles,
        'count': len(public_articles),
    }


def import_news_events(lib, data_dir, envelopes, peer_pubkey: str = '', new_cursor=None):
    """Cryptographically verify and ingest signed Netnews article events from pinned peers."""
    ensure_default_groups(lib)
    _load_news_peers(lib)
    res = lib.fabric.ingest(list(envelopes))
    if peer_pubkey and new_cursor is not None and re.fullmatch(r'[0-9a-f]{64}', peer_pubkey.lower()):
        with lib.fabric.transaction():
            lib.fabric.db.execute(
                'INSERT OR REPLACE INTO cursors(peer, cursor) VALUES (?, ?)',
                (peer_pubkey.lower(), int(new_cursor)),
            )
    return {**res, 'cursor': new_cursor}


def sync_news_from_peer(lib, data_dir, target: str, max_rounds: int = 10):
    """Pull signed Netnews articles incrementally from a pinned peer strictly over privacy.fetch_url."""
    ensure_default_groups(lib)
    peers = _load_news_peers(lib)
    t = str(target or '').strip()
    peer = next((x for x in peers if x['public_key'] == t.lower() or x.get('url') == t.rstrip('/')), None)
    if peer is None:
        raise PermissionError('unknown Netnews peer; register and pin peer public key first')
    url_base = peer.get('url', '').rstrip('/')
    if not url_base:
        raise ValueError('registered peer has no HTTP/Onion URL configured')
    pk = peer['public_key']
    with lib.fabric.lock:
        row = lib.fabric.db.execute('SELECT cursor FROM cursors WHERE peer=?', (pk,)).fetchone()
    cursor = int(row[0]) if row else 0
    total_accepted = 0
    rounds = 0
    for _ in range(max(1, min(int(max_rounds), 50))):
        rounds += 1
        req_url = f'{url_base}/api/news/sync/export?after={cursor}&limit=64'
        raw = privacy.fetch_url(req_url, data_dir=data_dir, timeout=25)
        bundle = json.loads(raw.decode('utf-8'))
        if str(bundle.get('node', '')).lower() != pk:
            raise PermissionError('remote Netnews node public key does not match pinned peer')
        events = bundle.get('events') or []
        next_cur = int(bundle.get('cursor', cursor))
        if events:
            ing = import_news_events(lib, data_dir, events, peer_pubkey=pk, new_cursor=next_cur)
            total_accepted += int(ing.get('accepted', 0))
        elif next_cur > cursor:
            with lib.fabric.transaction():
                lib.fabric.db.execute('INSERT OR REPLACE INTO cursors(peer, cursor) VALUES (?, ?)', (pk, next_cur))
        if next_cur <= cursor or len(events) < 64:
            cursor = max(cursor, next_cur)
            break
        cursor = next_cur
    return {'peer': pk, 'url': url_base, 'rounds': rounds, 'accepted': total_accepted, 'cursor': cursor}


# ---- RSS 2.0 / Atom 1.0 / JSON Feed 1.1 / OPML 2.0 & Anonymous External Reader ----

def render_feed(lib, base_url: str, source: str = 'all', fmt: str = 'atom', group: str = '', limit: int = 30, offset: int = 0, include_private: bool = False):
    """Render Atom/RSS/JSON feed. Defaults to public-only (`@anonymous`) so private books never leak."""
    sync_books(lib)
    ensure_default_groups(lib)
    clean_base = base_url.rstrip('/')
    effective_owner = OWNER if include_private else '@anonymous'
    return content_feeds.render(
        lib.fabric,
        effective_owner,
        clean_base,
        source=source,
        fmt=fmt,
        group=group,
        limit=max(1, min(int(limit), 50)),
        offset=max(0, int(offset)),
        include_community=False,
    )


def render_opml(lib, base_url: str, include_private: bool = False) -> bytes:
    sync_books(lib)
    ensure_default_groups(lib)
    effective_owner = OWNER if include_private else '@anonymous'
    return content_feeds.opml(lib.fabric, effective_owner, base_url.rstrip('/'))


def _subs_path(data_dir) -> Path:
    return Path(data_dir) / 'private' / 'rss-subscriptions.json'


def list_subscriptions(data_dir):
    p = _subs_path(data_dir)
    if not p.is_file():
        return []
    try:
        rows = json.loads(p.read_text(encoding='utf-8'))
        return rows if isinstance(rows, list) else []
    except (OSError, ValueError):
        return []


def _save_subscriptions(data_dir, subs):
    p = _subs_path(data_dir)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps(subs, ensure_ascii=False, indent=2), encoding='utf-8')
    tmp.replace(p)


def parse_external_feed(raw: bytes, origin_url: str = ''):
    """Parse external RSS 2.0, Atom 1.0, or JSON Feed 1.1 strictly without XML entities/DOCTYPE."""
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError('external feed exceeds 2 MiB safety budget')
    stripped = raw.lstrip()
    if stripped.startswith(b'{'):
        doc = json.loads(raw.decode('utf-8'))
        if 'items' not in doc or not isinstance(doc['items'], list):
            raise ValueError('invalid JSON Feed')
        items = []
        for it in doc['items'][:100]:
            items.append({
                'id': str(it.get('id') or it.get('url') or ''),
                'title': str(it.get('title') or '(无标题)')[:300],
                'link': str(it.get('url') or ''),
                'published': str(it.get('date_published') or ''),
                'author': ', '.join(a.get('name', '') for a in it.get('authors', []) if isinstance(a, dict) and a.get('name')),
                'summary': str(it.get('content_text') or it.get('summary') or '')[:4000],
            })
        return {'format': 'json-feed', 'title': str(doc.get('title') or origin_url), 'origin': origin_url, 'count': len(items), 'items': items}

    root = _safe_xml(raw, max_bytes=2 * 1024 * 1024)
    atom_ns = '{http://www.w3.org/2005/Atom}'
    dc_ns = '{http://purl.org/dc/elements/1.1/}'
    tag_local = root.tag.rsplit('}', 1)[-1].lower()
    items = []
    if tag_local == 'rss':
        ch = root.find('channel')
        feed_title = (ch.findtext('title') if ch is not None else '') or origin_url
        entries = root.findall('./channel/item')
        fmt = 'rss-2.0'
        for e in entries[:100]:
            items.append({
                'id': (e.findtext('guid') or e.findtext('link') or hashlib.sha256(ET.tostring(e)).hexdigest())[:240],
                'title': (e.findtext('title') or '(无标题)').strip()[:300],
                'link': (e.findtext('link') or '').strip()[:500],
                'published': (e.findtext('pubDate') or '').strip()[:80],
                'author': (e.findtext('author') or e.findtext(dc_ns + 'creator') or '').strip()[:160],
                'summary': (e.findtext('description') or '').strip()[:4000],
            })
    elif tag_local == 'feed':
        feed_title = (root.findtext(atom_ns + 'title') or root.findtext('title') or origin_url).strip()
        entries = root.findall(atom_ns + 'entry') or root.findall('entry')
        fmt = 'atom-1.0'
        for e in entries[:100]:
            link = ''
            for lk in (e.findall(atom_ns + 'link') + e.findall('link')):
                if lk.attrib.get('rel', 'alternate') == 'alternate' and lk.attrib.get('href'):
                    link = lk.attrib['href']
                    break
                if not link and lk.attrib.get('href'):
                    link = lk.attrib['href']
            auth_el = e.find(atom_ns + 'author/' + atom_ns + 'name')
            if auth_el is None:
                auth_el = e.find('author/name')
            body_el = e.find(atom_ns + 'content')
            if body_el is None:
                body_el = e.find(atom_ns + 'summary')
            if body_el is None:
                body_el = e.find('content')
            if body_el is None:
                body_el = e.find('summary')
            items.append({
                'id': (e.findtext(atom_ns + 'id') or e.findtext('id') or link or hashlib.sha256(ET.tostring(e)).hexdigest())[:240],
                'title': (e.findtext(atom_ns + 'title') or e.findtext('title') or '(无标题)').strip()[:300],
                'link': link[:500],
                'published': (e.findtext(atom_ns + 'updated') or e.findtext(atom_ns + 'published') or e.findtext('updated') or '').strip()[:80],
                'author': (auth_el.text.strip() if auth_el is not None and auth_el.text else '')[:160],
                'summary': (''.join(body_el.itertext()).strip() if body_el is not None else '')[:4000],
            })
    else:
        raise ValueError(f'unsupported XML feed root: {tag_local}')
    return {'format': fmt, 'title': feed_title, 'origin': origin_url, 'count': len(items), 'items': items}


def _fetch_feed_bytes(data_dir, url: str) -> bytes:
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('explicit HTTP/HTTPS feed URL required')
    host = parsed.hostname.lower()
    headers = {
        'Accept': 'application/atom+xml, application/rss+xml, application/feed+json, application/xml;q=0.9',
        'User-Agent': 'Ziokt-Library/1.3',
    }
    if host in ('127.0.0.1', 'localhost', '::1'):
        req = Request(url, headers=headers)
        with build_opener(ProxyHandler({})).open(req, timeout=12) as resp:
            return resp.read(2 * 1024 * 1024 + 1)
    return privacy.fetch_url(url, data_dir=data_dir, headers=headers, timeout=25)


def subscribe_feed(data_dir, url: str, title: str = ''):
    url = (url or '').strip()
    parsed = urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError('请输入有效的 http/https 订阅源地址')
    fid = 'feed-' + hashlib.sha256(url.encode('utf-8')).hexdigest()[:16]
    subs = list_subscriptions(data_dir)
    for s in subs:
        if s['id'] == fid:
            if title.strip():
                s['title'] = title.strip()[:160]
                _save_subscriptions(data_dir, subs)
            return s
    entry = {
        'id': fid,
        'url': url,
        'title': (title.strip() or url)[:160],
        'added_at': int(time.time()),
        'last_pulled': 0,
        'cached_items': [],
    }
    subs.append(entry)
    _save_subscriptions(data_dir, subs)
    return entry


def unsubscribe_feed(data_dir, feed_id: str):
    subs = [s for s in list_subscriptions(data_dir) if s['id'] != feed_id and s['url'] != feed_id]
    _save_subscriptions(data_dir, subs)
    return {'deleted': feed_id, 'remaining': len(subs)}


def pull_subscription(data_dir, target: str):
    subs = list_subscriptions(data_dir)
    sub = next((s for s in subs if s['id'] == target or s['url'] == target), None)
    url = sub['url'] if sub else target.strip()
    raw = _fetch_feed_bytes(data_dir, url)
    parsed = parse_external_feed(raw, origin_url=url)
    if sub is not None:
        if parsed.get('title') and (sub['title'] == sub['url'] or not sub['title']):
            sub['title'] = parsed['title'][:160]
        sub['last_pulled'] = int(time.time())
        sub['format'] = parsed['format']
        sub['cached_items'] = parsed['items'][:30]
        _save_subscriptions(data_dir, subs)
    return parsed


def feed_directory(lib, base_url: str, data_dir):
    sync_books(lib)
    ensure_default_groups(lib)
    base = base_url.rstrip('/')
    desc = content_feeds.describe(base)
    groups = [g['name'] for g in lib.fabric.groups(OWNER)['items']]
    return {
        **desc,
        'opml': base + '/feeds/subscriptions.opml',
        'opds': base + '/opds',
        'group_feeds': {
            g: {
                'atom': f'{base}/feeds/netnews.atom?group={g}',
                'rss': f'{base}/feeds/netnews.rss?group={g}',
                'json': f'{base}/feeds/netnews.json?group={g}',
            }
            for g in groups
        },
        'external_subscriptions': list_subscriptions(data_dir),
    }
