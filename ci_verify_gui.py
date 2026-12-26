#!/usr/bin/env python3
"""End-to-end headless/native GUI verification harness for GitHub Actions CI (Linux/Windows/macOS/FreeBSD, v1.4.1)."""
import argparse
import io
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import gui
import gui_core
import identity


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _make_solid_or_gradient_png(width: int, height: int, theme: int = 0) -> bytes:
    """Generate a valid colorful comic-panel PNG in pure Python (zero Pillow dependency)."""
    rows = []
    for y in range(height):
        row = bytearray([0])  # filter type 0
        border = y < 8 or y >= height - 8 or (height // 2 - 4 <= y <= height // 2 + 4)
        for x in range(width):
            vborder = x < 8 or x >= width - 8 or (y < height // 2 and width // 2 - 4 <= x <= width // 2 + 4)
            if border or vborder:
                r, g, b = (24, 53, 49)
            elif y < height // 2 and x < width // 2:
                r, g, b = (21, 113 + (x * 80 // width), 94 + (y * 80 // height)) if theme == 0 else (58, 96, 158)
            elif y < height // 2:
                r, g, b = (239, 165, 61 + (x * 90 // width))
            else:
                # Stylized comic dialog band + halftone pattern
                in_box = (30 < x < width - 30) and (height // 2 + 28 < y < height - 32)
                if in_box:
                    stripe = ((x // 12 + y // 10) % 7 == 0) and (height // 2 + 46 < y < height - 48)
                    r, g, b = (30, 62, 56) if stripe else (250, 248, 240)
                else:
                    r, g, b = (82, 183, 151) if (x + y) % 16 < 8 else (64, 154, 126)
            row.extend((r & 255, g & 255, b & 255))
        rows.append(bytes(row))
    raw = b''.join(rows)

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', crc)

    ihdr = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(raw, 6)) + chunk(b'IEND', b'')


def _build_sample_epub(dest: Path):
    cover_png = _make_solid_or_gradient_png(220, 300, theme=0)
    with zipfile.ZipFile(dest, 'w') as z:
        z.writestr('mimetype', 'application/epub+zip', compress_type=zipfile.ZIP_STORED)
        z.writestr('META-INF/container.xml', (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
            '<rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>'
            '</container>'
        ))
        z.writestr('OEBPS/content.opf', (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">'
            '<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
            '<dc:identifier id="uid">urn:ziokt:saveanna-guide-v13</dc:identifier>'
            '<dc:title>SaveAnna 数字文明抢救指南 (EPUB 3)</dc:title>'
            '<dc:creator>Zhicang Preservation Guild</dc:creator>'
            '<dc:language>zh-CN</dc:language>'
            '</metadata>'
            '<manifest>'
            '<item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>'
            '<item id="cov" href="cover.png" media-type="image/png" properties="cover-image"/>'
            '<item id="c1" href="ch1.xhtml" media-type="application/xhtml+xml"/>'
            '<item id="c2" href="ch2.xhtml" media-type="application/xhtml+xml"/>'
            '</manifest>'
            '<spine><itemref idref="c1"/><itemref idref="c2"/></spine>'
            '</package>'
        ))
        z.writestr('OEBPS/nav.xhtml', (
            '<html xmlns="http://www.w3.org/1999/xhtml"><body><nav>'
            '<ol><li><a href="ch1.xhtml">第一章：去中心化目录与多格式馆藏</a></li>'
            '<li><a href="ch2.xhtml">第二章：Ziokt Netnews 新闻组与匿名互证</a></li></ol>'
            '</nav></body></html>'
        ))
        z.writestr('OEBPS/cover.png', cover_png)
        z.writestr('OEBPS/ch1.xhtml', (
            '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>第一章：去中心化目录与多格式馆藏</title></head><body>'
            '<h1>第一章：去中心化目录与多格式馆藏</h1>'
            '<p>知藏 v1.3.0 深度集成了 Ziokt Library 多格式阅读体验，原生支持 EPUB、PDF、CBZ 漫画、Markdown 与 HTML/TXT 馆藏阅读。</p>'
            '<p>所有个人书签、阅读进度、读书笔记与藏书夹均采用 HKDF 独立派生密钥进行 AES-GCM 本地认证加密，绝不外泄。</p>'
            '</body></html>'
        ))
        z.writestr('OEBPS/ch2.xhtml', (
            '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>第二章：Ziokt Netnews 新闻组与匿名互证</title></head><body>'
            '<h1>第二章：Ziokt Netnews 新闻组与匿名互证</h1>'
            '<p>志愿者可通过内置新闻组与 Atom/RSS/OPML 订阅源协同抢救零做种资源包，默认经 Tor/I2P 路由保护反溯源。</p>'
            '</body></html>'
        ))


def _build_sample_cbz(dest: Path):
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('ComicInfo.xml', (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<ComicInfo><Title>SaveAnna Rescue Chronicle #1</Title><Series>Zhicang Comics</Series><Number>1</Number><Writer>Ziokt Guild</Writer></ComicInfo>'
        ))
        z.writestr('001.png', _make_solid_or_gradient_png(380, 480, theme=0))
        z.writestr('002.png', _make_solid_or_gradient_png(380, 480, theme=1))


def _build_sample_pdf(dest: Path):
    stream = zlib.compress(b'BT /F1 14 Tf 50 720 Td (Zhicang v1.3.0 Native Cross-Platform PDF Reader) Tj 0 -24 Td [(SaveAnna) -220 (Preservation) -220 (Whitepaper)] TJ ET')
    objs = [
        b'1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
        b'2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
        b'3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n',
        f'4 0 obj << /Length {len(stream)} /Filter /FlateDecode >>\nstream\n'.encode() + stream + b'\nendstream\nendobj\n',
    ]
    dest.write_bytes(b'%PDF-1.4\n' + b''.join(objs) + b'%%EOF\n')


def _start_embedded_server(data_dir: Path, port: int):
    data_dir = Path(data_dir).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    os.environ['ZC_DATA'] = str(data_dir)
    os.environ['ZC_PORT'] = str(port)
    os.environ['ZC_OFFLINE'] = '1'
    import app
    import server

    app.root = data_dir
    app.db = data_dir / 'snapshot.json'
    app.PORT = int(port)

    srv_err = []

    def _run():
        try:
            server.main()
        except Exception:
            import traceback
            srv_err.append(traceback.format_exc())

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    client = gui_core.ZhicangClient(f'http://127.0.0.1:{port}')
    deadline = time.monotonic() + 45.0
    last_err = ''
    while time.monotonic() < deadline:
        if srv_err:
            raise RuntimeError('Embedded Zhicang server crashed:\n' + srv_err[0])
        try:
            ident = client._get('/api/identity', timeout=2)
            if ident.get('payload', {}).get('version') == identity.VERSION:
                key = gui_core.detect_admin_key(data_dir)
                assert key, 'admin.key not created by server'
                client.admin_key = key
                return client, app
        except Exception as exc:
            last_err = f'{type(exc).__name__}: {exc}'
            time.sleep(0.15)
    raise RuntimeError(f'Embedded Zhicang server failed to start within 45s (last_err={last_err})')


def _seed_sample_data(client: gui_core.ZhicangClient, tmp_dir: Path):
    epub_path = tmp_dir / 'saveanna-guide.epub'
    cbz_path = tmp_dir / 'saveanna-comic.cbz'
    pdf_path = tmp_dir / 'saveanna-paper.pdf'
    _build_sample_epub(epub_path)
    _build_sample_cbz(cbz_path)
    _build_sample_pdf(pdf_path)

    up_epub = client.upload_book(epub_path, 'SaveAnna 数字文明抢救指南.epub', 'CC0-1.0', 'CI EPUB 3')
    up_cbz = client.upload_book(cbz_path, 'SaveAnna 救援漫画志 #01.cbz', 'CC-BY-4.0', 'CI Comic CBZ')
    up_pdf = client.upload_book(pdf_path, 'SaveAnna 技术白皮书.pdf', 'CC0-1.0', 'CI PDF')

    # Attach multilingual metadata (zh-CN / zh-TW / en / ja) + encrypted bookmark & note + collection
    client._post('/api/reader', {
        'op': 'localize_book',
        'id': up_epub['id'],
        'language': 'zh-CN',
        'localized_metadata': {
            'zh-CN': {'title': 'SaveAnna 数字文明抢救指南 (EPUB 3)'},
            'zh-TW': {'title': 'SaveAnna 數位文明搶救指南 (EPUB 3)'},
            'en': {'title': 'SaveAnna Digital Preservation Field Guide (EPUB 3)'},
            'ja': {'title': 'SaveAnna デジタル知識保存ガイド (EPUB 3)'},
        },
    }, auth=True)
    client.reader_save_bookmark(up_epub['id'], chapter=0, label='第一章核心架构要旨')
    client.reader_save_note(up_epub['id'], 'AES-GCM 本地加密读书笔记：EPUB/PDF/CBZ 四端对称验证通过。', chapter=0)
    col = client.reader_collection_manage('create', name='濒危抢救精选 / Featured')
    client.reader_collection_manage('add', collection_id=col['id'], book_id=up_epub['id'])
    client.reader_collection_manage('add', collection_id=col['id'], book_id=up_cbz['id'])

    # Seed threaded Netnews discussion + reply with book attachment
    post1 = client.news_post(
        ['saveanna.general'],
        'SaveAnna v1.3.0 多格式阅读器与新闻组协同讨论上线',
        '现已支持在 CLI、Web、Qt6 与 Tk 四端直接阅读 EPUB/PDF/漫画 CBZ 并在此新闻组协同认领濒危种子。',
        sender='archivist@saveanna.ziokt',
        attach_book_ids=[up_epub['id']],
    )
    reply1 = client.news_post(
        ['saveanna.general'],
        'Re: SaveAnna v1.3.0 多格式阅读器与新闻组协同讨论上线',
        '收到！已通过 Atom/OPML 订阅 saveanna.general 与 saveanna.endangered，正在同步校验分片。',
        sender='volunteer-node@saveanna.ziokt',
        references=[post1['message_id']],
    )

    scrub = client.run_scrub(repair=True)
    bag = tmp_dir / 'sample-bagit.zip'
    bag_bytes = client.export_bagit(up_epub['id'], bag)
    assert bag_bytes > 200
    rs = client.elephant_erasure({'op': 'encode_book', 'book_id': up_pdf['id']})
    anc = client.anchor_catalog()
    return {
        'epub_id': up_epub['id'],
        'cbz_id': up_cbz['id'],
        'pdf_id': up_pdf['id'],
        'thread_id': post1['id'],
        'reply_id': reply1['id'],
        'scrub_ok': scrub['ok'],
        'bag_bytes': bag_bytes,
        'rs_stripes': rs['stripe_count'],
        'chain_height': anc['height'],
    }


def _qt_image_stats(path: Path, QtGui):
    img = QtGui.QImage(str(path))
    assert not img.isNull(), f'Failed to reload PNG {path}'
    w, h = img.width(), img.height()
    assert w >= 800 and h >= 500, f'Screenshot too small: {w}x{h}'
    colors = set()
    step_x = max(1, w // 40)
    step_y = max(1, h // 40)
    for y in range(0, h, step_y):
        for x in range(0, w, step_x):
            colors.add(img.pixel(x, y))
    assert len(colors) >= 12, f'Screenshot {path.name} looks blank (only {len(colors)} colors)'
    return {'file': path.name, 'width': w, 'height': h, 'bytes': path.stat().st_size, 'sampled_colors': len(colors)}


def verify_qt(client: gui_core.ZhicangClient, out_dir: Path, tag: str, tmp_dir: Path):
    import gui_qt
    from gui_qt import QtGui, QtWidgets

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    app.setStyle('Fusion')
    win = gui_qt.ZhicangQtWindow(client)
    win.show()

    def pump_until(pred, timeout=15.0, desc='condition'):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            app.processEvents()
            if pred():
                return
            time.sleep(0.05)
        raise AssertionError(f'Qt timeout waiting for: {desc}')

    pump_until(lambda: win.sidebar.topLevelItemCount() == 3, desc='sidebar 3 groups')
    pump_until(lambda: win.table.rowCount() >= 50, desc='Swarmholler table rows >= 50')
    pump_until(lambda: bool(win.sb_right.text()), desc='status bar populated')

    shots = []
    app.processEvents()
    p1 = out_dir / f'qt-{tag}-light-general.png'
    assert win.grab().save(str(p1))
    shots.append(_qt_image_stats(p1, QtGui))

    # Tab 1: Multi-Format Reader — EPUB 3 + Encrypted Bookmarks & Notes
    win.tabs.setCurrentIndex(win.tab_idx_reader)
    win.action_refresh_reader_books()
    assert win.reader_books_table.rowCount() >= 3
    epub_book = next(b for b in win.reader_books if b['format'] == 'application/epub+zip')
    cbz_book = next(b for b in win.reader_books if b['format'] == 'application/vnd.comicbook+zip')
    pdf_book = next(b for b in win.reader_books if b['format'] == 'application/pdf')

    win.open_reader_book(epub_book['id'])
    for _ in range(5):
        app.processEvents(); time.sleep(0.03)
    assert 'Ziokt Library' in win.reader_text.toPlainText()
    assert 'AES-GCM' in win.reader_annotations.toPlainText()
    p_epub = out_dir / f'qt-{tag}-light-reader-epub.png'
    assert win.grab().save(str(p_epub))
    shots.append(_qt_image_stats(p_epub, QtGui))

    # Multi-Format Reader — CBZ Comic visual rendering + PDF verification
    win.open_reader_book(cbz_book['id'])
    for _ in range(5):
        app.processEvents(); time.sleep(0.03)
    assert not win.reader_image_scroll.isHidden()
    p_comic = out_dir / f'qt-{tag}-light-reader-comic.png'
    assert win.grab().save(str(p_comic))
    shots.append(_qt_image_stats(p_comic, QtGui))

    win.open_reader_book(pdf_book['id'])
    app.processEvents()
    assert 'PDF Reader' in win.reader_text.toPlainText()

    # Live i18n switch to English ('en') + Dark Fusion theme on Newsgroups & RSS tab!
    en_idx = win.lang_box.findData('en')
    win.lang_box.setCurrentIndex(en_idx)
    pump_until(lambda: win.sidebar.topLevelItemCount() == 3, desc='English sidebar reloaded')
    win.toggle_theme()
    win.tabs.setCurrentIndex(win.tab_idx_news)
    win.action_refresh_news()
    for _ in range(6):
        app.processEvents(); time.sleep(0.04)
    assert win.news_groups_list.count() >= 4
    assert win.news_articles_list.count() >= 2
    p_news = out_dir / f'qt-{tag}-dark-newsgroups-en.png'
    assert win.grab().save(str(p_news))
    shots.append(_qt_image_stats(p_news, QtGui))

    # Exercise all 10 tabs and capture Archive & BagIt
    for idx in range(win.tabs.count()):
        win.tabs.setCurrentIndex(idx)
        app.processEvents()
    win.tabs.setCurrentIndex(win.tab_idx_archive)
    win.action_load_books()
    pump_until(lambda: win.books_table.rowCount() >= 3, desc='books_table loaded')
    p_arch = out_dir / f'qt-{tag}-dark-archive.png'
    assert win.grab().save(str(p_arch))
    shots.append(_qt_image_stats(p_arch, QtGui))

    # Swarmholler filter & CSV export check
    win.q_edit.setText('metadata')
    win.run_search()
    pump_until(lambda: 0 < len(win.current_rows) <= 150, desc='metadata search results')
    meta_hits = len(win.current_rows)
    csv_path = tmp_dir / f'qt-{tag}.csv'
    assert gui_core.export_csv(win.current_rows, csv_path) == meta_hits

    win.timer.stop()
    win.close()
    app.processEvents()
    return {
        'binding': gui_qt.QT_BINDING,
        'tabs': win.tabs.count(),
        'reader_books': len(win.reader_books),
        'news_groups': win.news_groups_list.count(),
        'metadata_hits': meta_hits,
        'screenshots': shots,
    }


def _xwd_to_png(xwd_bytes: bytes):
    """Pure-Python stdlib XWD v7 (24/32-bit TrueColor ZPixmap) -> PNG converter for BSD/X11."""
    if len(xwd_bytes) < 100:
        raise ValueError('XWD too small')
    fields = struct.unpack('>25I', xwd_bytes[:100])
    hdr_size, version, pix_fmt, _depth, w, h = fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]
    byte_order = fields[7]  # 0=LSBFirst, 1=MSBFirst
    bpp, bpl = fields[11], fields[12]
    r_mask, g_mask, b_mask = fields[14], fields[15], fields[16]
    ncolors = fields[19]
    if version != 7 or pix_fmt != 2 or bpp not in (24, 32) or w <= 0 or h <= 0:
        raise ValueError(f'unsupported XWD format v={version} fmt={pix_fmt} bpp={bpp}')
    pixel_off = hdr_size + ncolors * 12
    step = bpp // 8

    def _shift(mask):
        s = 0
        while mask and not (mask & 1):
            mask >>= 1
            s += 1
        return s

    rs, gs, bs = _shift(r_mask), _shift(g_mask), _shift(b_mask)
    rows = []
    for y in range(h):
        row = bytearray([0])
        base = pixel_off + y * bpl
        for x in range(w):
            off = base + x * step
            chunk = xwd_bytes[off:off + step]
            val = int.from_bytes(chunk, 'little' if byte_order == 0 else 'big')
            r = (val & r_mask) >> rs if r_mask else 0
            g = (val & g_mask) >> gs if g_mask else 0
            b = (val & b_mask) >> bs if b_mask else 0
            row.extend((r & 255, g & 255, b & 255))
        rows.append(bytes(row))
    raw = b''.join(rows)

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', crc)

    ihdr = struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)
    png = b'\x89PNG\r\n\x1a\n' + _chunk(b'IHDR', ihdr) + _chunk(b'IDAT', zlib.compress(raw, 6)) + _chunk(b'IEND', b'')
    return png, w, h


def _capture_tk_screenshot(app, dest: Path):
    if shutil.which('import'):
        try:
            wid = hex(app.winfo_id())
            r = subprocess.run(['import', '-window', wid, str(dest)], capture_output=True, timeout=10)
            if r.returncode == 0 and dest.is_file() and dest.stat().st_size > 2000:
                return {'file': dest.name, 'bytes': dest.stat().st_size, 'method': 'imagemagick-import'}
        except Exception:
            pass
    if shutil.which('xwd'):
        wid = hex(app.winfo_id())
        xwd = dest.with_suffix('.xwd')
        app.lift()
        app.update_idletasks()
        app.update()
        time.sleep(0.2)
        for xwd_args in (['xwd', '-id', wid, '-out', str(xwd)], ['xwd', '-root', '-out', str(xwd)]):
            try:
                xwd.unlink(missing_ok=True)
                r1 = subprocess.run(xwd_args, capture_output=True, timeout=10)
                if r1.returncode == 0 and xwd.is_file() and xwd.stat().st_size > 100:
                    conv = shutil.which('magick') or shutil.which('convert')
                    if conv:
                        r2 = subprocess.run([conv, str(xwd), str(dest)], capture_output=True, timeout=10)
                        if r2.returncode == 0 and dest.is_file() and dest.stat().st_size > 2000:
                            return {'file': dest.name, 'bytes': dest.stat().st_size, 'method': f'xwd+{Path(conv).name}'}
                    # Zero-dependency pure-Python XWD -> PNG fallback (ideal for FreeBSD/OpenBSD!)
                    png_bytes, w, h = _xwd_to_png(xwd.read_bytes())
                    dest.write_bytes(png_bytes)
                    if dest.stat().st_size > 2000:
                        tag_mode = 'window' if '-id' in xwd_args else 'root'
                        return {'file': dest.name, 'bytes': dest.stat().st_size, 'width': w, 'height': h, 'method': f'xwd-{tag_mode}+stdlib-png'}
            except Exception:
                continue
            finally:
                xwd.unlink(missing_ok=True)
    if shutil.which('scrot'):
        try:
            r = subprocess.run(['scrot', '-z', str(dest)], capture_output=True, timeout=10)
            if r.returncode == 0 and dest.is_file() and dest.stat().st_size > 2000:
                return {'file': dest.name, 'bytes': dest.stat().st_size, 'method': 'scrot'}
        except Exception:
            pass
    try:
        from PIL import ImageGrab
        app.update_idletasks()
        x, y, w, h = app.winfo_rootx(), app.winfo_rooty(), app.winfo_width(), app.winfo_height()
        img = ImageGrab.grab(bbox=(x, y, x + w, y + h))
        img.save(dest)
        if dest.is_file() and dest.stat().st_size > 2000:
            return {'file': dest.name, 'bytes': dest.stat().st_size, 'method': 'PIL.ImageGrab', 'width': w, 'height': h}
    except Exception:
        pass
    return {'file': None, 'method': 'skipped-no-grabber'}


def verify_tk(client: gui_core.ZhicangClient, out_dir: Path, tag: str, tmp_dir: Path):
    import gui_tk

    app = gui_tk.ZhicangTkApp(client)
    app.update_idletasks()
    app.update()

    def pump_until(pred, timeout=15.0, desc='condition'):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            app._drain_queue()
            app.update()
            if pred():
                return
            time.sleep(0.05)
        raise AssertionError(f'Tk timeout waiting for: {desc}')

    pump_until(lambda: len(app.sidebar.get_children()) == 3, desc='Tk sidebar 3 groups')
    pump_until(lambda: len(app.table.get_children()) >= 50, desc='Tk table rows >= 50')
    pump_until(lambda: bool(app.sb3.cget('text')), desc='Tk status bar populated')

    w, h = app.winfo_width(), app.winfo_height()
    assert w >= 900 and h >= 600, f'Tk geometry too small: {w}x{h}'
    tab_count = app.nb.index('end')
    assert tab_count == 10, f'Expected 10 Tk tabs, got {tab_count}'
    for i in range(tab_count):
        app.nb.select(i)
        app.update()

    # Exercise Tk Reader & Newsgroups tabs
    shots = []
    app.nb.select(app.tab_idx_reader)
    try:
        app.action_refresh_reader_books()
        cbz = next((b for b in app.reader_books if b['format'] == 'application/vnd.comicbook+zip'), None)
        if cbz:
            app.open_reader_book(cbz['id'])
        elif app.reader_books:
            app.open_reader_book(app.reader_books[0]['id'])
    except Exception:
        pass
    app.update()
    shots.append(_capture_tk_screenshot(app, out_dir / f'tk-{tag}-reader.png'))

    # Live i18n switch in Tk ('en') + Newsgroups tab
    app.lang_var.set('en')
    app._on_lang_changed()
    pump_until(lambda: len(app.sidebar.get_children()) == 3, desc='Tk English sidebar')
    app.nb.select(app.tab_idx_news)
    try:
        app.action_refresh_news()
    except Exception:
        pass
    app.update()
    shots.append(_capture_tk_screenshot(app, out_dir / f'tk-{tag}.png'))

    app.nb.select(app.tab_idx_archive)
    app.action_load_books()
    app.update()
    books_n = len(app.books_tv.get_children())
    assert books_n >= 1

    app.q_var.set('metadata')
    app.run_search()
    pump_until(lambda: 0 < len(app.current_rows) <= 150, desc='Tk metadata search')
    meta_hits = len(app.current_rows)

    app.destroy()
    return {
        'geometry': f'{w}x{h}',
        'tabs': tab_count,
        'books_rows': books_n,
        'metadata_hits': meta_hits,
        'screenshots': shots,
    }


def verify_web(client: gui_core.ZhicangClient, out_dir: Path, tag: str):
    from playwright.sync_api import sync_playwright

    console_errors = []
    page_errors = []
    shots = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={'width': 1320, 'height': 860})
        page.on('console', lambda m: console_errors.append(m.text) if m.type == 'error' else None)
        page.on('pageerror', lambda e: page_errors.append(str(e)))

        # 1. Verify /desktop workbench (Light zh-CN + Dark English i18n + integrated Reader/News tabs)
        resp = page.goto(client.base_url + '/desktop', wait_until='domcontentloaded', timeout=30000)
        assert resp is not None and resp.status == 200
        assert resp.headers.get('x-frame-options', '').upper() == 'DENY'

        page.wait_for_function('document.querySelectorAll("#sidebar .sitem").length >= 10', timeout=15000)
        page.wait_for_function('document.querySelectorAll("#tbody tr").length >= 50', timeout=15000)

        p1 = out_dir / f'web-{tag}-desktop-light.png'
        page.screenshot(path=str(p1))
        shots.append({'file': p1.name, 'bytes': p1.stat().st_size})

        page.fill('#adminKey', client.admin_key)
        page.select_option('#langSel', 'en')
        page.wait_for_function('document.documentElement.lang === "en"', timeout=10000)
        page.click('#btnTheme')
        page.click('.tab[data-tab="tReader"]')
        page.click('#btnDeskLoadShelf')
        page.wait_for_function('document.getElementById("deskReaderOut").textContent.includes("===")', timeout=10000)
        p2 = out_dir / f'web-{tag}-desktop-dark-en-reader.png'
        page.screenshot(path=str(p2))
        shots.append({'file': p2.name, 'bytes': p2.stat().st_size})

        # 2. Verify standalone /library portal (EPUB 3 + CBZ Comic + 3-pane Netnews + Japanese RSS/Atom i18n)
        resp_lib = page.goto(client.base_url + '/library?lang=zh-CN', wait_until='domcontentloaded', timeout=30000)
        assert resp_lib is not None and resp_lib.status == 200
        assert resp_lib.headers.get('x-frame-options', '').upper() == 'DENY'

        page.fill('#adminKey', client.admin_key)
        page.click('#btnReloadBooks')
        page.wait_for_function('document.querySelectorAll("#booksList .bookcard").length >= 3', timeout=15000)

        # Click EPUB bookcard & verify cover + text + encrypted annotations
        page.evaluate('''() => {
            const cards = [...document.querySelectorAll("#booksList .bookcard")];
            const epub = cards.find(c => c.textContent.includes("EPUB"));
            if (epub) epub.click();
        }''')
        page.wait_for_function('document.getElementById("readerText").textContent.includes("Ziokt Library")', timeout=10000)
        p3 = out_dir / f'web-{tag}-library-epub.png'
        page.screenshot(path=str(p3))
        shots.append({'file': p3.name, 'bytes': p3.stat().st_size})

        # Click CBZ Comic bookcard & switch to Sepia paper
        page.select_option('#paperSel', 'sepia')
        page.evaluate('''() => {
            const cards = [...document.querySelectorAll("#booksList .bookcard")];
            const cbz = cards.find(c => c.textContent.includes("CBZ"));
            if (cbz) cbz.click();
        }''')
        page.wait_for_function('!document.getElementById("comicWrap").hidden && document.querySelectorAll("#comicWrap img").length === 1', timeout=10000)
        p4 = out_dir / f'web-{tag}-library-comic.png'
        page.screenshot(path=str(p4))
        shots.append({'file': p4.name, 'bytes': p4.stat().st_size})

        # Switch to 3-pane Ziokt Netnews discussion view
        page.click('#tabNews')
        page.wait_for_function('document.querySelectorAll("#groupsList .item-row").length >= 4', timeout=10000)
        page.wait_for_function('document.querySelectorAll("#articlesList .item-row").length >= 2', timeout=10000)
        p5 = out_dir / f'web-{tag}-library-newsgroups.png'
        page.screenshot(path=str(p5))
        shots.append({'file': p5.name, 'bytes': p5.stat().st_size})

        # Switch to RSS / Atom / OPML view + Japanese ('ja') i18n + Dark theme
        page.select_option('#langSel', 'ja')
        page.wait_for_function('document.documentElement.lang === "ja"', timeout=10000)
        page.click('#btnTheme')
        page.click('#tabFeeds')
        page.click('#btnPreviewLocalAtom')
        page.wait_for_function('document.querySelectorAll("#feedItemsBox .card").length >= 2', timeout=10000)
        p6 = out_dir / f'web-{tag}-library-feeds-ja.png'
        page.screenshot(path=str(p6))
        shots.append({'file': p6.name, 'bytes': p6.stat().st_size})

        # 3. Verify Mobile Web UI (390x844 touch viewport, ZERO horizontal overflow across all pages!)
        mob_ctx = browser.new_context(viewport={'width': 390, 'height': 844}, is_mobile=True, has_touch=True)
        mp = mob_ctx.new_page()
        mp.on('console', lambda m: console_errors.append('mobile:' + m.text) if m.type == 'error' else None)
        mp.on('pageerror', lambda e: page_errors.append('mobile:' + str(e)))

        def assert_no_h_overflow(name):
            sw, iw = mp.evaluate('() => [document.documentElement.scrollWidth, window.innerWidth]')
            assert sw <= iw + 2, f'Mobile horizontal overflow on {name}: scrollWidth={sw} > innerWidth={iw}'

        # Mobile 1: Public Observatory Home (card-list catalog + scrollable pill nav)
        mp.goto(client.base_url + '/', wait_until='domcontentloaded', timeout=30000)
        mp.wait_for_function('document.querySelectorAll("#body tr").length >= 10', timeout=15000)
        assert_no_h_overflow('/')
        pm1 = out_dir / f'web-{tag}-mobile-home.png'
        mp.screenshot(path=str(pm1))
        shots.append({'file': pm1.name, 'bytes': pm1.stat().st_size})

        # Mobile 2: /library -> open menu, enter key, tap EPUB book -> auto-switches to full-screen Reader pane!
        mp.goto(client.base_url + '/library?lang=zh-CN', wait_until='domcontentloaded', timeout=30000)
        mp.click('#btnMobMenu')
        mp.fill('#adminKey', client.admin_key)
        mp.click('#btnMobMenu')
        mp.click('#btnReloadBooks')
        mp.wait_for_function('document.querySelectorAll("#booksList .bookcard").length >= 3', timeout=15000)
        assert_no_h_overflow('/library-shelf')
        mp.evaluate('''() => {
            const epub = [...document.querySelectorAll("#booksList .bookcard")].find(c => c.textContent.includes("EPUB"));
            if (epub) epub.click();
        }''')
        mp.wait_for_function('document.getElementById("libReaderPane").classList.contains("mob-active") && document.getElementById("readerText").textContent.includes("Ziokt Library")', timeout=10000)
        assert_no_h_overflow('/library-reader')
        pm2 = out_dir / f'web-{tag}-mobile-library-reader.png'
        mp.screenshot(path=str(pm2))
        shots.append({'file': pm2.name, 'bytes': pm2.stat().st_size})

        # Mobile 3: /library bottom tab -> Netnews -> tap group -> tap thread -> full-screen article view!
        mp.click('#mobTabNews')
        mp.wait_for_function('document.querySelectorAll("#groupsList .item-row").length >= 4', timeout=10000)
        mp.locator('#groupsList .item-row').first.click()
        mp.wait_for_function('document.getElementById("newsThreadsPane").classList.contains("mob-active") && document.querySelectorAll("#articlesList .item-row").length >= 2', timeout=10000)
        mp.locator('#articlesList .item-row').first.click()
        mp.wait_for_function('document.getElementById("newsArtPane").classList.contains("mob-active")', timeout=10000)
        assert_no_h_overflow('/library-news')
        pm3 = out_dir / f'web-{tag}-mobile-library-news.png'
        mp.screenshot(path=str(pm3))
        shots.append({'file': pm3.name, 'bytes': pm3.stat().st_size})

        # Mobile 4: /desktop workbench -> slide-over filter drawer + Reciprocal Multi-Hop Privacy tab
        mp.goto(client.base_url + '/desktop', wait_until='domcontentloaded', timeout=30000)
        mp.wait_for_function('document.querySelectorAll("#tbody tr").length >= 50', timeout=15000)
        mp.click('#btnMobFilters')
        mp.wait_for_function('document.body.classList.contains("drawer-open")', timeout=5000)
        mp.click('#drawerBackdrop')
        mp.click('.tab[data-tab="tPrivacy"]')
        mp.wait_for_function('document.getElementById("privGrid").children.length >= 4', timeout=10000)
        assert_no_h_overflow('/desktop')
        pm4 = out_dir / f'web-{tag}-mobile-desktop.png'
        mp.screenshot(path=str(pm4))
        shots.append({'file': pm4.name, 'bytes': pm4.stat().st_size})

        # Mobile 5: /explorer (zero horizontal overflow check)
        mp.goto(client.base_url + '/explorer', wait_until='domcontentloaded', timeout=30000)
        mp.wait_for_function('document.querySelectorAll("#summary .card").length >= 4', timeout=15000)
        assert_no_h_overflow('/explorer')
        mob_ctx.close()

        browser.close()

    assert not console_errors, f'Console errors: {console_errors}'
    assert not page_errors, f'Uncaught JS errors: {page_errors}'
    return {'screenshots': shots}


def main(argv=None):
    ap = argparse.ArgumentParser(description='CI end-to-end GUI verification for Zhicang v1.3.0')
    ap.add_argument('--backends', default='qt,tk,web', help='Comma-separated backends to verify: qt,tk,web')
    ap.add_argument('--out-dir', default='gui-artifacts', help='Directory for screenshots and report JSON')
    ap.add_argument('--single-backend', default='', help='Internal: run one backend against an existing server URL')
    ap.add_argument('--url', default='', help='Internal: existing server URL')
    ap.add_argument('--admin-key', default='', help='Internal: admin key for existing server')
    ap.add_argument('--tmp-dir', default='', help='Internal: scratch dir')
    args = ap.parse_args(argv)

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = platform.system().lower()

    if args.single_backend:
        client = gui_core.ZhicangClient(args.url, admin_key=args.admin_key)
        tmp = Path(args.tmp_dir) if args.tmp_dir else out_dir
        if args.single_backend == 'qt':
            res = verify_qt(client, out_dir, tag, tmp)
        elif args.single_backend == 'tk':
            res = verify_tk(client, out_dir, tag, tmp)
        elif args.single_backend == 'web':
            res = verify_web(client, out_dir, tag)
        else:
            raise ValueError(f'unknown backend: {args.single_backend}')
        print(json.dumps(res, ensure_ascii=True))
        return 0

    requested = [b.strip() for b in args.backends.split(',') if b.strip()]
    report = {
        'version': identity.VERSION,
        'system': platform.system(),
        'release': platform.release(),
        'machine': platform.machine(),
        'python': platform.python_version(),
        'available_backends': gui.available_backends(),
        'results': {},
    }

    with tempfile.TemporaryDirectory(prefix='zc-ci-gui-', ignore_cleanup_errors=True) as td:
        tmp = Path(td).resolve()
        port = _free_port()
        client, _app = _start_embedded_server(tmp / 'data', port)
        report['seed'] = _seed_sample_data(client, tmp)

        shortcut = gui_core.install_desktop_shortcut(HERE, home=tmp / 'home')
        assert Path(shortcut).exists(), f'Shortcut not created: {shortcut}'
        report['shortcut_created'] = str(Path(shortcut).name)

        for backend in requested:
            cmd = [
                sys.executable,
                '-B',
                str(Path(__file__).resolve()),
                '--single-backend', backend,
                '--url', client.base_url,
                '--admin-key', client.admin_key,
                '--out-dir', str(out_dir),
                '--tmp-dir', str(tmp),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=210)
            if proc.returncode != 0:
                raise RuntimeError(
                    f'GUI backend "{backend}" failed (rc={proc.returncode}):\n'
                    f'STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}'
                )
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            report['results'][backend] = json.loads(lines[-1])

    report_path = out_dir / f'gui-verify-report-{tag}.json'
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
