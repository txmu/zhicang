"""Comprehensive unit & integration tests for Zhicang v1.3.0:
- Ziokt Library Multi-Format Reader (EPUB 3 + Cover, Multi-page PDF + UTF-16BE, CBZ Comic + Bomb guard, MD, HTML, TXT, ZIP+Text)
- AEAD-Encrypted PersonalLibrary Bookmarks, Reading Notes, Progress & Collections + BCP-47 Multilingual Bibliography
- Ziokt Netnews Discussion Spaces + Threaded Replies + Loopback RFC 3977 NNTP Server
- Native RSS 2.0 / Atom 1.0 / JSON Feed 1.1 / OPML 2.0 & Fail-Closed Anonymous External Feed Reader
- 4-Locale Internationalization (zh-CN, zh-TW, en, ja) & Full CLI (cli.py) End-to-End Verification
"""
import contextlib
import io
import json
import os
import shutil
import socket
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

import ci_verify_gui
import cli
import i18n
import identity
import library
import mcp
import migrator
import platform_compat
import privacy
import reader_hub


class ZhicangV13Tests(unittest.TestCase):
    def _new_lib(self, td: Path):
        return library.Library(td)

    def _close_lib(self, lib):
        lib.close()
        with contextlib.suppress(Exception):
            lib.files.close()

    def test_01_i18n_catalog_completeness_and_persistence(self):
        base_keys = set(i18n.MESSAGES['zh-CN'])
        self.assertGreaterEqual(len(base_keys), 75)
        for loc in i18n.SUPPORTED_LOCALES:
            self.assertEqual(set(i18n.MESSAGES[loc]), base_keys, f'locale {loc} key mismatch')
        self.assertEqual(i18n.normalize_locale('zh_TW.UTF-8'), 'zh-TW')
        self.assertEqual(i18n.normalize_locale('zh-HK'), 'zh-TW')
        self.assertEqual(i18n.normalize_locale('en-US,en;q=0.9'), 'en')
        self.assertEqual(i18n.normalize_locale('ja_JP'), 'ja')
        self.assertEqual(i18n.t('danger.0', 'en'), 'Dead (0)')
        self.assertEqual(i18n.t('danger.0', 'ja'), 'シードなし')
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            i18n.save_locale(td, 'zh-TW')
            b = i18n.bundle(td)
            self.assertEqual(b['current'], 'zh-TW')
            self.assertEqual(b['messages']['nav.library'], '圖書館 & 新聞群組')

            # External community language packs (brand-new language + RTL support + partial fallback + template)
            tpl = i18n.export_template('en', data_dir=td)
            self.assertEqual(tpl['schema'], 'zhicang.locale-pack.v1')
            self.assertIn('nav.library', tpl['messages'])

            fr_res = i18n.install_pack(td, {
                'locale': 'fr',
                'name': 'Français',
                'dir': 'ltr',
                'fallback': 'en',
                'author': 'Community',
                'messages': {'nav.library': 'Bibliothèque & Forums', 'danger.0': 'Sans seeder'},
            })
            self.assertEqual(fr_res['locale'], 'fr')
            self.assertEqual(i18n.t('nav.library', 'fr', data_dir=td), 'Bibliothèque & Forums')
            # Untranslated key cleanly falls back to 'en'
            self.assertEqual(i18n.t('btn.refresh', 'fr', data_dir=td), 'Refresh')

            ar_res = i18n.install_pack(td, {
                'locale': 'ar',
                'name': 'العربية',
                'dir': 'rtl',
                'fallback': 'en',
                'messages': {'nav.library': 'المكتبة والمنتديات'},
            })
            self.assertEqual(ar_res['dir'], 'rtl')
            ar_bundle = i18n.bundle(td, locale='ar')
            self.assertEqual(ar_bundle['dir'], 'rtl')
            self.assertIn('fr', ar_bundle['supported'])
            self.assertIn('ar', ar_bundle['supported'])
            self.assertEqual(ar_bundle['external'], ['ar', 'fr'])

            # Reject invalid/unsafe pack
            with self.assertRaises(ValueError):
                i18n.validate_pack({'locale': '../evil', 'messages': {'a': 'b'}})
            i18n.remove_pack(td, 'fr')
            self.assertNotIn('fr', i18n.bundle(td)['external'])

    def test_01b_smashed_legacy_8mb_limits(self):
        from ziokt import app_center, artifacts, library_formats, safefs
        self.assertGreaterEqual(app_center.MAX_ARTIFACT, 256 * 1024 * 1024)
        self.assertGreaterEqual(artifacts.MAX_ARTIFACT, 256 * 1024 * 1024)
        self.assertGreaterEqual(library_formats.MAX_SOURCE, 128 * 1024 * 1024)
        self.assertGreaterEqual(safefs.MAX_FILE, 64 * 1024 * 1024)
        self.assertGreaterEqual(reader_hub.MAX_BOOK_READ_BYTES, 256 * 1024 * 1024)

    def test_02_xxe_and_zip_traversal_hardening(self):
        xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss><channel><title>&xxe;</title></channel></rss>'
        with self.assertRaises(ValueError):
            migrator.parse_opds_feed(xxe)
        with self.assertRaises(ValueError):
            reader_hub.parse_external_feed(xxe, 'https://example.org/feed.xml')

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('../evil.png', ci_verify_gui._make_solid_or_gradient_png(32, 32))
        with self.assertRaises(ValueError):
            reader_hub._open_comic_archive(buf.getvalue())

    def test_03_multiformat_reader_epub_pdf_cbz_md_html_ziptext(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            lib = self._new_lib(root)
            try:
                # 1. EPUB 3 with cover & 2 chapters
                epub_p = root / 'book.epub'
                ci_verify_gui._build_sample_epub(epub_p)
                with epub_p.open('rb') as f:
                    r_epub = lib.ingest({'title': 'Test Guide.epub', 'license': 'CC0', 'source': 'Unit', 'authorized': True}, f, epub_p.stat().st_size)
                self.assertEqual(r_epub['format'], 'application/epub+zip')
                m_epub = reader_hub.read_manifest(lib, r_epub['id'])
                self.assertEqual(m_epub['chapter_count'], 2)
                c_epub = reader_hub.read_chapter(lib, r_epub['id'], chapter=0)
                self.assertIn('Ziokt Library', c_epub['text'])
                self.assertFalse(c_epub['scripts_executed'])
                cov_epub = reader_hub.read_cover(lib, r_epub['id'])
                self.assertEqual(cov_epub['state'], 'available')
                self.assertEqual(cov_epub['mime'], 'image/png')

                # 2. Multi-page PDF with ASCII TJ + UTF-16BE <FEFF4F60597D> ("你好")
                s1 = zlib.compress(b'BT /F1 12 Tf 40 700 Td (Page One SaveAnna PDF) Tj 0 -20 Td <FEFF4F60597D> Tj ET')
                s2 = zlib.compress(b'BT /F1 12 Tf 40 700 Td [(Page) -200 (Two) -200 (Archive)] TJ ET')
                pdf_bytes = (
                    b'%PDF-1.4\n'
                    b'1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n'
                    b'2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n'
                    b'3 0 obj << /Type /Page /Parent 2 0 R /Contents 5 0 R >> endobj\n'
                    b'4 0 obj << /Type /Page /Parent 2 0 R /Contents 6 0 R >> endobj\n'
                    + f'5 0 obj << /Length {len(s1)} /Filter /FlateDecode >>\nstream\n'.encode() + s1 + b'\nendstream\nendobj\n'
                    + f'6 0 obj << /Length {len(s2)} /Filter /FlateDecode >>\nstream\n'.encode() + s2 + b'\nendstream\nendobj\n'
                    + b'%%EOF\n'
                )
                # Direct test of pure-Python stdlib PDF parser
                stdlib_pages = reader_hub._parse_pdf_stdlib(pdf_bytes)
                self.assertEqual(len(stdlib_pages), 2)
                self.assertIn('Page One SaveAnna PDF', stdlib_pages[0])
                self.assertIn('你好', stdlib_pages[0])
                self.assertIn('Page Two Archive', stdlib_pages[1])

                r_pdf = lib.ingest({'title': 'TwoPage.pdf', 'license': 'CC0', 'source': 'Unit', 'authorized': True}, io.BytesIO(pdf_bytes), len(pdf_bytes))
                m_pdf = reader_hub.read_manifest(lib, r_pdf['id'])
                self.assertEqual(m_pdf['chapter_count'], 2)
                c_pdf = reader_hub.read_chapter(lib, r_pdf['id'], chapter=1)
                self.assertIn('Two', c_pdf['text'])

                # 3. CBZ Comic with 2 PNG pages & ComicInfo.xml
                cbz_p = root / 'comic.cbz'
                ci_verify_gui._build_sample_cbz(cbz_p)
                with cbz_p.open('rb') as f:
                    r_cbz = lib.ingest({'title': 'Chronicle.cbz', 'license': 'CC-BY', 'source': 'Unit', 'authorized': True}, f, cbz_p.stat().st_size)
                m_cbz = reader_hub.read_manifest(lib, r_cbz['id'])
                self.assertEqual(m_cbz['kind'], 'comic')
                self.assertEqual(m_cbz['chapter_count'], 2)
                self.assertEqual(m_cbz['comic_info'].get('series'), 'Zhicang Comics')
                c_cbz = reader_hub.read_chapter(lib, r_cbz['id'], chapter=1)
                self.assertEqual(c_cbz['mime'], 'image/png')
                self.assertEqual((c_cbz['width'], c_cbz['height']), (380, 480))
                self.assertTrue(len(c_cbz['image_base64']) > 200)

                # 4. HTML (inert script stripping), Markdown, and ZIP+Text
                html_raw = b'<html><body><h1>Safe Title</h1><script>alert("xss")</script><p>Clean body.</p></body></html>'
                r_html = lib.ingest({'title': 'page.html', 'license': 'CC0', 'source': 'Unit', 'authorized': True}, io.BytesIO(html_raw), len(html_raw))
                c_html = reader_hub.read_chapter(lib, r_html['id'], 0)
                self.assertIn('Clean body.', c_html['text'])
                self.assertNotIn('alert', c_html['text'])

                zbuf = io.BytesIO()
                with zipfile.ZipFile(zbuf, 'w') as z:
                    z.writestr('01-intro.md', '# Intro\nHello Zhicang ZIP+Text')
                    z.writestr('02-end.txt', 'Chapter Two Text')
                zbytes = zbuf.getvalue()
                r_zt = lib.ingest({'title': 'bundle.zip', 'license': 'CC0', 'source': 'Unit', 'authorized': True}, io.BytesIO(zbytes), len(zbytes))
                m_zt = reader_hub.read_manifest(lib, r_zt['id'])
                self.assertEqual(m_zt['format'], 'application/zip+text')
                self.assertEqual(m_zt['chapter_count'], 2)
            finally:
                self._close_lib(lib)

    def test_04_encrypted_personal_library_and_multilingual_bibliography(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            lib = self._new_lib(root)
            try:
                books = reader_hub.list_books(lib)['books']
                bid = books[0]['id']
                secret_note = 'PRIVATE_CIPHERTEXT_CHECK_987654321'
                bm = reader_hub.save_bookmark(lib, bid, chapter=0, offset=12, label='Key Section', quote='知藏')
                nt = reader_hub.save_note(lib, bid, secret_note, chapter=0, offset=12)
                reader_hub.save_progress(lib, bid, chapter=0, total_chapters=1)

                # Verify SQLite stores AEAD ciphertext, never plaintext!
                raw_blob = lib.fabric.db.execute('SELECT body FROM library_personal WHERE id=?', (nt['id'],)).fetchone()[0]
                self.assertNotIn(secret_note.encode(), raw_blob)

                ann = reader_hub.list_annotations(lib, bid)
                self.assertEqual(len(ann['bookmarks']), 1)
                self.assertEqual(ann['notes'][0]['text'], secret_note)
                self.assertEqual(ann['progress']['percent'], 100.0)

                # Collections
                col = reader_hub.manage_collection(lib, 'create', name='核心典藏')
                reader_hub.manage_collection(lib, 'add', collection_id=col['id'], book_id=bid)
                cols = reader_hub.list_collections(lib)['items']
                self.assertEqual(len(cols), 1)
                self.assertIn(bid, cols[0]['book_ids'])

                # Multilingual BCP-47 bibliography
                reader_hub.set_book_localized_metadata(lib, bid, {
                    'en': {'title': 'Zhicang Preservation Manual'},
                    'ja': {'title': '知蔵・保存ハンドブック'},
                }, primary_language='zh-CN')
                self.assertEqual(reader_hub.list_books(lib, locale='en')['books'][0]['display_title'], 'Zhicang Preservation Manual')
                self.assertEqual(reader_hub.list_books(lib, locale='ja')['books'][0]['display_title'], '知蔵・保存ハンドブック')

                reader_hub.delete_annotation(lib, 'bookmark', bm['id'])
                self.assertEqual(len(reader_hub.list_annotations(lib, bid)['bookmarks']), 0)
            finally:
                self._close_lib(lib)

    def test_05_netnews_threading_nntp_rfc3977_and_feeds(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td)
            lib = self._new_lib(root)
            try:
                ginfo = reader_hub.list_groups(lib)
                gnames = {g['name'] for g in ginfo['groups']}
                self.assertTrue({'saveanna.general', 'saveanna.endangered', 'zhicang.library', 'zhicang.governance'}.issubset(gnames))

                reader_hub.create_group(lib, 'saveanna.manga', 'Manga & Comic Preservation')
                books = reader_hub.list_books(lib)['books']
                p1 = reader_hub.post_article(lib, ['saveanna.manga'], 'Endangered CBZ Batch #7', 'Need 3 seeders for 1990s indie comics.', sender='alice@saveanna.ziokt', attach_book_ids=[books[0]['id']])
                p2 = reader_hub.post_article(lib, ['saveanna.manga'], 'Re: Endangered CBZ Batch #7', 'Claimed 20 GiB on Elephant RS(4+2)!', sender='bob@saveanna.ziokt', references=[p1['message_id']])

                arts = reader_hub.list_articles(lib, 'saveanna.manga')['articles']
                self.assertEqual(len(arts), 2)
                self.assertEqual(arts[0]['depth'], 0)
                self.assertEqual(arts[1]['depth'], 1)
                self.assertEqual(len(arts[0]['attachments']), 1)

                hits = reader_hub.search_articles(lib, 'Elephant')
                self.assertGreaterEqual(len(hits['items']), 1)

                # Native Atom 1.0, RSS 2.0, JSON Feed 1.1 & OPML 2.0
                atom_b, atom_ct, etag = reader_hub.render_feed(lib, 'http://127.0.0.1:8791/library', source='all', fmt='atom')
                self.assertIn('application/atom+xml', atom_ct)
                self.assertTrue(etag.startswith('"'))
                parsed_atom = reader_hub.parse_external_feed(atom_b, 'http://127.0.0.1:8791/feeds/all.atom')
                self.assertEqual(parsed_atom['format'], 'atom-1.0')
                self.assertGreaterEqual(parsed_atom['count'], 3)

                rss_b, _, _ = reader_hub.render_feed(lib, 'http://127.0.0.1:8791/library', source='netnews', fmt='rss', group='saveanna.manga')
                parsed_rss = reader_hub.parse_external_feed(rss_b, 'http://127.0.0.1:8791/feeds/netnews.rss')
                self.assertEqual(parsed_rss['format'], 'rss-2.0')
                self.assertEqual(parsed_rss['count'], 2)

                opml_b = reader_hub.render_opml(lib, 'http://127.0.0.1:8791')
                opml_root = ET.fromstring(opml_b)
                urls = [o.attrib.get('xmlUrl', '') for o in opml_root.findall('.//outline')]
                self.assertTrue(any('group=saveanna.manga' in u for u in urls))

                # Fail-closed anonymous routing check on external clearnet feed pull
                privacy.save({'mode': 'tor_strict', 'tor_socks_port': 1, 'allow_clearnet_fallback': False}, data_dir=root)
                sub = reader_hub.subscribe_feed(root, 'https://example.org/clearnet-feed.xml', 'Clearnet Test')
                with self.assertRaises(privacy.PrivacyBlockedError):
                    reader_hub.pull_subscription(root, sub['id'])

                # Live Loopback RFC 3977 NNTP Server test
                nntp = reader_hub.start_nntp_server(lib, host='127.0.0.1', port=0)
                self.assertTrue(nntp['running'])
                try:
                    with socket.create_connection(('127.0.0.1', nntp['port']), timeout=5) as sock:
                        f = sock.makefile('rwb')
                        banner = f.readline().decode('utf-8')
                        self.assertTrue(banner.startswith('201 '))
                        f.write(b'CAPABILITIES\r\n'); f.flush()
                        caps = []
                        while True:
                            ln = f.readline().decode('utf-8').rstrip('\r\n')
                            caps.append(ln)
                            if ln == '.':
                                break
                        self.assertTrue(caps[0].startswith('101 '))
                        f.write(b'GROUP saveanna.manga\r\n'); f.flush()
                        grp_resp = f.readline().decode('utf-8')
                        self.assertTrue(grp_resp.startswith('211 2 '))
                        f.write(b'ARTICLE 1\r\n'); f.flush()
                        art_lines = []
                        while True:
                            ln = f.readline().decode('utf-8').rstrip('\r\n')
                            art_lines.append(ln)
                            if ln == '.':
                                break
                        self.assertTrue(art_lines[0].startswith('220 '))
                        self.assertTrue(any(' indie comics' in l for l in art_lines))
                        f.write(f'AUTHINFO USER {library.OWNER}\r\n'.encode()); f.flush()
                        self.assertTrue(f.readline().decode().startswith('381 '))
                        f.write(f'AUTHINFO PASS {lib.key}\r\n'.encode()); f.flush()
                        self.assertTrue(f.readline().decode().startswith('281 '))
                        f.write(b'QUIT\r\n'); f.flush()
                        self.assertTrue(f.readline().decode().startswith('205 '))
                finally:
                    reader_hub.stop_nntp_server()
            finally:
                self._close_lib(lib)

    def test_06_cli_and_http_api_end_to_end(self):
        import app
        old_root, old_db, old_port = app.root, app.db, app.PORT
        try:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                data_dir = Path(td) / 'data'
                port = ci_verify_gui._free_port()
                client, _ = ci_verify_gui._start_embedded_server(data_dir, port)

                def run_cli(*cli_args):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = cli.main(['--url', client.base_url, '--key', client.admin_key, '--data-dir', str(data_dir), *cli_args])
                    self.assertEqual(rc, 0)
                    return buf.getvalue()

                out_st = run_cli('--lang', 'en', 'status')
                self.assertIn('Zhicang Node Status (en)', out_st)

                md_file = Path(td) / 'note.md'
                md_file.write_text('# SaveAnna CLI Guide\nPreserve human knowledge across all platforms.\n', encoding='utf-8')
                imp = json.loads(run_cli('--json', 'library', 'import', str(md_file), '--title', 'CLI Guide.md'))
                bid = imp['id']

                out_read = run_cli('library', 'read', bid)
                self.assertIn('Preserve human knowledge', out_read)
                run_cli('--json', 'library', 'bookmark-add', bid, '--label', 'CLI-BM')
                run_cli('--json', 'library', 'note-add', bid, 'Encrypted via CLI')
                col = json.loads(run_cli('--json', 'library', 'collection-create', 'CLI Collection'))
                run_cli('--json', 'library', 'collection-add', col['id'], bid)

                books_ja = run_cli('--lang', 'ja', 'library', 'list')
                self.assertIn('Ziokt 図書館本棚', books_ja)

                art = json.loads(run_cli('--json', 'news', 'post', 'saveanna.general', 'CLI Thread Title', 'Posted from zhicang-cli'))
                rep = json.loads(run_cli('--json', 'news', 'reply', art['id'], 'Threaded reply from zhicang-cli'))
                self.assertIn(art['message_id'], rep['references'])

                opml_xml = run_cli('feeds', 'export', '--source', 'opml')
                self.assertIn('<opml', opml_xml)

                # CLI external i18n pack install / template / list / set / remove
                tpl_json = json.loads(run_cli('i18n', 'template', '--base', 'en'))
                self.assertEqual(tpl_json['schema'], 'zhicang.locale-pack.v1')
                fr_file = Path(td) / 'fr.json'
                fr_file.write_text(json.dumps({
                    'locale': 'fr', 'name': 'Français', 'dir': 'ltr', 'fallback': 'en',
                    'messages': {'cli.status_header': 'État du nœud Zhicang'},
                }), encoding='utf-8')
                inst_res = json.loads(run_cli('--json', 'i18n', 'install', str(fr_file)))
                self.assertEqual(inst_res['locale'], 'fr')
                fr_status = run_cli('--lang', 'fr', 'status')
                self.assertIn('État du nœud Zhicang (fr)', fr_status)
                run_cli('--json', 'i18n', 'remove', 'fr')

                # Verify MCP v1.3.0 has 23 read-only tools including newsgroups, feeds, i18n
                tools = {t['name'] for t in mcp.respond({'method': 'tools/list'})['tools']}
                self.assertEqual(len(tools), 23)
                for name in ('newsgroups', 'feeds', 'i18n'):
                    self.assertIn(name, tools)
                caps = platform_compat.capabilities(Path(__file__).resolve().parent)['features']
                for feat in ('ziokt_library_reader', 'ziokt_netnews_nntp', 'rss_atom_opml_feeds', 'i18n_multilingual'):
                    self.assertTrue(caps[feat])
        finally:
            app.root, app.db, app.PORT = old_root, old_db, old_port


if __name__ == '__main__':
    unittest.main()
