"""Tests for Zhicang v1.1.0 cross-platform GUI suite (Qt6 / Tk / Web Desktop)."""
import contextlib
import io
import json
import os
import py_compile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import gui
import gui_core
import identity
import platform_compat


class GuiSuiteTests(unittest.TestCase):
    def test_gui_modules_compile_cleanly(self):
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as td:
            for name in ('gui_core.py', 'gui_qt.py', 'gui_tk.py', 'gui.py', 'cli.py', 'i18n.py', 'reader_hub.py'):
                src = here / name
                self.assertTrue(src.is_file(), f'missing {name}')
                py_compile.compile(str(src), cfile=str(Path(td) / (name + 'c')), doraise=True)

    def test_formatters_and_summaries(self):
        self.assertEqual(gui_core.format_bytes(0), '0 B')
        self.assertEqual(gui_core.format_bytes(512), '512 B')
        self.assertEqual(gui_core.format_bytes(1024), '1.00 KiB')
        self.assertEqual(gui_core.format_bytes(1024 ** 3), '1.00 GiB')
        self.assertEqual(gui_core.format_speed_kib(0), '不限')
        self.assertEqual(gui_core.format_speed_kib(512), '512 KiB/s')
        self.assertEqual(gui_core.format_speed_kib(2048), '2.00 MiB/s')

        counts = gui_core.sidebar_counts(
            {'total': 4, 'dead': 1, 'critical': 1, 'endangered': 1, 'healthy': 1},
            rows=[
                ['pkg1', 'libgen', 1.2, 0, 1, 0, 1],
                ['pkg2', 'libgen', 2.0, 2, 2, 1, 0],
                ['pkg3', 'scihub', 3.0, 4, 3, 2, 0],
                ['pkg4', 'ia', 4.0, 9, 8, 3, 1],
            ],
        )
        self.assertEqual(counts['status'][0][2], 4)
        self.assertEqual(dict((k, v) for k, _, v in counts['kind']), {'all': 4, '1': 2, '0': 2})
        self.assertEqual(counts['sources'][0], ('libgen', 2))

        chain_txt, mid_txt, rate_txt = gui_core.status_bar_summary({
            'mesh': {'chain': 'SaveAnna', 'height': 42, 'dht': 150, 'history_seeding': 5, 'history_tracked': 5},
            'bt_policy': {'upload_limit_kib': 1024, 'download_limit_kib': 0, 'stall_retry_seconds': 600},
            'attestations': {'status': 'cross_verified', 'witness_count': 2},
            'elephant': {'free_bytes': 10 * 1024 ** 3},
            'platform': {'system': 'Linux', 'machine': 'x86_64'},
        })
        self.assertIn('SaveAnna #42', chain_txt)
        self.assertIn('DHT 150', chain_txt)
        self.assertIn('多节点互证', mid_txt)
        self.assertIn('1.00 MiB/s', rate_txt)

    def test_export_csv_escapes_formula_injection(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / 'export.csv'
            n = gui_core.export_csv([
                {'name': '=CMD|"/C calc"!A0', 'source': '+evil', 'is_metadata': True, 'level': 0, 'seeders': 0, 'prev_seeders': 2, 'size_gb': 1.5},
                {'name': 'normal "pkg"', 'source': '@libgen', 'is_metadata': False, 'level': 3, 'seeders': 8, 'prev_seeders': None, 'size_gb': 12.0},
            ], out)
            self.assertEqual(n, 2)
            txt = out.read_text(encoding='utf-8')
            self.assertTrue(txt.startswith('\ufeff'))
            self.assertIn('"\'=CMD|""/C calc""!A0"', txt)
            self.assertIn('"\'+evil"', txt)
            self.assertIn('"\'@libgen"', txt)
            self.assertIn('"normal ""pkg"""', txt)

    def test_install_desktop_shortcuts_all_platforms(self):
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as td:
            # Linux / BSD XDG .desktop
            with mock.patch.object(platform_compat, 'IS_WINDOWS', False), \
                 mock.patch.object(platform_compat, 'IS_MACOS', False):
                dest = Path(gui_core.install_desktop_shortcut(here, home=Path(td) / 'linux'))
                self.assertTrue(dest.is_file())
                self.assertEqual(dest.name, 'zhicang-gui.desktop')
                body = dest.read_text(encoding='utf-8')
                self.assertIn('[Desktop Entry]', body)
                self.assertIn('gui.py', body)

            # macOS .app bundle
            with mock.patch.object(platform_compat, 'IS_WINDOWS', False), \
                 mock.patch.object(platform_compat, 'IS_MACOS', True):
                app_bundle = Path(gui_core.install_desktop_shortcut(here, home=Path(td) / 'mac'))
                self.assertTrue((app_bundle / 'Contents/Info.plist').is_file())
                exe = app_bundle / 'Contents/MacOS/zhicang-gui'
                self.assertTrue(exe.is_file())
                self.assertTrue(os.access(exe, os.X_OK))

            # Windows Start Menu .cmd
            with mock.patch.object(platform_compat, 'IS_WINDOWS', True), \
                 mock.patch.object(platform_compat, 'IS_MACOS', False):
                cmd = Path(gui_core.install_desktop_shortcut(here, home=Path(td) / 'win'))
                self.assertTrue(cmd.is_file())
                self.assertEqual(cmd.name, 'Zhicang GUI.cmd')
                self.assertIn('gui.py', cmd.read_text(encoding='utf-8'))

    def test_gui_cli_check_and_backends(self):
        avail = gui.available_backends()
        self.assertIn('web', avail)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = gui.main(['--check'])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertIn('web', parsed['backends'])
        self.assertIn('platform', parsed)

    def test_desktop_html_is_offline_and_version_synced(self):
        here = Path(__file__).resolve().parent
        html = (here / 'desktop.html').read_text(encoding='utf-8')
        lib_html = (here / 'library.html').read_text(encoding='utf-8')
        idx_html = (here / 'index.html').read_text(encoding='utf-8')
        exp_html = (here / 'explorer.html').read_text(encoding='utf-8')
        mng_html = (here / 'manage.html').read_text(encoding='utf-8')
        self.assertEqual(identity.VERSION, '1.4.1')
        for doc in (html, lib_html, idx_html, exp_html, mng_html):
            self.assertNotIn('cdn.jsdelivr', doc)
            self.assertNotIn('unpkg.com', doc)
            self.assertNotIn('cdnjs.cloudflare', doc)
            self.assertIn('viewport-fit=cover', doc)
        for ep in ('/api/swarmholler', '/api/bt-policy', '/api/elephant', '/api/privacy', '/api/governance', '/api/migrate', '/api/bagit', '/api/reader', '/api/news', '/api/i18n'):
            self.assertIn(ep, html)
        for ep in ('/api/reader', '/api/news', '/api/feeds', '/api/i18n', '/feeds/all.atom', '/feeds/subscriptions.opml'):
            self.assertIn(ep, lib_html)
        # Mobile-responsive UX & reciprocal relay markers
        self.assertIn('mob-bottom', lib_html)
        self.assertIn('mob-subbar', lib_html)
        self.assertIn('btnMobFilters', html)
        self.assertIn('privRelay', html)
        self.assertIn('btnExportCard', html)
        self.assertIn('data-label', idx_html)
        self.assertIn('data-label', exp_html)
        self.assertIn('mhCard', mng_html)


if __name__ == '__main__':
    unittest.main()
