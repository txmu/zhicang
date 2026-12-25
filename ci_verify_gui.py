#!/usr/bin/env python3
"""End-to-end headless/native GUI verification harness for GitHub Actions CI (Linux/Windows/macOS/FreeBSD)."""
import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import gui
import gui_core
import identity
import platform_compat


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _start_embedded_server(data_dir: Path, port: int):
    data_dir = Path(data_dir).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    os.environ['ZC_DATA'] = str(data_dir)
    os.environ['ZC_PORT'] = str(port)
    os.environ['ZC_OFFLINE'] = '1'
    import app
    import server

    srv_err = []

    def _run():
        try:
            server.main()
        except Exception as exc:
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
    sample = tmp_dir / 'sample-archive.txt'
    sample.write_text('Zhicang v1.2.0 CI cross-platform archive preservation sample.\n' * 16, encoding='utf-8')
    up = client.upload_book(sample, 'SaveAnna CI Sample Archive', 'CC0-1.0', 'CI Verification')
    scrub = client.run_scrub(repair=True)
    bag = tmp_dir / 'sample-bagit.zip'
    bag_bytes = client.export_bagit(up['id'], bag)
    assert bag_bytes > 200, f'BagIt export too small: {bag_bytes}'
    # Also test v1.2.0 RS(4+2) erasure cold redundancy + native cross-platform chain anchoring
    rs = client.elephant_erasure({'op': 'encode_book', 'book_id': up['id']})
    assert rs['k'] == 4 and rs['m'] == 2 and rs['stripe_count'] >= 1
    anc = client.anchor_catalog()
    assert anc['height'] >= 1
    return {'book_id': up['id'], 'scrub_ok': scrub['ok'], 'bag_bytes': bag_bytes, 'rs_stripes': rs['stripe_count'], 'chain_height': anc['height']}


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
    from gui_qt import QtCore, QtGui, QtWidgets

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
    pump_until(lambda: '限速' in win.sb_right.text(), desc='status bar populated')

    # Capture Light Fusion (General tab)
    shots = []
    app.processEvents()
    p1 = out_dir / f'qt-{tag}-light-general.png'
    assert win.grab().save(str(p1)), 'Failed to save qt light screenshot'
    shots.append(_qt_image_stats(p1, QtGui))

    # Test Swarmholler search filter
    win.q_edit.setText('metadata')
    win.run_search()
    pump_until(lambda: 0 < len(win.current_rows) <= 150 and any('metadata' in (r.get('name', '') + r.get('source', '')).lower() or r.get('is_metadata') for r in win.current_rows), desc='metadata search results')
    meta_hits = len(win.current_rows)

    # Test CSV export
    csv_path = tmp_dir / f'qt-{tag}.csv'
    exported = gui_core.export_csv(win.current_rows, csv_path)
    assert exported == meta_hits and csv_path.stat().st_size > 50

    # Reset search & switch to Privacy (Tor/I2P) tab in Dark Fusion theme
    win.q_edit.setText('')
    win.run_search()
    pump_until(lambda: win.table.rowCount() >= 50, desc='reset full catalog')
    win.toggle_theme()
    win.tabs.setCurrentIndex(2)  # Privacy & Anti-Tracing (Tor/I2P)
    for _ in range(5):
        app.processEvents()
        time.sleep(0.04)
    p2 = out_dir / f'qt-{tag}-dark-policy.png'
    assert win.grab().save(str(p2)), 'Failed to save qt dark privacy screenshot'
    shots.append(_qt_image_stats(p2, QtGui))

    # Exercise all 8 tabs and load Private Archive & BagIt table (index 6)
    for idx in range(win.tabs.count()):
        win.tabs.setCurrentIndex(idx)
        app.processEvents()
    win.tabs.setCurrentIndex(6)  # Private Archive & BagIt
    win.action_load_books()
    pump_until(lambda: win.books_table.rowCount() >= 1, desc='books_table loaded')
    p3 = out_dir / f'qt-{tag}-dark-archive.png'
    assert win.grab().save(str(p3)), 'Failed to save qt archive screenshot'
    shots.append(_qt_image_stats(p3, QtGui))

    # Test Elephant and BT policy persistence round-trip via client
    win.sp_up.setValue(2048)
    client.save_bt_policy({
        'upload_limit_kib': 2048,
        'download_limit_kib': 0,
        'connections_limit': 0,
        'active_downloads': 0,
        'active_seeds': 0,
        'stall_retry_seconds': 600,
        'enable_upnp': False,
        'enable_natpmp': False,
        'enable_lsd': False,
    })
    assert client._get('/api/bt-policy')['upload_limit_kib'] == 2048

    win.timer.stop()
    win.close()
    app.processEvents()
    return {
        'binding': gui_qt.QT_BINDING,
        'sidebar_groups': 3,
        'table_rows': win.table.rowCount(),
        'metadata_hits': meta_hits,
        'books_rows': win.books_table.rowCount(),
        'tabs': win.tabs.count(),
        'screenshots': shots,
    }


def _capture_tk_screenshot(app, dest: Path):
    # Try X11 screenshot tools (Linux / FreeBSD Xvfb) first, then Pillow ImageGrab (Windows / macOS)
    if shutil.which('import'):
        try:
            wid = hex(app.winfo_id())
            r = subprocess.run(['import', '-window', wid, str(dest)], capture_output=True, timeout=10)
            if r.returncode == 0 and dest.is_file() and dest.stat().st_size > 2000:
                return {'file': dest.name, 'bytes': dest.stat().st_size, 'method': 'imagemagick-import'}
        except Exception:
            pass
    conv = shutil.which('magick') or shutil.which('convert')
    if shutil.which('xwd') and conv:
        try:
            wid = hex(app.winfo_id())
            xwd = dest.with_suffix('.xwd')
            r1 = subprocess.run(['xwd', '-id', wid, '-out', str(xwd)], capture_output=True, timeout=10)
            if r1.returncode == 0:
                r2 = subprocess.run([conv, str(xwd), str(dest)], capture_output=True, timeout=10)
                xwd.unlink(missing_ok=True)
                if r2.returncode == 0 and dest.is_file() and dest.stat().st_size > 2000:
                    return {'file': dest.name, 'bytes': dest.stat().st_size, 'method': f'xwd+{Path(conv).name}'}
        except Exception:
            pass
    try:
        from PIL import ImageGrab
        app.update_idletasks()
        x = app.winfo_rootx()
        y = app.winfo_rooty()
        w = app.winfo_width()
        h = app.winfo_height()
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
    pump_until(lambda: '限速' in app.sb3.cget('text'), desc='Tk status bar populated')

    # Verify geometry & switch across all 8 notebook tabs
    w, h = app.winfo_width(), app.winfo_height()
    assert w >= 900 and h >= 600, f'Tk geometry too small: {w}x{h}'
    tab_count = app.nb.index('end')
    for i in range(tab_count):
        app.nb.select(i)
        app.update()
    app.nb.select(6)  # Private archive & BagIt
    app.action_load_books()
    app.update()
    books_n = len(app.books_tv.get_children())
    assert books_n >= 1, 'Tk books_tv did not load uploaded sample book'

    # Capture screenshot on General tab
    app.nb.select(0)
    app.update()
    shot = _capture_tk_screenshot(app, out_dir / f'tk-{tag}.png')

    # Test Swarmholler filter in Tk
    app.q_var.set('metadata')
    app.run_search()
    pump_until(lambda: 0 < len(app.current_rows) <= 150, desc='Tk metadata search')
    meta_hits = len(app.current_rows)
    table_rows = len(app.table.get_children())

    app.destroy()
    return {
        'geometry': f'{w}x{h}',
        'sidebar_groups': 3,
        'table_rows': table_rows,
        'metadata_hits': meta_hits,
        'books_rows': books_n,
        'tabs': tab_count,
        'screenshot': shot,
    }


def verify_web(client: gui_core.ZhicangClient, out_dir: Path, tag: str):
    from playwright.sync_api import sync_playwright

    console_errors = []
    page_errors = []
    shots = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={'width': 1280, 'height': 840})
        page.on('console', lambda m: console_errors.append(m.text) if m.type == 'error' else None)
        page.on('pageerror', lambda e: page_errors.append(str(e)))

        resp = page.goto(client.base_url + '/desktop', wait_until='domcontentloaded', timeout=30000)
        assert resp is not None and resp.status == 200, f'/desktop status {resp and resp.status}'
        assert resp.headers.get('x-frame-options', '').upper() == 'DENY'

        page.wait_for_function('document.querySelectorAll("#sidebar .sitem").length >= 10', timeout=15000)
        page.wait_for_function('document.querySelectorAll("#tbody tr").length >= 50', timeout=15000)

        p1 = out_dir / f'web-{tag}-light.png'
        page.screenshot(path=str(p1))
        shots.append({'file': p1.name, 'bytes': p1.stat().st_size})

        # Fill admin key, test dark mode, Privacy (Tor/I2P) tab, Private Archive tab, Swarmholler filter
        page.fill('#adminKey', client.admin_key)
        page.click('#btnTheme')
        page.click('.tab[data-tab="tPrivacy"]')
        page.wait_for_selector('#tPrivacy.active')
        p2 = out_dir / f'web-{tag}-dark-policy.png'
        page.screenshot(path=str(p2))
        shots.append({'file': p2.name, 'bytes': p2.stat().st_size})

        page.click('.tab[data-tab="tArchive"]')
        page.click('#btnLoadBooks')
        page.wait_for_function('document.querySelectorAll("#booksList .formrow").length >= 1', timeout=10000)
        p3 = out_dir / f'web-{tag}-dark-archive.png'
        page.screenshot(path=str(p3))
        shots.append({'file': p3.name, 'bytes': p3.stat().st_size})

        page.fill('#q', 'metadata')
        page.click('#btnSearch')
        page.wait_for_function('document.getElementById("hitCount").textContent.includes("ms")', timeout=10000)
        hit_text = page.text_content('#hitCount')
        sb_left = page.text_content('#sbLeft')
        browser.close()

    assert not console_errors, f'Console errors on /desktop: {console_errors}'
    assert not page_errors, f'Uncaught JS errors on /desktop: {page_errors}'
    return {'hit_text': hit_text, 'status_left': sb_left, 'screenshots': shots}


def main(argv=None):
    ap = argparse.ArgumentParser(description='CI end-to-end GUI verification for Zhicang')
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

        # Verify OS-native desktop shortcut installation on the live OS
        shortcut = gui_core.install_desktop_shortcut(HERE, home=tmp / 'home')
        assert Path(shortcut).exists(), f'Shortcut not created: {shortcut}'
        report['shortcut_created'] = str(Path(shortcut).name)

        # Isolate each GUI toolkit (Qt6 / Tk / Chromium) in its own subprocess to avoid Cocoa/X11/Win32 event-loop conflicts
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
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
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
