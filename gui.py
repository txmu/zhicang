#!/usr/bin/env python3
"""Universal cross-platform GUI launcher for Zhicang (Qt6 -> Tk -> Web Desktop /desktop)."""
import argparse
import json
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import gui_core
import platform_compat


def available_backends():
    backends = []
    for mod in ('PySide6', 'PyQt6'):
        try:
            __import__(mod)
            backends.append('qt')
            break
        except Exception:
            pass
    try:
        import tkinter  # noqa: F401
        backends.append('tk')
    except Exception:
        pass
    backends.append('web')
    return backends


def _port_open(host, port):
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


def _ensure_local_server(port):
    if _port_open('127.0.0.1', port):
        return
    os.environ['ZC_PORT'] = str(port)
    os.environ.setdefault('ZC_DATA', str(platform_compat.default_data_dir()))
    import server
    t = threading.Thread(target=server.main, daemon=True)
    t.start()
    for _ in range(100):
        if _port_open('127.0.0.1', port):
            return
        time.sleep(0.1)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Zhicang cross-platform desktop GUI (Qt6 / Tk / Web)')
    parser.add_argument('--backend', choices=['auto', 'qt', 'tk', 'web'], default='auto')
    parser.add_argument('--url', default='')
    parser.add_argument('--port', type=int, default=int(os.getenv('ZC_PORT', '8791')))
    parser.add_argument('--start-server', action='store_true', help='Start embedded local Zhicang server if not running')
    parser.add_argument('--install-shortcut', action='store_true', help='Create native OS desktop/menu shortcut')
    parser.add_argument('--check', action='store_true', help='Print available GUI backends and platform capabilities')
    args = parser.parse_args(argv)

    if args.check:
        print(json.dumps({
            'backends': available_backends(),
            'platform': platform_compat.capabilities(HERE),
        }, indent=2, ensure_ascii=False))
        return 0

    if args.install_shortcut:
        dest = gui_core.install_desktop_shortcut(HERE)
        print('Installed desktop launcher:', dest)
        return 0

    if args.start_server:
        _ensure_local_server(args.port)

    url = args.url.strip() or f'http://127.0.0.1:{args.port}'
    avail = available_backends()
    chosen = avail[0] if args.backend == 'auto' else args.backend
    if chosen not in avail:
        print(f'Requested GUI backend "{chosen}" not installed; available={avail}. Falling back to web desktop.', file=sys.stderr)
        chosen = 'web'

    if chosen == 'web':
        desktop_url = url.rstrip('/') + '/desktop'
        print('Opening Zhicang Desktop Web Client:', desktop_url)
        webbrowser.open(desktop_url)
        if args.start_server:
            while True:
                time.sleep(60)
        return 0

    client = gui_core.ZhicangClient(url, admin_key=gui_core.detect_admin_key())
    if chosen == 'qt':
        import gui_qt
        return gui_qt.run(client)
    import gui_tk
    return gui_tk.run(client)


if __name__ == '__main__':
    raise SystemExit(main())
