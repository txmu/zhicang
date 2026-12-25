"""Shared backend client, formatting, and OS shortcut helpers for Zhicang GUIs (Qt6 / Tk / Web)."""
import collections
import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import platform_compat

DANGER_LABELS = ('零做种', '濒危', '勉强', '健康')
DANGER_COLORS = ('#e16f55', '#efa53d', '#dec965', '#52b797')


def format_bytes(n):
    try:
        v = float(n or 0)
    except (TypeError, ValueError):
        return '0 B'
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if abs(v) < 1024.0 or unit == 'TiB':
            return f'{int(v)} B' if unit == 'B' else f'{v:.2f} {unit}'
        v /= 1024.0
    return f'{v:.2f} TiB'


def format_speed_kib(kib):
    n = int(kib or 0)
    if n <= 0:
        return '不限'
    if n >= 1024:
        return f'{n / 1024:.2f} MiB/s'
    return f'{n} KiB/s'


def detect_admin_key(data_dir=None):
    base = Path(data_dir) if data_dir else platform_compat.default_data_dir()
    key_file = base / 'private' / 'admin.key'
    try:
        if key_file.is_file():
            return key_file.read_text(encoding='utf-8').strip()
    except OSError:
        pass
    return ''


def sidebar_counts(stats, rows=None):
    """Compute qBittorrent-style left sidebar tree counts."""
    s = stats or {}
    sources = collections.Counter()
    meta_count = 0
    content_count = 0
    if rows:
        for r in rows:
            sources[str(r[1])] += 1
            if r[6]:
                meta_count += 1
            else:
                content_count += 1
    return {
        'status': [
            ('all', '全部资源包', int(s.get('total', 0))),
            ('0', '零做种 (0)', int(s.get('dead', 0))),
            ('1', '濒危 (1–2)', int(s.get('critical', 0))),
            ('2', '勉强 (3–5)', int(s.get('endangered', 0))),
            ('3', '健康 (6+)', int(s.get('healthy', 0))),
        ],
        'kind': [
            ('all', '全部类型', int(s.get('total', 0))),
            ('1', '元数据', meta_count),
            ('0', '内容包', content_count),
        ],
        'sources': sources.most_common(25),
    }


def status_bar_summary(snap):
    """Build concise qBittorrent-style status bar segments from a full snapshot."""
    mesh = snap.get('mesh') or {}
    ch = snap.get('chain_status') or {}
    pol = snap.get('bt_policy') or {}
    att = snap.get('attestations') or {}
    el = snap.get('elephant') or {}
    plat = snap.get('platform') or {}
    priv = snap.get('privacy') or {}
    route = priv.get('route') or priv

    height = mesh.get('height') if mesh.get('height') is not None else ch.get('tip_height')
    chain_name = mesh.get('chain') or ch.get('chain') or 'SaveAnna'
    chain_txt = (
        f"{chain_name} #{height}"
        f" · DHT {mesh.get('dht', 0)}"
        f" · 历史做种 {mesh.get('history_seeding', 0)}/{mesh.get('history_tracked', 0)}"
        if height is not None else 'SaveAnna 未同步'
    )

    transport = route.get('transport', 'blocked')
    if route.get('blocked'):
        shield = '⛔ 反溯源拦截(无代理)'
    elif transport == 'tor_socks5':
        shield = '🛡 Tor 匿名'
    elif transport == 'i2p':
        shield = '🛡 I2P 匿名'
    elif transport == 'socks5':
        shield = '🛡 SOCKS5 匿名'
    else:
        shield = '⚠ 明网(显式开启)'

    att_label = {'cross_verified': '多节点互证', 'single_witness': '单点见证', 'unverified': '未互证'}.get(att.get('status'), '未互证')
    rs_txt = f"RS({el.get('rs_data_shards', 4)}+{el.get('rs_parity_shards', 2)}) 分片 {el.get('shard_count', 0)}"
    mid_txt = f"{shield} · {plat.get('system', platform_compat.SYSTEM)}/{plat.get('machine', '')} · {att_label} · {rs_txt} · 余量 {format_bytes(el.get('free_bytes', 0))}"
    rate_txt = f"限速 ↑{format_speed_kib(pol.get('upload_limit_kib'))} ↓{format_speed_kib(pol.get('download_limit_kib'))} · 停滞重试 {pol.get('stall_retry_seconds', 600)}s"
    return chain_txt, mid_txt, rate_txt


def export_csv(rows, dest_path):
    """Export Swarmholler/catalog rows to formula-safe UTF-8 BOM CSV."""
    def quote_cell(v):
        text = str('' if v is None else v)
        if text and text[0] in ('=', '+', '-', '@', '\t', '\r'):
            text = "'" + text
        return '"' + text.replace('"', '""') + '"'
    lines = ['\ufeff资源包,来源,类型,状态,做种数,较上次,容量GB']
    for r in rows:
        lv = int(r.get('level', 0))
        prev = r.get('prev_seeders')
        delta = '' if prev is None else int(r.get('seeders', 0)) - int(prev)
        lines.append(','.join(quote_cell(x) for x in (
            r.get('name', ''),
            r.get('source', ''),
            '元数据' if r.get('is_metadata') else '内容',
            DANGER_LABELS[lv] if 0 <= lv <= 3 else '',
            r.get('seeders', 0),
            delta,
            r.get('size_gb', 0),
        )))
    Path(dest_path).write_text('\r\n'.join(lines) + '\r\n', encoding='utf-8')
    return len(rows)


class ZhicangClient:
    """Thread-safe HTTP client for Zhicang local daemon (no external dependencies)."""
    def __init__(self, base_url='http://127.0.0.1:8791', admin_key=''):
        self.base_url = base_url.rstrip('/')
        self.admin_key = (admin_key or '').strip()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _get(self, path, timeout=8):
        req = urllib.request.Request(self.base_url + path, headers={'Accept': 'application/json'})
        with self._opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode('utf-8'))

    def _post(self, path, payload, auth=False, timeout=20):
        headers = {'Content-Type': 'application/json'}
        if auth:
            if not self.admin_key:
                raise PermissionError('请先输入管理员密钥')
            headers['Authorization'] = 'Bearer ' + self.admin_key
        req = urllib.request.Request(
            self.base_url + path,
            json.dumps(payload, ensure_ascii=False).encode('utf-8'),
            headers,
        )
        try:
            with self._opener.open(req, timeout=timeout) as r:
                return json.loads(r.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            body = e.read().decode('utf-8', errors='replace')
            try:
                msg = json.loads(body).get('error', body)
            except Exception:
                msg = body or str(e)
            raise RuntimeError(f'HTTP {e.code}: {msg}') from e

    def snapshot(self):
        """Fetch all read-only dashboard state safely."""
        out = {}
        endpoints = {
            'identity': '/api/identity',
            'platform': '/api/platform',
            'privacy': '/api/privacy',
            'governance': '/api/governance',
            'ziokt_instance': '/api/ziokt-instance',
            'chain_status': '/api/chain/status',
            'ecosystem': '/api/ecosystem',
            'stats': '/api/stats',
            'mesh': '/api/mesh',
            'contribution': '/api/contribution',
            'bt_policy': '/api/bt-policy',
            'attestations': '/api/attestations',
            'elephant': '/api/elephant',
            'elephant_stripes': '/api/elephant/stripes',
            'preservation': '/api/preservation',
            'swarmholler': '/api/swarmholler',
            'explorer_summary': '/api/explorer/summary',
            'explorer_catalogs': '/api/explorer/catalogs?limit=30',
        }
        for key, ep in endpoints.items():
            try:
                out[key] = self._get(ep)
            except Exception:
                out[key] = None
        return out

    def catalog_sources(self):
        try:
            cat = self._get('/api/catalog', timeout=15)
            return sidebar_counts(cat.get('stats'), cat.get('rows'))
        except Exception:
            return sidebar_counts({}, [])

    def search(self, query='', source='', level=None, is_metadata=None,
               min_gb=None, max_gb=None, sort='seeders_asc', limit=100, offset=0):
        body = {'q': query, 'source': source, 'sort': sort, 'limit': limit, 'offset': offset}
        if level is not None and level != 'all':
            body['level'] = int(level)
        if is_metadata is not None and is_metadata != 'all':
            body['is_metadata'] = str(is_metadata) in ('1', 'true', 'True')
        if min_gb is not None and min_gb != '':
            body['min_gb'] = float(min_gb)
        if max_gb is not None and max_gb != '':
            body['max_gb'] = float(max_gb)
        return self._post('/api/swarmholler', body, auth=False)

    def admin_state(self):
        return self._post('/api/state', {}, auth=True)

    def save_bt_policy(self, policy):
        return self._post('/api/bt-policy', policy, auth=True)

    def save_elephant(self, cfg):
        return self._post('/api/elephant', cfg, auth=True)

    def save_privacy(self, cfg):
        return self._post('/api/privacy', cfg, auth=True)

    def governance_action(self, body):
        return self._post('/api/governance', body, auth=True)

    def anchor_catalog(self):
        return self._post('/api/chain-anchor', {}, auth=True)

    def elephant_erasure(self, body):
        return self._post('/api/elephant-erasure', body, auth=True, timeout=120)

    def migrate(self, op, **kwargs):
        body = {'op': op}
        body.update(kwargs)
        return self._post('/api/migrate', body, auth=True, timeout=180)

    def export_instance_bundle(self, dest_path):
        if not self.admin_key:
            raise PermissionError('请先输入管理员密钥')
        form = urllib.parse.urlencode({'key': self.admin_key}).encode('utf-8')
        req = urllib.request.Request(
            self.base_url + '/api/migrate-bundle',
            form,
            {'Content-Type': 'application/x-www-form-urlencoded'},
        )
        with self._opener.open(req, timeout=120) as r:
            raw = r.read()
        Path(dest_path).write_bytes(raw)
        return len(raw)

    def run_scrub(self, repair=True):
        return self._post('/api/scrub', {'repair': bool(repair)}, auth=True, timeout=120)

    def sign_local_attestation(self):
        return self._post('/api/attest-local', {}, auth=True)

    def import_attestation(self, envelope):
        return self._post('/api/attest', {'envelope': envelope}, auth=True)

    def upload_book(self, file_path, title, license_str, source):
        if not self.admin_key:
            raise PermissionError('请先输入管理员密钥')
        p = Path(file_path)
        raw = p.read_bytes()
        meta = {'title': title, 'license': license_str, 'source': source, 'authorized': True}
        req = urllib.request.Request(
            self.base_url + '/api/upload',
            raw,
            {
                'Content-Type': 'application/octet-stream',
                'Authorization': 'Bearer ' + self.admin_key,
                'X-ZC-Meta': urllib.parse.quote(json.dumps(meta, ensure_ascii=False)),
            },
        )
        with self._opener.open(req, timeout=120) as r:
            return json.loads(r.read().decode('utf-8'))

    def export_bagit(self, book_id, dest_path):
        if not self.admin_key:
            raise PermissionError('请先输入管理员密钥')
        form = urllib.parse.urlencode({'id': book_id, 'key': self.admin_key}).encode('utf-8')
        req = urllib.request.Request(
            self.base_url + '/api/bagit',
            form,
            {'Content-Type': 'application/x-www-form-urlencoded'},
        )
        with self._opener.open(req, timeout=60) as r:
            raw = r.read()
        Path(dest_path).write_bytes(raw)
        return len(raw)


def install_desktop_shortcut(app_dir, home=None):
    """Install a native OS application launcher for Linux/BSD, macOS, or Windows."""
    app_dir = Path(app_dir).resolve()
    home_dir = Path(home) if home is not None else Path.home()
    gui_py = app_dir / 'gui.py'
    py = sys.executable

    if platform_compat.IS_WINDOWS:
        menu = home_dir / 'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Zhicang'
        menu.mkdir(parents=True, exist_ok=True)
        cmd_file = menu / 'Zhicang GUI.cmd'
        pyw = str(Path(py).with_name('pythonw.exe')) if Path(py).with_name('pythonw.exe').exists() else py
        cmd_file.write_text(f'@echo off\r\nstart "" "{pyw}" -B "{gui_py}" --start-server\r\n', encoding='utf-8')
        return str(cmd_file)

    if platform_compat.IS_MACOS:
        bundle = home_dir / 'Applications/Zhicang.app/Contents'
        (bundle / 'MacOS').mkdir(parents=True, exist_ok=True)
        (bundle / 'Info.plist').write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            '  <key>CFBundleName</key><string>Zhicang</string>\n'
            '  <key>CFBundleDisplayName</key><string>知藏 · Zhicang</string>\n'
            '  <key>CFBundleIdentifier</key><string>org.ziokt.zhicang</string>\n'
            '  <key>CFBundleExecutable</key><string>zhicang-gui</string>\n'
            '  <key>CFBundlePackageType</key><string>APPL</string>\n'
            '</dict></plist>\n',
            encoding='utf-8',
        )
        launcher = bundle / 'MacOS/zhicang-gui'
        launcher.write_text(f'#!/bin/sh\nexec "{py}" -B "{gui_py}" --start-server "$@"\n', encoding='utf-8')
        launcher.chmod(0o755)
        return str(bundle.parent)

    # Linux & BSD (FreeBSD / OpenBSD / NetBSD): XDG .desktop entry
    apps = home_dir / '.local/share/applications'
    apps.mkdir(parents=True, exist_ok=True)
    desktop = apps / 'zhicang-gui.desktop'
    desktop.write_text(
        '[Desktop Entry]\n'
        'Type=Application\n'
        'Name=Zhicang (知藏)\n'
        'Comment=SaveAnna Distributed Digital Archive & Swarm Client\n'
        f'Exec="{py}" -B "{gui_py}" --start-server\n'
        f'Path={app_dir}\n'
        'Terminal=false\n'
        'Categories=Network;P2P;Education;\n',
        encoding='utf-8',
    )
    desktop.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IROTH)
    return str(desktop)
