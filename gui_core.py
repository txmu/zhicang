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

import i18n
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


def format_speed_kib(kib, locale='zh-CN', data_dir=None):
    n = int(kib or 0)
    if n <= 0:
        return i18n.t('sb.unlimited', locale, data_dir=data_dir)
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


def sidebar_counts(stats, rows=None, locale='zh-CN'):
    """Compute qBittorrent-style left sidebar tree counts with i18n labels."""
    s = stats or {}
    loc = i18n.normalize_locale(locale)
    dl = i18n.danger_labels(loc)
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
            ('all', i18n.t('sidebar.all_packages', loc), int(s.get('total', 0))),
            ('0', dl[0] if '(0)' in dl[0] else f'{dl[0]} (0)', int(s.get('dead', 0))),
            ('1', f'{dl[1]} (1–2)', int(s.get('critical', 0))),
            ('2', f'{dl[2]} (3–5)', int(s.get('endangered', 0))),
            ('3', f'{dl[3]} (6+)', int(s.get('healthy', 0))),
        ],
        'kind': [
            ('all', i18n.t('sidebar.all_types', loc), int(s.get('total', 0))),
            ('1', i18n.t('sidebar.metadata', loc), meta_count),
            ('0', i18n.t('sidebar.content', loc), content_count),
        ],
        'sources': sources.most_common(25),
    }


def status_bar_summary(snap, locale='zh-CN', data_dir=None):
    """Build concise localized qBittorrent-style status bar segments from a full snapshot."""
    loc = i18n.normalize_locale(locale, data_dir=data_dir)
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
        f" · {i18n.t('sb.history_seeds', loc, data_dir=data_dir)} {mesh.get('history_seeding', 0)}/{mesh.get('history_tracked', 0)}"
        if height is not None else i18n.t('sb.unsynced', loc, data_dir=data_dir)
    )

    transport = route.get('transport', 'blocked')
    if route.get('blocked'):
        shield = i18n.t('sb.shield_blocked', loc, data_dir=data_dir)
    elif transport == 'ziokt_multihop':
        hops = route.get('hops', 2)
        shield = f"{i18n.t('sb.shield_multihop', loc, data_dir=data_dir)} ({hops}h)"
    elif transport == 'tor_socks5':
        shield = i18n.t('sb.shield_tor', loc, data_dir=data_dir)
    elif transport == 'i2p':
        shield = i18n.t('sb.shield_i2p', loc, data_dir=data_dir)
    elif transport == 'socks5':
        shield = i18n.t('sb.shield_socks5', loc, data_dir=data_dir)
    else:
        shield = i18n.t('sb.shield_clear', loc, data_dir=data_dir)

    att_key = f"att.{att.get('status')}" if att.get('status') in ('cross_verified', 'single_witness', 'unverified') else 'att.unverified'
    att_label = i18n.t(att_key, loc, data_dir=data_dir)
    relay = priv.get('multihop_relay') or {}
    relay_txt = (
        f" · ⇄ {i18n.t('sb.relay_on', loc, data_dir=data_dir)} :{relay.get('port', 0)}"
        if relay.get('running') else ''
    )
    rs_txt = f"RS({el.get('rs_data_shards', 4)}+{el.get('rs_parity_shards', 2)}) #{el.get('shard_count', 0)}"
    mid_txt = f"{shield}{relay_txt} · {plat.get('system', platform_compat.SYSTEM)}/{plat.get('machine', '')} · {att_label} · {rs_txt} · {i18n.t('sb.free', loc, data_dir=data_dir)} {format_bytes(el.get('free_bytes', 0))}"
    rate_txt = f"{i18n.t('sb.rate', loc, data_dir=data_dir)} ↑{format_speed_kib(pol.get('upload_limit_kib'), loc, data_dir=data_dir)} ↓{format_speed_kib(pol.get('download_limit_kib'), loc, data_dir=data_dir)} · {i18n.t('sb.stall_retry', loc, data_dir=data_dir)} {pol.get('stall_retry_seconds', 600)}s"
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
            'news_groups': '/api/news/groups',
            'feeds': '/api/feeds',
            'i18n': '/api/i18n',
            'explorer_summary': '/api/explorer/summary',
            'explorer_catalogs': '/api/explorer/catalogs?limit=30',
        }
        for key, ep in endpoints.items():
            try:
                out[key] = self._get(ep)
            except Exception:
                out[key] = None
        return out

    def catalog_sources(self, locale='zh-CN'):
        try:
            cat = self._get('/api/catalog', timeout=15)
            return sidebar_counts(cat.get('stats'), cat.get('rows'), locale=locale)
        except Exception:
            return sidebar_counts({}, [], locale=locale)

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

    # ---- v1.3.0 Ziokt Library Reader, Netnews, Feeds & i18n Client APIs ----

    def i18n_bundle(self, locale=''):
        q = ('?lang=' + urllib.parse.quote(locale)) if locale else ''
        return self._get('/api/i18n' + q)

    def save_locale(self, locale):
        return self._post('/api/i18n', {'locale': locale}, auth=True)

    def library_books(self, query='', locale=''):
        return self._post('/api/reader', {'op': 'books', 'q': query, 'locale': locale}, auth=True)

    def reader_manifest(self, book_id):
        return self._post('/api/reader', {'op': 'manifest', 'id': book_id}, auth=True)

    def reader_chapter(self, book_id, chapter=0, offset=0, limit=12000):
        return self._post('/api/reader', {'op': 'chapter', 'id': book_id, 'chapter': int(chapter), 'offset': int(offset), 'limit': int(limit)}, auth=True)

    def reader_cover(self, book_id):
        return self._post('/api/reader', {'op': 'cover', 'id': book_id}, auth=True)

    def reader_save_progress(self, book_id, chapter=0, offset=0, total_chapters=1):
        return self._post('/api/reader', {'op': 'progress', 'id': book_id, 'chapter': int(chapter), 'offset': int(offset), 'total_chapters': int(total_chapters)}, auth=True)

    def reader_annotations(self, book_id):
        return self._post('/api/reader', {'op': 'annotations', 'id': book_id}, auth=True)

    def reader_save_bookmark(self, book_id, chapter=0, label='', quote=''):
        return self._post('/api/reader', {'op': 'bookmark_save', 'id': book_id, 'chapter': int(chapter), 'label': label, 'quote': quote}, auth=True)

    def reader_save_note(self, book_id, text_val, chapter=0, quote=''):
        return self._post('/api/reader', {'op': 'note_save', 'id': book_id, 'text': text_val, 'chapter': int(chapter), 'quote': quote}, auth=True)

    def reader_collection_manage(self, action, collection_id='', name='', book_id=''):
        return self._post('/api/reader', {'op': 'collection_manage', 'action': action, 'collection_id': collection_id, 'name': name, 'book_id': book_id}, auth=True)

    def news_groups(self):
        return self._get('/api/news/groups')

    def news_create_group(self, name, description=''):
        return self._post('/api/news', {'op': 'create_group', 'name': name, 'description': description}, auth=True)

    def news_articles(self, group='saveanna.general', limit=100):
        if self.admin_key:
            return self._post('/api/news', {'op': 'articles', 'group': group, 'limit': int(limit)}, auth=True)
        return self._get('/api/news/articles?group=' + urllib.parse.quote(group))

    def news_article(self, message_id, mark_read=True):
        if self.admin_key:
            return self._post('/api/news', {'op': 'article', 'id': message_id, 'mark_read': bool(mark_read)}, auth=True)
        return self._get('/api/news/article?id=' + urllib.parse.quote(message_id))

    def news_post(self, groups, subject, body, sender='volunteer@saveanna.ziokt', references=None, attach_book_ids=None):
        if isinstance(groups, str):
            groups = [g.strip() for g in groups.split(',') if g.strip()]
        return self._post('/api/news', {
            'op': 'post',
            'groups': groups,
            'subject': subject,
            'body': body,
            'sender': sender,
            'references': references or [],
            'attach_book_ids': attach_book_ids or [],
        }, auth=True)

    def news_toggle_nntp(self, start=True, port=8119):
        return self._post('/api/news', {'op': 'nntp_start' if start else 'nntp_stop', 'port': int(port)}, auth=True)

    def feeds_directory(self):
        return self._get('/api/feeds')

    def feeds_local_json(self, source='all', group=''):
        q = ('?group=' + urllib.parse.quote(group)) if group else ''
        return self._get(f'/feeds/{source}.json{q}')

    def feeds_subscribe(self, url, title=''):
        return self._post('/api/feeds', {'op': 'subscribe', 'url': url, 'title': title}, auth=True)

    def feeds_pull(self, target):
        return self._post('/api/feeds', {'op': 'pull', 'target': target}, auth=True)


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
