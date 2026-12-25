from __future__ import annotations
"""Federated Community View: Multi-Instance M:N Native Aggregator & Hardened Web UI (Ziokt v1.5.1).

Key v1.5.1 upgrades:
  - Full 1:N / M:N multi-instance support: renders arbitrary multiple instances of the same service_type
    (e.g. multiple ETP Forums, multiple Netnews groups, multiple Corium custom on-chain templates,
    plus `ext:*` custom services) via `service_instances` while retaining backward-compatible `services[stype]`.
  - Displays verifiable relationship badges (`exclusive_owner`, `co_managed`, `authorized_use`, `referenced`)
    and bilateral counter-signature verification status (`bilateral_verified: true/false`).
  - Local Corium DB path allowlist hardening (`allowed_local_db_roots`): prevents untrusted declarations
    from reading arbitrary local filesystem paths via `corium-*-db://` URIs.
  - Dynamic introspection for ANY Corium on-chain custom governance template (`corium_custom_template`).
"""
from concurrent.futures import ThreadPoolExecutor
from html import escape
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import urllib.error
import urllib.request

from . import __version__
from .cross_app_governance import CrossAppGovernanceEngine, get_policy_matrix
from .federated_declaration import (
    DeclarationRegistry,
    SERVICE_TYPES,
    service_instance_key,
)


SERVICE_LABELS = {
    'etp_forum': 'ETP Forum',
    'netnews': 'Netnews',
    'watchat': 'WATChat',
    'shadow_chat': 'Shadow Chat (Shadow6)',
    'mail': 'Mail',
    'corium_assets': 'Corium Assets & Market',
    'corium_vault_chain': 'Corium Personal Vault Chain S',
    'corium_forum': 'Corium Native Forum',
    'corium_cooperative': 'Corium Cooperative',
    'corium_nns': 'Corium NNS',
    'corium_openci': 'Corium OpenCI',
    'corium_governance': 'Corium On-Chain Governance',
    'corium_custom_template': 'Corium Custom App Template',
    'ziokt_community': 'Ziokt Community',
    'ziokt_library_site': 'Ziokt Library & Site',
}

SERVICE_GROUPS = (
    ('通信与讨论入口（Messaging & Forums）', ('etp_forum', 'netnews', 'watchat', 'shadow_chat', 'mail')),
    ('Corium 原生链、内部社区与自定义模板（Corium Native Systems）', (
        'corium_assets', 'corium_vault_chain', 'corium_forum', 'corium_cooperative',
        'corium_nns', 'corium_openci', 'corium_governance', 'corium_custom_template',
    )),
    ('Ziokt 自治社区、内容出版与扩展服务（Ziokt & Extensions）', ('ziokt_community', 'ziokt_library_site')),
)

LOCAL_DB_PREFIXES = {
    'corium_assets': 'corium-db://',
    'corium_vault_chain': 'corium-vault-db://',
    'corium_forum': 'corium-forum-db://',
    'corium_cooperative': 'corium-coop-db://',
    'corium_nns': 'corium-nns-db://',
    'corium_openci': 'corium-openci-db://',
    'corium_governance': 'corium-gov-db://',
    'corium_custom_template': 'corium-template-db://',
}

_CORIUM_CORE_TABLES = {
    'blocks', 'transactions', 'bridge_locks', 'bridge_clients', 'bridge_receipts', 'bridge_title_heads',
    'zkn_tokens', 'zkc_editions', 'zkc_owners', 'cooperative_registry', 'cooperative_asset_nonces',
    'cooperative_note_controls', 'nomen_domains', 'dns_records', 'active_app_templates', 'sqlite_sequence',
}


def _http_fetch_native(endpoint: str, service_type: str, service_id: str, native_auth: dict | None, timeout: float = 3.0) -> dict:
    headers = {
        'Accept': 'application/json',
        'X-Ziokt-Native-Service': service_type,
        'X-Ziokt-Service-Id': service_id,
    }
    if isinstance(native_auth, dict):
        if native_auth.get('bearer_token'):
            headers['Authorization'] = f'Bearer {native_auth["bearer_token"]}'
        if native_auth.get('native_key_id'):
            headers['X-Native-Key-Id'] = str(native_auth['native_key_id'])
        if native_auth.get('native_signature'):
            headers['X-Native-Signature'] = str(native_auth['native_signature'])
        if native_auth.get('shadow6_peer_id'):
            headers['X-Shadow6-Peer-Id'] = str(native_auth['shadow6_peer_id'])

    req = urllib.request.Request(endpoint, headers=headers, method='GET')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(262144).decode('utf-8')
            data = json.loads(raw) if raw.strip() else {}
            return {
                'service_type': service_type,
                'service_id': service_id,
                'endpoint': endpoint,
                'auth_mode': 'native',
                'auth_status': 'authenticated' if native_auth else 'public_readonly',
                'reachable': True,
                'http_status': resp.status,
                'data': data,
            }
    except urllib.error.HTTPError as exc:
        return {
            'service_type': service_type,
            'service_id': service_id,
            'endpoint': endpoint,
            'auth_mode': 'native',
            'auth_status': 'unauthorized' if exc.code in (401, 403) else f'http_{exc.code}',
            'reachable': True,
            'http_status': exc.code,
            'error': str(exc.reason),
            'data': None,
        }
    except Exception as exc:
        return {
            'service_type': service_type,
            'service_id': service_id,
            'endpoint': endpoint,
            'auth_mode': 'native',
            'auth_status': 'unreachable',
            'reachable': False,
            'error': str(exc),
            'data': None,
        }


def _table_exists(db: sqlite3.Connection, name: str) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _is_path_allowed(candidate: Path, allowed_roots: list[Path | str] | None) -> bool:
    """Strictly enforce realpath containment inside operator-approved local DB root directories."""
    if not allowed_roots:
        return False
    try:
        resolved = candidate.resolve(strict=False)
        for root in allowed_roots:
            root_res = Path(root).resolve(strict=False)
            if resolved == root_res or root_res in resolved.parents:
                return True
    except OSError:
        return False
    return False


def _fetch_corium_local_db(
    service_type: str,
    prefix: str,
    endpoint: str,
    service_id: str,
    native_auth: dict | None,
    allowed_local_db_roots: list[Path | str] | None = None,
    template_pkg_id: str | None = None,
) -> dict:
    """Read native Corium SQLite state ONLY when path is within operator-approved `allowed_local_db_roots`."""
    db_path = Path(endpoint[len(prefix):])
    if not _is_path_allowed(db_path, allowed_local_db_roots):
        return {
            'service_type': service_type,
            'service_id': service_id,
            'endpoint': endpoint,
            'auth_mode': 'native',
            'auth_status': 'local_path_denied',
            'reachable': False,
            'error': 'local Corium DB reading denied by default (path not in allowed_local_db_roots)',
            'data': None,
        }
    if not db_path.exists():
        return {
            'service_type': service_type,
            'service_id': service_id,
            'endpoint': endpoint,
            'auth_mode': 'native',
            'auth_status': 'unreachable',
            'reachable': False,
            'error': f'Corium DB not found: {db_path}',
            'data': None,
        }
    with sqlite3.connect(db_path) as db:
        if service_type in ('corium_assets', 'corium_vault_chain'):
            height_row = db.execute('SELECT MAX(height) FROM blocks').fetchone() if _table_exists(db, 'blocks') else None
            titles = [r[0] for r in db.execute('SELECT asset_id FROM bridge_title_heads ORDER BY asset_id LIMIT 64').fetchall()] if _table_exists(db, 'bridge_title_heads') else []
            orders = [
                {'order_digest': od, 'asset_id': aid, 'status': st}
                for od, aid, st in db.execute('SELECT order_digest, asset_id, status FROM sovereign_market_orders ORDER BY open_height DESC LIMIT 64').fetchall()
            ] if _table_exists(db, 'sovereign_market_orders') else []
            data = {
                'height': int(height_row[0]) if height_row and height_row[0] is not None else 0,
                'titles_count': len(titles),
                'titles': titles,
                'orders_count': len(orders),
                'orders': orders,
            }
        elif service_type == 'corium_forum':
            posts_count = db.execute('SELECT COUNT(*) FROM posts').fetchone()[0] if _table_exists(db, 'posts') else 0
            recent = []
            if _table_exists(db, 'posts'):
                cols = [r[1] for r in db.execute('PRAGMA table_info(posts)').fetchall()]
                sel = ', '.join(c for c in ('id', 'title', 'author', 'board') if c in cols) or '*'
                for row in db.execute(f'SELECT {sel} FROM posts ORDER BY rowid DESC LIMIT 10').fetchall():
                    recent.append(list(row))
            data = {'posts_count': int(posts_count), 'recent_posts': recent}
        elif service_type == 'corium_cooperative':
            reg_row = db.execute('SELECT state, height FROM cooperative_registry WHERE id=1').fetchone() if _table_exists(db, 'cooperative_registry') else None
            nonces = db.execute('SELECT COUNT(*) FROM cooperative_asset_nonces').fetchone()[0] if _table_exists(db, 'cooperative_asset_nonces') else 0
            data = {
                'registry_present': reg_row is not None,
                'registry_height': int(reg_row[1]) if reg_row and reg_row[1] is not None else 0,
                'cooperatives_tracked': int(nonces),
            }
        elif service_type == 'corium_nns':
            domains = []
            for tbl in ('nomen_domains', 'dns_records'):
                if _table_exists(db, tbl):
                    domains.extend(r[0] for r in db.execute(f'SELECT * FROM {tbl} LIMIT 32').fetchall())
            data = {'records_count': len(domains), 'sample_records': domains[:10]}
        elif service_type in ('corium_openci', 'corium_governance'):
            templates = []
            if _table_exists(db, 'active_app_templates'):
                for r in db.execute('SELECT template_name, pkg_id FROM active_app_templates ORDER BY template_name LIMIT 64').fetchall():
                    templates.append({'template_name': r[0], 'pkg_id': r[1]})
            proposals_count = db.execute('SELECT COUNT(*) FROM proposals').fetchone()[0] if _table_exists(db, 'proposals') else 0
            data = {
                'active_templates_count': len(templates),
                'active_templates': templates,
                'proposals_count': int(proposals_count),
            }
        elif service_type == 'corium_custom_template':
            # Dynamically introspect ANY governance-activated Corium custom template & its custom tables!
            matched_templates = []
            if _table_exists(db, 'active_app_templates'):
                rows = db.execute('SELECT template_name, pkg_id FROM active_app_templates ORDER BY template_name').fetchall()
                for tname, pkg_id in rows:
                    if template_pkg_id is None or pkg_id == template_pkg_id or tname == service_id:
                        matched_templates.append({'template_name': tname, 'pkg_id': pkg_id})
            custom_tables = {}
            for (tname,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
                if tname not in _CORIUM_CORE_TABLES and not tname.startswith('sqlite_') and re.fullmatch(r'[A-Za-z0-9_]+', tname):
                    cnt = db.execute(f'SELECT COUNT(*) FROM "{tname}"').fetchone()[0]
                    custom_tables[tname] = int(cnt)
            data = {
                'requested_pkg_id': template_pkg_id,
                'matched_templates': matched_templates,
                'custom_tables': custom_tables,
            }
        else:
            data = {}
    return {
        'service_type': service_type,
        'service_id': service_id,
        'endpoint': endpoint,
        'auth_mode': 'native',
        'auth_status': 'authenticated' if native_auth else 'native_local_readonly',
        'reachable': True,
        'data': data,
    }


def build_community_view(
    registry: DeclarationRegistry,
    community_id: str,
    native_credentials: dict[str, dict] | None = None,
    governance: CrossAppGovernanceEngine | None = None,
    timeout: float = 3.0,
    allowed_local_db_roots: list[Path | str] | None = None,
) -> dict:
    """Assemble a verified multi-instance federated community view calling each bound native service independently.

    Credentials lookup order for each service instance (strict isolation, never shared across unrelated services):
      1. `native_credentials[f"{service_type}::{service_id}"]` (exact per-instance credential)
      2. `native_credentials[service_type]` (per-service-type fallback credential)
    """
    decl = registry.get(community_id)
    if not decl:
        raise ValueError(f'community declaration not found: {community_id}')
    if decl['state'] != 'active':
        return {
            'schema': 'ziokt.federated-community-view.v2',
            'community_id': community_id,
            'state': decl['state'],
            'grants_execution_authority': False,
            'display_name': decl['statement']['display_name'],
            'services': {},
            'service_instances': [],
            'error': f'declaration is {decl["state"]}; native service fetching disabled',
        }

    creds = native_credentials or {}
    stmt = decl['statement']

    def _fetch_one(entry: dict) -> dict:
        stype = entry['service_type']
        ep = entry['endpoint']
        sid = entry['service_id']
        inst_key = service_instance_key(entry)
        svc_cred = creds.get(inst_key) if inst_key in creds else creds.get(stype)
        prefix = LOCAL_DB_PREFIXES.get(stype)
        if prefix and ep.startswith(prefix):
            res = _fetch_corium_local_db(
                stype, prefix, ep, sid, svc_cred,
                allowed_local_db_roots=allowed_local_db_roots,
                template_pkg_id=entry.get('template_pkg_id'),
            )
        else:
            res = _http_fetch_native(ep, stype, sid, svc_cred, timeout=timeout)
        res['instance_key'] = inst_key
        res['label'] = entry.get('label') or SERVICE_LABELS.get(stype, stype)
        res['relation'] = entry.get('relation', 'exclusive_owner')
        res['bilateral_verified'] = entry.get('service_counter_proof') is not None
        if entry.get('template_pkg_id'):
            res['template_pkg_id'] = entry['template_pkg_id']
        return res

    entries = stmt['services']
    if len(entries) > 1:
        with ThreadPoolExecutor(max_workers=min(8, len(entries))) as pool:
            service_instances = list(pool.map(_fetch_one, entries))
    else:
        service_instances = [_fetch_one(e) for e in entries]

    services_first: dict[str, dict] = {}
    for res in service_instances:
        if res['service_type'] not in services_first:
            services_first[res['service_type']] = res

    view = {
        'schema': 'ziokt.federated-community-view.v2',
        'community_id': community_id,
        'display_name': stmt['display_name'],
        'network': stmt['network'],
        'revision': decl['revision'],
        'head': decl['head'],
        'state': decl['state'],
        'grants_execution_authority': False,
        'declared_service_count': len(stmt['services']),
        'services': services_first,
        'service_instances': service_instances,
        'community_relations': stmt.get('community_relations', []),
    }
    if governance is not None:
        view['governance'] = governance.summary(community_id)
    return view


def render_community_view_html(view: dict) -> str:
    """Render a zero-CDN, grouped multi-instance HTML dashboard with relation & bilateral-proof badges."""
    title = escape(str(view.get('display_name', 'Federated Community')))
    cid = escape(str(view.get('community_id', '')))
    state = escape(str(view.get('state', 'unknown')))
    rev = escape(str(view.get('revision', '-')))
    instances = view.get('service_instances', [])

    def _card(svc: dict) -> str:
        stype = svc['service_type']
        status = escape(str(svc.get('auth_status', 'unknown')))
        rel = escape(str(svc.get('relation', 'exclusive_owner')))
        bilat = 'bilateral' if svc.get('bilateral_verified') else 'unilateral'
        ep = escape(str(svc.get('endpoint', '')))
        sid = escape(str(svc.get('service_id', '')))
        body_json = escape(json.dumps(svc.get('data'), ensure_ascii=False, indent=2)) if svc.get('data') is not None else escape(str(svc.get('error', 'No data')))
        ok_cls = 'ok' if svc.get('reachable') and status in ('authenticated', 'public_readonly', 'native_local_readonly') else 'warn'
        return (
            f'<section class="card" data-service="{escape(stype)}" data-instance="{escape(svc.get("instance_key", sid))}">'
            f'<div class="card-head"><h3>{escape(svc.get("label", SERVICE_LABELS.get(stype, stype)))}</h3>'
            f'<span class="badge {ok_cls}">native: {status}</span></div>'
            f'<div class="meta"><span class="pill">{rel}</span><span class="pill">{bilat}</span>'
            f'ID: <code>{sid}</code> · Endpoint: <code>{ep}</code></div>'
            f'<pre class="payload">{body_json}</pre></section>'
        )

    sections_html = []
    assigned = set()
    for group_title, stypes in SERVICE_GROUPS:
        cards = []
        for idx, svc in enumerate(instances):
            if svc['service_type'] in stypes:
                cards.append(_card(svc))
                assigned.add(idx)
        if cards:
            sections_html.append(f'<h2 class="group-title">{escape(group_title)}</h2><div class="grid">{"".join(cards)}</div>')

    ext_cards = [_card(svc) for idx, svc in enumerate(instances) if idx not in assigned]
    if ext_cards:
        sections_html.append(f'<h2 class="group-title">自定义扩展服务（Extensible Services）</h2><div class="grid">{"".join(ext_cards)}</div>')

    gov = view.get('governance')
    gov_html = ''
    if gov:
        tiers = gov['policy_tiers']
        gov_html = (
            f'<section class="gov"><h2>跨应用治理状态（Cross-App Governance）</h2>'
            f'<p>允许委托操作：{tiers["delegatable"]} 项 · 必须原系统确认：{tiers["native_confirmation_required"]} 项 · '
            f'人工冲突类型：{tiers["manual_conflict_types"]} 类 · 当前待人工处理冲突：'
            f'{sum(1 for c in gov["manual_conflicts"] if c["status"] == "escalated_manual")} 条</p></section>'
        )

    return f'''<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — Ziokt v{__version__} 联邦社区多实例视图</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;}}
.wrap{{max-width:1200px;margin:0 auto;}}
header{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:18px 22px;margin-bottom:20px;}}
header h1{{margin:0 0 8px 0;font-size:22px;}}
.group-title{{font-size:15px;color:#93c5fd;margin:20px 0 10px 0;}}
.meta{{color:#94a3b8;font-size:12px;word-break:break-all;margin-bottom:6px;}}
.pill{{display:inline-block;padding:2px 8px;border-radius:999px;background:#334155;font-size:11px;margin-right:6px;}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px;}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:14px;}}
.card-head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;}}
.card-head h3{{margin:0;font-size:15px;}}
.badge{{font-size:11px;padding:3px 8px;border-radius:6px;background:#334155;}}
.badge.ok{{background:#065f46;color:#a7f3d0;}}
.badge.warn{{background:#7c2d12;color:#fed7aa;}}
pre.payload{{background:#0b1220;border:1px solid #1e293b;border-radius:8px;padding:10px;font-size:12px;overflow:auto;max-height:200px;}}
.gov{{margin-top:22px;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:16px;}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <h1>{title}</h1>
  <div>
    <span class="pill">state: {state}</span>
    <span class="pill">rev: {rev}</span>
    <span class="pill">instances: {len(instances)}</span>
    <span class="pill">grants_execution_authority: false</span>
  </div>
  <div class="meta">Community ID: <code>{cid}</code></div>
</header>
{''.join(sections_html)}
{gov_html}
</div>
</body>
</html>'''


def make_community_view_server(
    host: str,
    port: int,
    registry: DeclarationRegistry,
    native_credentials: dict[str, dict] | None = None,
    governance: CrossAppGovernanceEngine | None = None,
    allowed_local_db_roots: list[Path | str] | None = None,
) -> ThreadingHTTPServer:
    """Create a live HTTP server exposing both JSON API and zero-CDN HTML UI for M:N federated communities."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        server_version = 'Ziokt'
        sys_version = ''

        def version_string(self):
            return 'Ziokt'

        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split('?', 1)[0]
            if path == '/api/policy':
                self._send(200, json.dumps(get_policy_matrix(), ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8')
                return
            if path == '/api/communities':
                self._send(200, json.dumps({'items': registry.list()}, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8')
                return
            if path.startswith('/api/community/') and path.endswith('/view'):
                cid = path[len('/api/community/'):-len('/view')].strip('/')
                try:
                    view = build_community_view(
                        registry, cid, native_credentials=native_credentials,
                        governance=governance, allowed_local_db_roots=allowed_local_db_roots,
                    )
                    self._send(200, json.dumps(view, ensure_ascii=False).encode('utf-8'), 'application/json; charset=utf-8')
                except ValueError as exc:
                    self._send(404, json.dumps({'error': str(exc)}).encode('utf-8'), 'application/json; charset=utf-8')
                return
            if path.startswith('/community/'):
                cid = path[len('/community/'):].strip('/')
                try:
                    view = build_community_view(
                        registry, cid, native_credentials=native_credentials,
                        governance=governance, allowed_local_db_roots=allowed_local_db_roots,
                    )
                    self._send(200, render_community_view_html(view).encode('utf-8'), 'text/html; charset=utf-8')
                except ValueError as exc:
                    self._send(404, f'<h1>Not Found</h1><p>{escape(str(exc))}</p>'.encode('utf-8'), 'text/html; charset=utf-8')
                return
            self._send(404, b'{"error":"not_found"}', 'application/json; charset=utf-8')

    return ThreadingHTTPServer((host, port), Handler)
