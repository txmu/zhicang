"""Bounded site inventory. A route, a publication and a process are separate evidence."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
from collections import Counter
from contextlib import closing
from itertools import islice
from pathlib import Path
import re
import sqlite3
import os
import stat
import time
from urllib.parse import urlsplit

from .gateway_store import MAX_CHUNK, digest_ok
from .naming import LABEL, split_name
from .protocol import ProtocolError, strict_json
from .static_site import cs_content, cs_resolve

WINDOW = 128
INVENTORY_MANIFEST_MAX = 1024 * 1024
INVENTORY_BYTES_MAX = capacity("SITE_HUB_INVENTORY_BYTES_MAX", 16 * 1024 * 1024)
STATES = ('bundled', 'published', 'running', 'manifest_only')
SITE_TYPES = {
    'lapp': 'LiquiDApp',
    'corium-dapp': 'Corium DApp and native DApp engines',
    'corium-portal': 'Corium default portal',
    'native-nns-static': 'Corium NNS static sites',
    'delegated-zdns-static': 'Ziokt and component-owned ZDNS sites',
    'static-artifact': 'Local static publications and mirrors (HTML, Wiki, MkDocs, Markdown, Cent, Hugo, Hexo)',
    'site-publisher': 'Versioned Ziokt SitePublisher',
    'community-site': 'Signed Community Wiki/Forum site exports',
    'managed-dynamic-zsa': 'Managed dynamic ZSA',
    'cent': 'Cent static and dynamic websites',
    'gateway-ui': 'Ziokt Web UI, Social Hub, Bin Hub and Site Hub',
    'component-service': 'Configured component and companion Web services',
    'declared-site': 'Public site declarations',
}


def site(ident, name, kind, state, source, *, links=None, **metadata):
    return dict(id=ident, name=name, kind=kind, state=state, source=source,
                links=links or {}, **metadata)


def describe(gateway):
    suffix = '/gateway-assets/gui/'
    origin = gateway.config.get('corium_public_origin') or ''
    if origin:
        try:
            parsed = urlsplit(origin)
            loopback = parsed.hostname in ('127.0.0.1', 'localhost', '::1')
            if (not isinstance(origin, str) or len(origin) > 2048 or any(ord(ch) < 33 for ch in origin)
                    or parsed.scheme not in (('https', 'http') if loopback else ('https',))
                    or not parsed.hostname or parsed.username is not None or parsed.password is not None
                    or parsed.path not in ('', '/') or parsed.query or parsed.fragment
                    or parsed.port == 0):
                origin = ''
        except (ValueError, TypeError, AttributeError):
            origin = ''
    corium = origin.rstrip('/') or None
    rows = []
    if gateway.dapp_enabled:
        for page in gateway.dapp.PAGES:
            path = '/app/' + page
            links = {'ziokt': path}
            if corium is not None:
                links['corium'] = corium + path
            rows.append(site('builtin:corium:' + page, 'Corium · ' + page, 'corium-dapp',
                             'bundled', 'distribution', links=links))
    for name in getattr(gateway, 'lapp_public', {}):
        rows.append(site('lapp:' + name, name, 'lapp', 'published', 'liquid', links={'ziokt': '/lapp/' + name}))
    portal = '/gateway-assets/default-portal.html'
    links = {'ziokt': portal}
    if corium is not None:
        links['corium'] = corium + portal
    rows.append(site('builtin:portal', 'Corium Portal', 'corium-portal', 'bundled', 'distribution', links=links))
    for page, title in [('index', 'Ziokt Web UI'), ('social', 'Social Hub / Bin Hub'), ('site', 'Site Hub'),
                        ('packages', 'Package Hub'), ('assurance', 'Ziokt Assurance'), ('lithium', 'Lithium 工作台')]:
        rows.append(site('builtin:ui:' + page, title, 'gateway-ui', 'bundled',
                         'distribution', links={'ziokt': suffix + page + '.html'}))
    rows.append(site('builtin:ui:dcpm-compute', 'DCPM / SCPU Compute', 'gateway-ui', 'bundled', 'distribution', links={'ziokt': suffix + 'dcpm-compute.html'}))
    from .builtin_zsa import catalog
    for app in catalog():
        rows.append(site('builtin:zsa:' + app['app_id'], 'Cent', 'cent', 'bundled', 'distribution',
                         version=app['version']))
    return rows, corium


def local_get(directory, digest):
    if not digest_ok(digest):
        raise ValueError('invalid local site digest')
    return read_local(directory / digest, MAX_CHUNK)


def read_local(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError('local site input exceeds budget')
        raw = source.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError('local site input exceeds budget')
        return raw


def static_manifest(digest, get, maximum=INVENTORY_MANIFEST_MAX):
    raw = cs_content(digest, get, maximum=maximum)
    manifest = strict_json(raw, maximum)
    if not isinstance(manifest, dict) or 'ziokt_naming' in manifest:
        raise ValueError('standalone static site manifest required')
    filename, reference, status = cs_resolve(manifest, '')
    if status != 200 or not isinstance(reference, str) or not digest_ok(reference.removeprefix('sha256:')):
        raise ValueError('static entrypoint required')
    return manifest


def collect(gateway):
    rows, corium = describe(gateway)
    coverage = {'distribution': 'complete'}
    config = gateway.config
    objects = Path(config['objects'])
    remaining_bytes = INVENTORY_BYTES_MAX
    def fetch(digest):
        # Inventory never triggers peer fetching. The normal serving route still can.
        nonlocal remaining_bytes
        if remaining_bytes <= 0 or not digest_ok(digest):
            raise ValueError('inventory object budget')
        limit = min(remaining_bytes, INVENTORY_MANIFEST_MAX)
        raw = read_local(objects / digest, limit)
        remaining_bytes -= len(raw)
        return raw
    def optional(source, reader):
        try:
            entries, complete = reader()
            coverage[source] = 'complete' if complete else 'partial'
            rows.extend(entries)
        except FileNotFoundError:
            coverage[source] = 'unconfigured'
        except (OSError, sqlite3.Error, ValueError, ProtocolError, TypeError, KeyError):
            coverage[source] = 'unavailable'

    def nns():
        from .naming_corium import CoriumNames, readonly
        view = gateway.sites.networks.view() if gateway.sites.networks else None
        native = view.sources.get('corium') if view else None
        if not isinstance(native, CoriumNames):
            raise FileNotFoundError()
        with closing(readonly(native.forum_db)) as db:
            candidates = db.execute('SELECT domain_name, target_hash FROM nns_records ORDER BY domain_name LIMIT ?',
                                    (WINDOW + 1,)).fetchall()
        entries, complete = [], len(candidates) <= WINDOW
        delegation_budget = WINDOW
        for name, digest in candidates[:WINDOW]:
            if not LABEL.fullmatch(name) or not digest_ok(digest):
                continue
            try:
                target = native(name, site=True, fetch=fetch)
                manifest = target['manifest']
                if not isinstance(manifest, dict) or target['target'] != digest:
                    complete = False
                    continue
                if 'ziokt_naming' in manifest:
                    naming = native.naming(target)
                    suffixes = naming['published_suffixes']
                    delegations = naming['delegations']
                    if (not isinstance(suffixes, list) or len(suffixes) > 32
                            or not isinstance(delegations, dict) or len(delegations) > 128):
                        raise ValueError('bounded naming inventory')
                    for suffix in sorted(set(suffixes)):
                        for domain in delegations:
                            if len(entries) >= WINDOW or delegation_budget <= 0:
                                return entries, False
                            delegation_budget -= 1
                            try:
                                canonical, authority, root, children = split_name(domain + '.' + suffix)
                                if authority != 'corium' or root != name:
                                    continue
                                verified = view._resolve_record(canonical, authority, root, children,
                                                                naming, 'corium', False)
                                service = verified['service']
                                if not service or service['access'] != 'public':
                                    continue
                                reference = service['object'].removeprefix('sha256:')
                                static_manifest(reference, fetch)
                                canonical_path, canonical_suffix = canonical.rsplit('.', 1)
                                entries.append(site('zdns:' + canonical, canonical, 'delegated-zdns-static',
                                                    'published', 'corium-nns',
                                                    links={'ziokt': f'/{canonical_suffix}/{canonical_path}/'},
                                                    manifest=reference))
                            except (ValueError, FileNotFoundError, ProtocolError, TypeError, KeyError):
                                complete = False
                elif isinstance(manifest.get('gateway_app'), dict):
                    app = manifest['gateway_app']
                    if app.get('engine', 'built-in') == 'built-in' and not digest_ok(app.get('entrypoint')):
                        continue
                    links = {}
                    if corium is not None and config.get('corium_published_dapps', False) is True:
                        if gateway.dapp is None or not gateway.dapp.route('/app/' + name):
                            links['corium'] = corium + '/app/' + name
                    entries.append(site('nns:dapp:' + name, name + '.corix', 'corium-dapp', 'published',
                                        'corium-nns', links=links, manifest=digest))
                elif isinstance(manifest.get('files'), dict):
                    _, ref, status = cs_resolve(manifest, '')
                    if status != 200 or not isinstance(ref, str) or not digest_ok(ref.removeprefix('sha256:')):
                        continue
                    links = {'ziokt': '/corix/' + name + '/'}
                    if corium is not None:
                        links['corium'] = corium + '/nns/' + name + '/'
                    entries.append(site('nns:static:' + name, name + '.corix', 'native-nns-static',
                                        'published', 'corium-nns', links=links, manifest=digest))
            except (ValueError, FileNotFoundError, ProtocolError, TypeError, KeyError):
                complete = False
        return entries, complete

    def publications():
        entries = []
        records, complete = publication_records(gateway)
        for (_, digest), (path, doc) in records.items():
            try:
                manifest = static_manifest(digest, fetch)
                entries.append(site('publication:' + path.stem, doc.get('name') or path.stem,
                                    'cent' if doc.get('generator') == 'cent' else 'static-artifact',
                                    'published', 'local-publication', manifest=digest,
                                    file_count=len(manifest['files']), links={'ziokt': '/site/' + path.stem + '/' + digest + '/'}))
            except (OSError, ValueError, ProtocolError, TypeError, KeyError):
                complete = False
        return entries, complete

    def hosted():
        manager = gateway._hosting
        if manager is None:
            return [], True
        apps = manager.site_inventory(WINDOW + 1)
        return [site('hosting:' + app['domain'], app['domain'],
                     'cent' if app['app_id'] == 'cent' else 'managed-dynamic-zsa',
                     'running' if app['status'] == 'running' else 'manifest_only', 'managed-hosting',
                     version=app['version'], runtime=app['status'],
                     links={'ziokt': ('https://' + app['public_host'] + '/') if app['public_host']
                            else '/app/' + app['domain'] + '/'} if app['status'] == 'running' else {})
                for app in apps[:WINDOW]], len(apps) <= WINDOW

    def declarations():
        entries = config.get('site_declarations', [])
        if not isinstance(entries, list) or len(entries) > WINDOW:
            raise ValueError('bounded public declarations required')
        return [site('declaration:' + entry['id'], entry['name'], entry.get('kind','declared-site'),
                     'manifest_only', 'operator-declaration')
                for entry in validate_declarations(entries)], True

    optional('corium-nns', nns)
    # This registry can contain local-only sites. Its inclusion is an explicit public opt-in.
    if config.get('site_publications_public', False) is True:
        optional('local-publication', publications)
    else:
        coverage['local-publication'] = 'operator-only'
    optional('managed-hosting', hosted)
    optional('operator-declaration', declarations)
    for label, url in gateway.service_endpoints.items():
        if label not in {'mcp', 'nntp'} and urlsplit(url).scheme in {'https', 'http'}:
            rows.append(site('endpoint:' + label, label, 'component-service', 'manifest_only',
                             'public-endpoints', links={'external': url}))
    if config.get('site_names'):
        optional('component-zdns', lambda: component_sites(gateway, config['site_names'], fetch))
    else:
        coverage['component-zdns'] = 'unconfigured'
    coverage['versioned-site-publisher'] = 'account-scoped'
    coverage['community-site'] = 'account-scoped'
    if gateway.service_endpoints:
        coverage['public-endpoints'] = 'complete'
    return rows, coverage


def validate_declarations(rows):
    seen = set()
    for row in rows:
        if (not isinstance(row, dict) or set(row) - {'id', 'name', 'kind'}
                or not isinstance(row.get('id'), str) or not LABEL.fullmatch(row['id'])
                or not isinstance(row.get('name'), str) or not 1 <= len(row['name']) <= 160
                or row.get('kind', 'declared-site') not in SITE_TYPES or row['id'] in seen):
            raise ValueError('invalid site declaration')
        seen.add(row['id'])
        yield row


def validate_query(*, query='', state='', kind='', limit=50, offset=0):
    if (not isinstance(query, str) or len(query) > 160 or state not in ('', *STATES)
            or kind not in ('', *SITE_TYPES) or type(limit) is not int or not 1 <= limit <= 100
            or type(offset) is not int or not 0 <= offset <= 100000):
        raise ValueError('site query bounds')


def summarize(rows, coverage, *, query='', state='', kind='', limit=50, offset=0):
    validate_query(query=query, state=state, kind=kind, limit=limit, offset=offset)
    needle = query.casefold()
    unique = {row['id']: row for row in rows}
    found = sorted((row for row in unique.values() if (not state or row['state'] == state)
                    and (not kind or row['kind'] == kind)
                    and (not needle or needle in (row['name'] + ' ' + row['id']).casefold())),
                   key=lambda row: (STATES.index(row['state']), row['name'].casefold(), row['id']))
    return {'schema': 'ziokt.site-hub.v1', 'items': found[offset:offset + limit],
            'statistics': {'sites': len(found), 'states': dict.fromkeys(STATES, 0) | dict(Counter(r['state'] for r in found)),
                           'types': dict(Counter(r['kind'] for r in found)),
                           'distinct_manifests': len({r['manifest'] for r in found if r.get('manifest')})},
            'next_offset': offset + limit if offset + limit < len(found) else None,
            'sources': coverage, 'types': SITE_TYPES, 'scope': 'observed-node-inventory'}


def publication_records(gateway, *, public_only=True):
    folder = Path(gateway.config.get('site_publications_dir') or gateway._hosting_paths()[1].parent / 'published')
    if not folder.is_dir():
        raise FileNotFoundError()
    paths = sorted(islice(folder.iterdir(), WINDOW + 1))
    records, complete = {}, len(paths) <= WINDOW
    remaining = INVENTORY_BYTES_MAX
    for path in paths[:WINDOW]:
        if (path.suffix != '.json' or path.is_symlink()
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', path.stem)):
            continue
        if remaining <= 0:
            return records, False
        try:
            budget = min(2 * INVENTORY_MANIFEST_MAX, remaining)
            raw = read_local(path, budget)
            remaining -= len(raw)
            doc = strict_json(raw, budget)
            if (not isinstance(doc, dict) or (public_only and doc.get('public', True) is not True)
                    or doc.get('schema') not in ('ziokt.published-site.v1', 'ziokt.mirrored-site.v1')):
                continue
            digest = doc['manifest_hash']
            name = doc.get('name') or path.stem
            if (not digest_ok(digest) or not isinstance(name, str)
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name)):
                raise ValueError('invalid publication record')
            records[(path.stem, digest)] = (path, doc)
        except (OSError, ValueError, ProtocolError, TypeError, KeyError):
            complete = False
    return records, complete

def public_static(gateway, path):
    parts = path.split('/', 4)
    if len(parts) != 5:
        raise FileNotFoundError('publication not found')
    _, _, name, digest, rest = parts
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name) or not digest_ok(digest):
        raise FileNotFoundError('publication not found')
    folder = Path(gateway.config.get('site_publications_dir') or gateway._hosting_paths()[1].parent / 'published')
    record = folder / (name + '.json')
    if record.is_symlink():
        raise FileNotFoundError('publication not found')
    try:
        budget = 2 * INVENTORY_MANIFEST_MAX
        doc = strict_json(read_local(record, budget), budget)
        if (not isinstance(doc, dict) or doc.get('public', True) is not True
                or doc.get('schema') not in ('ziokt.published-site.v1', 'ziokt.mirrored-site.v1')
                or doc.get('manifest_hash') != digest):
            raise FileNotFoundError('publication not found')
    except (ValueError, OSError):
        raise FileNotFoundError('publication not found') from None

    def fetch(ref):
        return local_get(Path(gateway.config['objects']), ref)
    status, headers, body = gateway.sites.content(static_manifest(digest, fetch), rest, digest, fetch=fetch)
    headers['Cache-Control'] = 'no-store'
    return status, headers, body


def component_sites(gateway, names, fetch):
    if not isinstance(names, list) or len(names) > WINDOW:
        raise ValueError('bounded component site names required')
    rows, complete = {}, True
    if gateway.sites.networks is None:
        return [], False
    deadline = time.monotonic() + 2
    for candidate in names:
        if time.monotonic() >= deadline:
            return list(rows.values()), False
        try:
            name, component, _, _ = split_name(candidate)
            domain, suffix = name.rsplit('.', 1)
            resolved = gateway.sites.networks.resolve(name, component=component, public=False)
            service = resolved['service']
            if not service or service['access'] != 'public':
                continue
            reference = service['object'].removeprefix('sha256:')
            static_manifest(reference, fetch)
            rows[name] = site('zdns:' + name, name, 'delegated-zdns-static', 'published',
                              'component-zdns', links={'ziokt': f'/{suffix}/{domain}/'}, manifest=reference)
        except (FileNotFoundError, ValueError, TypeError, OSError, sqlite3.Error):
            complete = False
    return list(rows.values()), complete


def snapshot_rows(result, alias, system):
    allowed = {'cent', 'community-site', 'site-publisher', 'static-artifact', 'component-service', 'declared-site'}
    if system not in allowed:
        raise ValueError('unknown site snapshot system')
    projected = []
    seen = set()
    for row in result['items']:
        if (not isinstance(row, dict) or set(row) - {'id', 'name', 'manifest', 'version', 'file_count'}
                or not isinstance(row.get('id'), str) or not 1 <= len(row['id']) <= 128
                or row['id'] in seen or not isinstance(row.get('name'), str) or not 1 <= len(row['name']) <= 160
                or any(ord(ch) < 32 for ch in row['id'] + row['name'])
                or ('manifest' in row and not digest_ok(row['manifest']))
                or ('version' in row and (not isinstance(row['version'], str) or len(row['version']) > 48))
                or ('file_count' in row and (type(row['file_count']) is not int or not 0 <= row['file_count'] <= 100000))):
            raise ValueError('invalid site snapshot row')
        seen.add(row['id'])
        metadata = {key: row[key] for key in ('manifest', 'version', 'file_count') if key in row}
        projected.append(site(f'snapshot:{alias}:' + row['id'], row['name'], system, 'manifest_only', alias, **metadata))
    return projected


def account_inventory(service, principal, **query):
    from .hub_snapshot import ALIAS, read
    cfg = service.current()
    client = principal['client']
    local_db = service.root / 'sites/sites.db'
    sources = {'versioned-site-publisher': 'unconfigured'}
    rows = []
    if local_db.is_file() and not local_db.is_symlink():
        try:
            with closing(sqlite3.connect(local_db.resolve().as_uri() + '?mode=ro', uri=True, timeout=0.25)) as db:
                local = db.execute(
                    'SELECT domain, active_manifest_digest, version FROM site_publications '
                    'WHERE owner=? ORDER BY domain LIMIT ?', (client, WINDOW + 1)).fetchall()
                drafts = []
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='site_uploads' AND type='table'").fetchone():
                    drafts = db.execute(
                        'SELECT u.digest,u.title,u.version,u.file_count FROM site_uploads u '
                        'WHERE u.owner=? AND NOT EXISTS (SELECT 1 FROM site_publications p '
                        'WHERE p.owner=u.owner AND p.active_manifest_digest=u.digest) '
                        'ORDER BY u.created_at DESC,u.digest LIMIT ?', (client, WINDOW + 1)).fetchall()
            for domain, digest, version in local[:WINDOW]:
                rows.append(site('site-publisher:' + domain, domain, 'site-publisher', 'published',
                                 'versioned-site-publisher', manifest=digest.removeprefix('sha256:'), version=version))
            for digest, title, version, count in drafts[:WINDOW]:
                rows.append(site('site-upload:' + digest, title[:160], 'site-publisher', 'manifest_only',
                                 'versioned-site-publisher', manifest=digest.removeprefix('sha256:'),
                                 version=version, file_count=count))
            sources['versioned-site-publisher'] = 'complete' if max(len(local), len(drafts)) <= WINDOW else 'partial'
        except sqlite3.Error:
            sources['versioned-site-publisher'] = 'unavailable'
    community = cfg.get('content_fabric', {}).get('community', {})
    if community and 'community:read' in principal['scopes'] and 'community_files_list' in service.tools:
        result = service.call(principal, 'community_files_list', {'current': True, 'limit': 100, 'offset': 0})
        page = result.get('structuredContent', {})
        for record in page.get('items', []):
            name = record.get('proof', {}).get('payload', {}).get('key', '')
            body = record.get('body', {})
            if record.get('deleted') or not name.startswith('site-') or body.get('name') != name[5:] + '.zip':
                continue
            digest = body.get('digest', '').removeprefix('sha256:')
            rows.append(site('community:' + record['native_id'], name[5:], 'community-site', 'published',
                             'community-site', **({'manifest': digest} if digest_ok(digest) else {})))
        sources['community-site'] = ('unavailable' if result.get('isError') else
                                     'complete' if page.get('complete') else 'partial')
    # The operator may inventory local-only records via the live owner-bound Gateway.
    if service.live_gateway is not None and 'ziokt:admin' in principal['scopes']:
        gateway = service.live_gateway
        try:
            records, complete = publication_records(gateway, public_only=False)
            for (_, digest), (path, record) in records.items():
                public = (gateway.config.get('site_publications_public', False) is True
                          and record.get('public', True) is True)
                rows.append(site('local:' + path.stem, record.get('name') or path.stem,
                                 'cent' if record.get('generator') == 'cent' else 'static-artifact',
                                 'published', 'local-publication', manifest=digest,
                                 links={'ziokt': '/site/' + path.stem + '/' + digest + '/'} if public else {}))
            sources['local-publication'] = 'complete' if complete else 'partial'
        except FileNotFoundError:
            sources['local-publication'] = 'unconfigured'
        except OSError:
            sources['local-publication'] = 'unavailable'
    entries = cfg.get('site_hub', {}).get('sources', {}).get(client, {})
    if not isinstance(entries, dict) or len(entries) > 16:
        raise ValueError('bounded account site sources required')
    snapshot_count = 0
    for alias, entry in entries.items():
        if not ALIAS.fullmatch(alias) or not isinstance(entry, dict) or set(entry) != {'system', 'snapshot'}:
            raise ValueError('invalid site source')
        try:
            if entry['system'] == 'community-site' and 'community:read' not in principal['scopes']:
                raise PermissionError('Community scope required')
            result = read(entry['snapshot'], hub='site', owner=client, alias=alias, system=entry['system'])
            projected = snapshot_rows(result, alias, entry['system'])
            if len(projected) + snapshot_count > 4096:
                sources[alias] = 'deferred'
                continue
            rows.extend(projected)
            snapshot_count += len(projected)
            sources[alias] = 'complete' if result['complete'] else 'partial'
        except (OSError, ValueError, TypeError, KeyError):
            sources[alias] = 'unavailable'
    return summarize(rows, sources, **query) | {'scope': 'authorized-account-inventory'}
