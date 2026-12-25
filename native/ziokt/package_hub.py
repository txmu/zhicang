"""Account-scoped Package Hub over Corium, Shadow6, DCPM, OpenCI and Ziokt package ecosystems."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
from sqlite3 import Error as DatabaseError
from .hub_snapshot import ALIAS, KEY, read as read_snapshot

# 14 package ecosystems grouped into 4 major families: corium, shadow6, dcpm, ziokt.
# Each tuple: (human_name, ecosystem_family, required_scope, default_kind)
SYSTEMS = {
    'dcpm-coin': ('DCPM Coin finalized priced package references', 'dcpm', 'dcpm:read', 'reference-package'),
    'dcpm-compute': ('DCPM local StackVM/SCPU program packages (not installable)', 'dcpm', 'dcpm:read', 'package'),
    # --- Corium (richest native package ecosystem) ---
    'corium-packages': ('Corium native slotted packages (metadata cache / BUILD repos)', 'corium', 'corium:read', 'package'),
    'corium-mods': ('Corium native Mod extensions', 'corium', 'corium:read', 'mod'),
    'corium-dapps': ('Corium native DApp packages', 'corium', 'corium:read', 'dapp'),
    'corium-app-templates': ('Corium App-Template active definitions', 'corium', 'corium:read', 'template'),
    'corium-agents': ('Corium native on-chain Agent packages', 'corium', 'corium:read', 'agent'),
    'corium-strata': ('Corium Strata cross-distro external package managers (9 backends)', 'corium', 'corium:read', 'strata'),
    # --- Shadow6 ---
    'shadow6-packages': ('Shadow6 Package-Manager signed extensions (crosed-mod / plugin / app)', 'shadow6', 'shadow6:read', 'plugin'),
    'shadow6-repo': ('Shadow6 Online-Repository signed package index', 'shadow6', 'shadow6:read', 'package'),
    # --- DCPM ---
    'dcpm': ('DCPM v1 sealed packages & v2 reference-manifest packages', 'dcpm', 'dcpm:read', 'reference-package'),
    # --- Ziokt Federation, Supply Chain & Apps ---
    'app-center': ('Ziokt App Center published catalog & installed ZSA records (bundled ZSA is not counted until installed)', 'ziokt', 'ziokt:read', 'zsa'),
    'community-packages': ('Ziokt Community signed package manifests', 'ziokt', 'community:read', 'package'),
    'openci-artifacts': ('OpenCI verified releases & signed DCPM/Content Fabric supply-chain handoffs', 'ziokt', 'ziokt:read', 'package'),
    'ziokt-releases': ('Ziokt-Releases joint source & distribution mirrors', 'ziokt', 'ziokt:read', 'package'),
    'external-zsa': ('External third-party ZSA & self-hosted package feeds', 'ziokt', 'ziokt:read', 'zsa'),
}

ECOSYSTEMS = ('corium', 'shadow6', 'dcpm', 'ziokt')
KINDS = {
    'package', 'mod', 'dapp', 'template', 'agent', 'strata',
    'crosed-mod', 'plugin', 'app', 'reference-package', 'zsa',
}
TEXT = {
    'name': 255, 'version': 128, 'repo': 128, 'slot': 64, 'depends': 512,
    'signer': 128, 'locator': 512, 'status': 64,
    # Verifiable software supply-chain metadata (OpenCI -> DCPM -> Content Fabric / App Center)
    'project': 128, 'pipeline_id': 128, 'task_id': 128, 'source_commit': 128,
    'verification_status': 64, 'artifact_digest': 128, 'package_id': 256,
    'price_units': 32, 'payment_authority': 64, 'seller': 64, 'finalized_height': 32, 'provenance_reference': 256, 'release_status': 64, 'visibility': 64,
}
PAGE = 32
MAX_PAGES = capacity('PACKAGE_HUB_MAX_PAGES',0,minimum=0)

# Native read-only MCP tool bindings: system -> (tool_name, required_args, pagination_mode)
NATIVE = {
    'dcpm-coin': ('dcpm_convergence_coin_packages', set(), 'page'),
    'dcpm-compute': ('dcpm_convergence_packages', set(), 'page'),
    'corium-packages': ('pkg_corium_packages_native', set(), 'page'),
    'corium-mods': ('pkg_corium_mods_native', set(), 'page'),
    'corium-dapps': ('pkg_corium_dapps_native', set(), 'page'),
    'corium-app-templates': ('pkg_corium_templates_native', set(), 'page'),
    'corium-agents': ('pkg_corium_agents_native', set(), 'page'),
    'corium-strata': ('pkg_corium_strata_native', set(), 'page'),
    'shadow6-packages': ('pkg_shadow6_local_native', set(), 'page'),
    'shadow6-repo': ('pkg_shadow6_repo_native', set(), 'page'),
    'dcpm': ('pkg_dcpm_native', set(), 'page'),
    'app-center': ('pkg_app_center_native', set(), 'page'),
    'community-packages': ('community_packages_list', set(), 'page'),
    'openci-artifacts': ('pkg_openci_artifacts_native', set(), 'page'),
    'ziokt-releases': ('pkg_ziokt_releases_native', set(), 'page'),
}

_LINEAGE_ORDER = {
    'openci-artifacts': 0,
    'dcpm': 1,
    'corium-packages': 2,
    'shadow6-repo': 2,
    'ziokt-releases': 2,
    'app-center': 3,
    'community-packages': 3,
    'shadow6-packages': 3,
}


def sources(config, owner):
    entries = config.get('sources', {}).get(owner, {})
    if not isinstance(entries, dict) or len(entries) > 64:
        raise ValueError('bounded package source map required')
    for alias, entry in entries.items():
        if (not ALIAS.fullmatch(alias) or not isinstance(entry, dict)
                or set(entry) - {'system', 'arguments', 'snapshot'}
                or entry.get('system') not in SYSTEMS):
            raise ValueError('invalid package source')
        if 'snapshot' in entry:
            if 'arguments' in entry:
                raise ValueError('snapshot and native query are separate sources')
        else:
            native = NATIVE.get(entry['system'])
            args = entry.get('arguments', {})
            if not native or not isinstance(args, dict) or set(args) != native[1]:
                raise ValueError('exact package native source arguments required')
    return entries


def catalog(service, principal, config):
    entries = sources(config, principal['client'])
    items = []
    for system, (label, ecosystem, scope, default_kind) in SYSTEMS.items():
        aliases = [alias for alias, entry in entries.items() if entry['system'] == system]
        authorized = [
            alias for alias in aliases
            if scope in principal['scopes'] and (
                'snapshot' in entries[alias] or NATIVE[system][0] in service.tools
            )
        ]
        items.append({
            'id': system,
            'name': label,
            'ecosystem': ecosystem,
            'default_kind': default_kind,
            'native_reader': system in NATIVE,
            'signed_snapshot': True,
            'configured_sources': aliases,
            'scope_eligible_sources': authorized,
            'authorized_sources': authorized,
        })
    by_eco = {eco: sum(1 for i in items if i['ecosystem'] == eco) for eco in ECOSYSTEMS}
    return {
        'schema': 'ziokt.package-catalog.v1',
        'total_systems': len(items),
        'native_reader_count': sum(1 for i in items if i['native_reader']),
        'ecosystems': by_eco,
        'items': items,
    }


def normalize(row, default_kind='package'):
    allowed = {'id', 'kind', 'size', 'digest', 'sha256', *TEXT}
    if not isinstance(row, dict) or set(row) - allowed or not isinstance(row.get('id'), str) or not 1 <= len(row['id']) <= 512:
        raise ValueError('package inventory row schema')
    kind = row.get('kind') or default_kind
    if kind not in KINDS:
        kind = default_kind
    out = {'id': row['id'], 'kind': kind}
    for field, limit in TEXT.items():
        value = row.get(field)
        if value is not None:
            if not isinstance(value, str) or len(value.encode()) > limit or any(ord(c) < 32 for c in value):
                raise ValueError(f'bounded package metadata: {field}')
            out[field] = value
    size = row.get('size')
    if size is not None:
        if type(size) is not int or not 0 <= size < 2**53:
            raise ValueError('package size bounds')
        out['size'] = size
    digest = row.get('sha256')
    if digest is None and isinstance(row.get('digest'), str) and row['digest'].startswith('sha256:'):
        digest = row['digest'][7:]
    if digest is None and isinstance(row.get('artifact_digest'), str) and row['artifact_digest'].startswith('sha256:'):
        digest = row['artifact_digest'][7:]
    if digest is not None:
        if not isinstance(digest, str) or not KEY.fullmatch(digest):
            raise ValueError('invalid package SHA-256')
        out['sha256'] = digest
    return out


def project(system, value):
    if system == 'dcpm-coin':
        return [{**{k:v for k,v in row.items() if k not in {'price','authority','height'}}, 'price_units':str(row['price']), 'payment_authority':row['authority'], 'finalized_height':str(row['height'])} for row in value.get('items',[])]
    if system == 'community-packages':
        out = []
        for row in value.get('items', []):
            if row.get('deleted'):
                continue
            body = row.get('body') or {}
            item = {'id': row['native_id'], 'kind': 'package'}
            for k in ('name', 'version', 'size', 'digest'):
                if k in body and body[k] is not None:
                    item[k] = body[k]
            out.append(item)
        return out
    return list(value.get('items', []))


def _correlate(items):
    """Build cross-system supply-chain lineage groups by sha256 or package_id without dropping individual records."""
    buckets = {}
    for item in items:
        keys = []
        if item.get('sha256'):
            keys.append(('sha256', item['sha256']))
        elif item.get('package_id'):
            keys.append(('package_id', item['package_id']))
        for ktype, kval in keys:
            bkey = f'{ktype}:{kval}'
            buckets.setdefault(bkey, []).append(item)

    correlations = []
    for bkey, group in sorted(buckets.items()):
        systems = sorted({g['system'] for g in group}, key=lambda s: (_LINEAGE_ORDER.get(s, 5), s))
        if len(systems) < 2:
            continue
        ecos = sorted({g['ecosystem'] for g in group})
        srcs = sorted({g['source'] for g in group})
        first = group[0]
        verified_sc = any(
            g['system'] == 'openci-artifacts' and g.get('verification_status') == 'matched'
            for g in group
        )
        correlations.append({
            'key': bkey,
            'name': first.get('name') or first['id'],
            'version': first.get('version', ''),
            'sha256': next((g['sha256'] for g in group if g.get('sha256')), ''),
            'package_id': next((g['package_id'] for g in group if g.get('package_id')), ''),
            'systems': systems,
            'ecosystems': ecos,
            'sources': srcs,
            'lineage': ' -> '.join(systems),
            'verified_supply_chain': verified_sc,
        })
    return correlations


def query(service, principal, config, *, system=None, ecosystem=None, kind=None, query='', limit=50, offset=0):
    entries = sources(config, principal['client'])
    kw = (query or '').strip().lower()
    matched = []
    source_reports = []
    seen_sha = set()
    eco_counts = {eco: 0 for eco in ECOSYSTEMS}
    sys_counts = {}

    for alias, entry in sorted(entries.items()):
        sys_id = entry['system']
        label, eco, scope, default_kind = SYSTEMS[sys_id]
        if system and sys_id != system:
            continue
        if ecosystem and eco != ecosystem:
            continue
        if scope not in principal['scopes']:
            source_reports.append({'alias': alias, 'system': sys_id, 'ecosystem': eco, 'status': 'unauthorized', 'count': 0})
            continue

        rows = []
        status = 'complete'
        try:
            if 'snapshot' in entry:
                snap = read_snapshot(entry['snapshot'], hub='package', owner=principal['client'], alias=alias, system=sys_id)
                rows = list(snap.get('items', []))
                if not snap.get('complete', True):
                    status = 'partial'
            else:
                tool_name, _, mode = NATIVE[sys_id]
                if tool_name not in service.tools:
                    source_reports.append({'alias': alias, 'system': sys_id, 'ecosystem': eco, 'status': 'unavailable', 'count': 0})
                    continue
                cur_offset = 0
                for accept_page in capacity_pages(MAX_PAGES):
                    call_args = dict(entry.get('arguments', {}))
                    if mode == 'page':
                        call_args.update({'limit': PAGE, 'offset': cur_offset})
                    res = service.call(principal, tool_name, call_args)
                    if res.get('isError'):
                        status = 'unavailable'
                        break
                    payload = res.get('structuredContent', {})
                    page_rows = project(sys_id, payload)
                    if not accept_page(payload):
                        status='partial'
                        break
                    rows.extend(page_rows)
                    if mode != 'page' or payload.get('complete',len(page_rows)<PAGE):
                        break
                    if not page_rows:
                        status='partial'
                        break
                    cur_offset += len(page_rows)
                else:
                    status = 'partial'
        except (ValueError, KeyError, FileNotFoundError, PermissionError, DatabaseError, OSError):
            source_reports.append({'alias': alias, 'system': sys_id, 'ecosystem': eco, 'status': 'unavailable', 'count': 0})
            continue

        kept_here = 0
        for raw in rows:
            try:
                norm = normalize(raw, default_kind=default_kind)
            except ValueError:
                status = 'partial'
                continue
            if kind and norm['kind'] != kind:
                continue
            if kw:
                hay = ' '.join(
                    str(norm.get(f, ''))
                    for f in ('id', 'name', 'version', 'repo', 'slot', 'depends', 'kind', 'project', 'package_id', 'verification_status')
                ).lower()
                if kw not in hay:
                    continue
            norm['system'] = sys_id
            norm['ecosystem'] = eco
            norm['source'] = alias
            matched.append(norm)
            kept_here += 1
            eco_counts[eco] += 1
            sys_counts[sys_id] = sys_counts.get(sys_id, 0) + 1
            if norm.get('sha256'):
                seen_sha.add(norm['sha256'])
        source_reports.append({'alias': alias, 'system': sys_id, 'ecosystem': eco, 'status': status, 'count': kept_here})

    correlations = _correlate(matched)
    page = matched[offset:offset + limit]
    return {
        'schema': 'ziokt.package-inventory.v1',
        'total_observed': len(matched),
        'unique_sha256': len(seen_sha),
        'ecosystems': eco_counts,
        'systems': sys_counts,
        'correlations': correlations,
        'sources': source_reports,
        'items': page,
    }
