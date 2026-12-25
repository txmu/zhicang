"""Account-scoped binary inventories over fixed native readers and signed exports."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
from .hub_snapshot import ALIAS, KEY, read as read_snapshot
from .protocol import encoded
from sqlite3 import Error as DatabaseError

# A system is a source of evidence, not an additional copy of the bytes.
SYSTEMS = {
    'dcpm-compute': ('DCPM native program binary inventory', 'dcpm:read'),
    'p2p': ('Gateway P2P file manifests', 'gateway:read'),
    'corium-p2p': ('Corium native P2P files and directory manifests', 'corium:read'),
    'dht': ('Corium DHT provider index', 'corium:read'),
    'corium-legacy': ('Legacy Corium chain binary payloads', 'corium:read'),
    'corium-main': ('Active Corium chain binary payloads', 'corium:read'),
    'corium-dna': ('Corium DNA chain payloads and preservation references', 'corium:read'),
    'corium-packages': ('Corium native binary packages', 'corium:read'),
    'corium-attachments': ('Corium Forum, Groups, Wiki and Mail attachments', 'corium:read'),
    'ipfs': ('Verified Content Fabric/IPFS CAR links', 'content:read'),
    'ipfs-etp': ('ETP IPFS publication and ingestion', 'etp:read'),
    'ufs': ('UFS account files (HTTP/WebDAV, FTP/FTPS, SFTP, Telnet)', 'ufs:read'),
    'ufs-public': ('UFS public Gopher and HTTP trees', 'ufs:read'),
    'ufs-nntp': ('UFS NNTP article attachments', 'ufs:read'),
    'ufs-objects': ('UFS/SafeFS encrypted object and reference store', 'ufs:read'),
    'dcpm': ('DCPM v1 and reference-package v2', 'dcpm:read'),
    'etp-fileshare': ('ETP native FileShare exports', 'etp:read'),
    'etp-dht': ('ETP native DHT binary values', 'etp:read'),
    'etp-library': ('ETP Library file import/export', 'library:read'),
    'retroshare': ('RetroShare F2F shares, downloads and explicit offers', 'retroshare:read'),
    'shadow6': ('Shadow6 file exchanges and package repositories', 'shadow6:read'),
    'content-fabric': ('Content Fabric account object store', 'content:read'),
    'private-content': ('Private Content Fabric shares', 'content:read'),
    'safefs': ('SafeFS encrypted vault and chunk store', 'safefs:read'),
    'library': ('Library books and cover files', 'library:read'),
    'netnews': ('Netnews binary attachments', 'netnews:read'),
    'community-files': ('Community file manifests', 'community:read'),
    'community-packages': ('Community package manifests', 'community:read'),
    'mail': ('Unified Mail and quarantined attachments', 'mail:read'),
    'telegram': ('Telegram media references', 'telegram:read'),
    'watchat': ('WATChat sealed file references', 'watchat:read'),
    'sites': ('Static sites and hosted application bundles', 'site:read'),
    'app-center': ('App Center bundle and publisher artifacts', 'ziokt:read'),
    'openci': ('OpenCI artifacts and package handoff', 'ziokt:read'),
    'tri': ('Tri project bundles', 'tri:read'),
    'releases': ('Ziokt-Releases packages and mirrors', 'ziokt:read'),
    'zsa': ('External ZSA binary providers', 'ziokt:read'),
    'cent': ('Cent public media and static exports', 'site:read'),
}

PAGE = 32
MAX_PAGES = capacity('BIN_HUB_MAX_PAGES',0,minimum=0)
# Tool output is internal; Bin Hub exposes only the allowlisted metadata below.
NATIVE = {
    'dcpm-compute': ('dcpm_convergence_binaries', set(), 'page'),
    'p2p': ('gateway_manifest', {'root'}, None),
    'corium-p2p': ('bin_corium_p2p_native', set(), 'page'),
    'retroshare': ('bin_retroshare_native', set(), None),
    'library': ('library_bin_inventory', set(), 'page'),
    'ipfs': ('content_ipfs_inventory', set(), 'page'),
    'ufs': ('bin_ufs_native', set(), 'page'),
    'ufs-public': ('bin_ufs_public_native', set(), 'page'),
    'ufs-nntp': ('bin_ufs_nntp_native', {'group'}, 'article'),
    'dht': ('bin_dht_native', set(), 'page'),
    'corium-legacy': ('bin_chain_legacy_native', set(), 'page'),
    'corium-main': ('bin_chain_main_native', set(), 'page'),
    'corium-dna': ('bin_chain_dna_native', set(), 'page'),
    'etp-fileshare': ('bin_etp_exports_native', {'node'}, None),
    'content-fabric': ('content_objects_list', set(), 'page'),
    'private-content': ('content_private_inbox', set(), None),
    'community-files': ('community_files_list', set(), 'page'),
    'community-packages': ('community_packages_list', set(), 'page'),
    'netnews': ('netnews_articles', {'group'}, 'article'),
    'mail': ('mail_inbox', {'recipient','channel'}, None),
    'dcpm': ('bin_dcpm_native', set(), 'page'),
    'ufs-objects': ('bin_ufs_objects_native', set(), 'page'),
    'safefs': ('bin_safefs_native', set(), 'page'),
}
KINDS = {'object','package','attachment','reference','container','transfer'}
TEXT = {'name':255,'mime':128,'locator':512}


def sources(config, owner):
    entries = config.get('sources',{}).get(owner,{})
    if not isinstance(entries,dict) or len(entries)>64:
        raise ValueError('bounded binary source map required')
    for alias, entry in entries.items():
        if (not ALIAS.fullmatch(alias) or not isinstance(entry,dict)
                or set(entry)-{'system','arguments','snapshot'} or entry.get('system') not in SYSTEMS):
            raise ValueError('invalid binary source')
        if 'snapshot' in entry:
            if 'arguments' in entry:
                raise ValueError('snapshot and native query are separate sources')
        else:
            native = NATIVE.get(entry['system'])
            args = entry.get('arguments',{})
            if not native or not isinstance(args,dict) or set(args)!=native[1]:
                raise ValueError('exact binary native source arguments required')
    return entries


def catalog(service, principal, config):
    entries = sources(config, principal['client'])
    items = []
    for system,(label,scope) in SYSTEMS.items():
        aliases = [alias for alias, entry in entries.items() if entry['system']==system]
        tools = [a for a in aliases if scope in principal['scopes'] and
                 ('snapshot' in entries[a] or NATIVE[system][0] in service.tools)]
        items.append({'id':system,'name':label,'native_reader':system in NATIVE,
                      'signed_snapshot':True,'configured_sources':aliases,'scope_eligible_sources':tools,'authorized_sources':tools})
    return {'schema':'ziokt.bin-catalog.v1','items':items}


def normalize(row):
    fields = {'id','kind','size','digest','sha256',*TEXT}
    if (not isinstance(row,dict) or set(row)-fields or not isinstance(row.get('id'),str)
            or not 1<=len(row['id'])<=512 or row.get('kind') not in KINDS):
        raise ValueError('binary inventory row schema')
    out = {'id':row['id'],'kind':row['kind']}
    for field, limit in TEXT.items():
        value = row.get(field)
        if value is not None:
            if not isinstance(value,str) or len(value.encode())>limit or any(ord(c)<32 for c in value):
                raise ValueError('bounded binary metadata')
            out[field] = value
    size = row.get('size')
    if size is not None:
        if type(size) is not int or not 0<=size<2**53:
            raise ValueError('binary size bounds')
        out['size'] = size
    digest = row.get('sha256')
    if digest is None and isinstance(row.get('digest'),str) and row['digest'].startswith('sha256:'):
        digest = row['digest'][7:]
    if digest is not None:
        if not isinstance(digest,str) or not KEY.fullmatch(digest):raise ValueError('invalid binary SHA-256')
        out['sha256'] = digest
    return out


def file_fields(raw):
    return {key:raw[key] for key in ('name','mime','size','digest') if key in raw}


def project(system, value, args):
    if system=='p2p':
        return [{'id':args['root'],'kind':'object','locator':args['root'],**file_fields(value)}]
    if system=='mail':
        from .hub_native import mail_items
        return [dict({'id':f'{channel}:{ident}:{index}','kind':'attachment'},
                     **file_fields(attachment.get('content_fabric') or attachment),
                     locator=attachment.get('id') or attachment.get('cf_id'))
                for channel,ident,raw,_ in mail_items(value)
                for index,attachment in enumerate(raw.get('attachments',[]))]
    if system in {'netnews','ufs-nntp'}:
        return [dict({'id':f"{row['id']}:{index}",'kind':'attachment'},
                     **file_fields(attachment),locator=attachment['id'])
                for row in value['items'] for index,attachment in enumerate(row.get('attachments',[]))]
    if system in {'community-files','community-packages'}:
        return [{'id':row['native_id'],'kind':'package' if system.endswith('packages') else 'object',
                 **file_fields(row['body'])} for row in value['items'] if not row['deleted']]
    if system=='content-fabric':
        return [{'id':row['id'],'kind':'object','locator':row['id'],**file_fields(row)} for row in value['items']]
    if system=='private-content':
        import time
        # Inbox entries are envelope references; availability still requires
        # the native sender lease check when the recipient opens one.
        return [{'id':row['id'],'kind':'reference','locator':row['id']}
                for row in value['items'] if row['expires']>time.time() and row['state']=='ready']
    return value['items']


def native_rows(service, principal, system, arguments):
    tool, _, mode = NATIVE[system]
    args = dict(arguments)
    if system=='private-content':args['active']=True
    if system in {'community-files','community-packages'}:args['current']=True
    if mode=='page':args.update(offset=0,limit=PAGE)
    if mode=='article':
        args['low']=1
        if system=='netnews':args['limit']=PAGE
    rows = []
    partial = False
    for accept_page in capacity_pages(MAX_PAGES):
        result = service.call(principal,tool,args)
        if result['isError']:
            raise PermissionError('native binary reader unavailable')
        value = result['structuredContent']
        if mode is not None and (not accept_page(value['items']) or not value['items'] and value.get('complete') is False):
            return rows, False
        rows.extend(project(system,value,args))
        partial |= value.get('partial') is True
        if mode is None:
            return rows, value.get('complete',system=='p2p') is True and not partial
        batch = value['items']
        if value.get('complete',len(batch)<PAGE) is True:
            return rows, not partial
        if mode=='page':
            args['offset'] += len(batch)
        elif batch:
            args['low'] = batch[-1]['number']+1
        else:
            return rows, False
    return rows, False


def collect(service,principal,config,*,system=None,query='',limit=50,offset=0):
    if ((system is not None and system not in SYSTEMS) or not isinstance(query,str) or len(query)>256
            or type(limit) is not int or not 1<=limit<=100 or type(offset) is not int or not 0<=offset):
        raise ValueError('binary query bounds')
    owner = principal['client']
    entries = sources(config,owner)
    sources_status, rows = [], []

    native_count=0
    for alias, entry in entries.items():
        family = entry['system']
        if system is not None and family!=system:continue
        observation = {'source':alias,'system':family,'mode':'signed-export' if 'snapshot' in entry else 'native'}
        if 'snapshot' not in entry and native_count>=16:
            sources_status.append(dict(observation,state='deferred',reason='query source budget',observed=None))
            continue
        native_count += 'snapshot' not in entry
        try:
            if SYSTEMS[family][1] not in principal['scopes']:
                raise PermissionError('native binary scope required')
            if 'snapshot' in entry:
                result = read_snapshot(entry['snapshot'],hub='bin',owner=owner,alias=alias,system=family)
                raw, complete = result['items'], result['complete']
            else:
                raw,complete = native_rows(service,principal,family,entry.get('arguments',{}))
            found = {}
            for row in raw:
                item = normalize(row)
                if item['id'] in found and found[item['id']]!=item:
                    raise ValueError('conflicting binary inventory record')
                found[item['id']] = item
            observation.update(state='complete' if complete else 'partial',observed=len(found))
            rows.extend(dict(item,source=alias,system=family) for item in found.values())
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, DatabaseError) as exc:
            observation.update(state='unavailable',reason=type(exc).__name__,observed=None)
        sources_status.append(observation)
    needle = query.casefold()
    matching = sorted((row for row in rows if not needle or any(needle in str(row.get(key,'')).casefold()
                      for key in ('id','name','mime','locator','sha256'))), key=lambda row:(row['source'],row['id']))
    # Deduplicate only byte identities that carry the same SHA-256. Unknown
    # object sizes and protocol references never silently become zero-byte files.
    by_sha256 = {}
    for row in matching:
        if row.get('sha256') and row['kind'] in {'object','package','attachment'}:
            by_sha256.setdefault(row['sha256'],[]).append(row.get('size'))
    consistent = {key:next(iter(known)) for key,sizes in by_sha256.items()
                  if len(known:={size for size in sizes if size is not None})==1}
    by_system = {}
    for row in matching:
        by_system[row['system']] = by_system.get(row['system'],0)+1
    stats = {'observations':len(matching),'by_system':by_system,'by_kind':{kind:sum(r['kind']==kind for r in matching) for kind in sorted(KINDS)},
             'observations_with_size':sum('size' in r for r in matching),
             'observed_bytes_with_duplicates':sum(r.get('size',0) for r in matching if r['kind'] in {'object','package','attachment'}),
             'distinct_reported_sha256':len(by_sha256),'deduplicated_known_bytes':sum(consistent.values()),
             'conflicting_sha256_sizes':sum(len({s for s in sizes if s is not None})>1 for sizes in by_sha256.values())}
    items, response_bytes = [], 2
    for row in matching[offset:offset+limit]:
        response_bytes += len(encoded(row)) + bool(items)
        if response_bytes > 150000:
            break
        items.append(row)
    return {'schema':'ziokt.bin-query.v1','items':items,'sources':sources_status,
            'unconfigured_systems':sorted(({system} if system else set(SYSTEMS))-{s['system'] for s in sources_status}),
            'stats':stats,'next_offset':offset+len(items) if offset+len(items)<len(matching) else None,
            'complete_configured_snapshot':bool(sources_status) and all(s['state']=='complete' for s in sources_status),
            'global_completeness':'unknown'}
