"""Read-only native catalogue queries shared by the two Hubs."""
from contextlib import contextmanager, closing
import base64
import hashlib
import json
from pathlib import Path
import sqlite3

from .hub_snapshot import KEY

PAGE = 40


@contextmanager
def readonly(path):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise FileNotFoundError('native index unavailable')
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=3)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        yield db


def rows_page(rows, limit):
    return {'items': [dict(row) for row in rows[:limit]], 'complete': len(rows) <= limit}


def corium_social(gateway_config, owner_grants, system, group, offset):
    member = owner_grants.get(group)
    if not isinstance(member, str) or not KEY.fullmatch(member) or not KEY.fullmatch(group):
        raise PermissionError('explicit native Corium group delegation required')
    with readonly(gateway_config['forum_db']) as db:
        row = db.execute('SELECT permissions FROM acl_state WHERE acl_id=? AND grantee_id=?',
                         (group,member)).fetchone()
        rights = json.loads(row[0]) if row else []
        if (not isinstance(rights, list) or any(type(right) is not str for right in rights)
                or not {'member','owner'}.intersection(rights)):
            raise PermissionError('native Corium group membership required')
        if system == 'corium-groups':
            sql = """SELECT tx_hash id,sender_id author,timestamp,content_hash version,
                            CASE WHEN coalesce(encryption_mode,'none')='none'
                                 THEN substr(inline_content,1,8192) END text
                     FROM messages WHERE source_type='GROUP' AND recipient_id=?
                     ORDER BY timestamp DESC,tx_hash LIMIT ? OFFSET ?"""
        elif system == 'corium-wiki':
            sql = """SELECT p.page_tx_hash id,p.slug title,v.author_id author,v.timestamp,
                            v.version_tx_hash version,substr(v.commit_message,1,8192) text
                     FROM wiki_pages p JOIN wiki_versions v ON v.version_tx_hash=p.latest_version_hash
                          AND v.page_tx_hash=p.page_tx_hash
                     WHERE p.group_id=? ORDER BY p.page_tx_hash LIMIT ? OFFSET ?"""
        else:
            raise ValueError('fixed Corium social domain required')
        return rows_page(db.execute(sql,(group,PAGE+1,offset)).fetchall(), PAGE)


def dht(path, offset, limit):
    """Local provider references. The index mixes payloads and protocol records."""
    with readonly(path) as db:
        rows = db.execute("""SELECT hash id,size FROM chunks
                             ORDER BY hash LIMIT ? OFFSET ?""", (limit+1,offset)).fetchall()
        result = rows_page(rows, limit)
    for row in result['items']:
        row.update(kind='reference', locator=row['id'])
    return result


def legacy(path, offset, limit):
    """Inventory public ziokt_content binary payloads committed by archive blocks."""
    with readonly(path) as db:
        rows = db.execute("""SELECT t.hash,CASE WHEN length(t.data)<=65536 THEN t.data END data,
                       CASE WHEN length(b.transactions)<=1048576 THEN b.transactions END transactions
                       FROM transactions t JOIN blocks b ON b.height=t.block_height
                       WHERE t.type='ziokt_content'
                       ORDER BY t.hash LIMIT ? OFFSET ?""",(limit+1,offset)).fetchall()
        result = rows_page(rows,limit)
    items = []
    for row in result['items']:
        try:
            if len(row['transactions']) > 1048576 or row['hash'] not in json.loads(row['transactions']):
                raise ValueError('uncommitted archive row')
            doc = json.loads(row['data'])
            binary = base64.b64decode(doc['data_base64'],validate=True)
            if len(binary) > 4096:
                raise ValueError('archive binary payload budget')
            if binary:
                items.append({'id':row['hash'],'kind':'object','size':len(binary),
                              'sha256':hashlib.sha256(binary).hexdigest(),'mime':doc['content_type']})
        except (ValueError, TypeError, KeyError):
            result['partial'] = True
    result['items'] = items
    result['scanned'] = min(len(rows),limit)
    return result


def delegated_ufs(entry, operation, **args):
    from .ufs_protocols import status
    if not isinstance(entry,dict) or set(entry) != {'config','account'} or not entry['account']:
        raise PermissionError('explicit native UFS account required')
    return status(entry['config'], account=entry['account'], endpoint=operation, arguments=args)


def telegram_items(updates, chat_id):
    records = {}
    for update in updates:
        row = next((update[k] for k in ('message','channel_post','edited_message','edited_channel_post')
                    if isinstance(update.get(k),dict)), None)
        if row is None or str(row.get('chat',{}).get('id')) != chat_id:
            continue
        ident = row.get('message_id')
        if type(ident) is not int:
            continue
        date = row.get('edit_date',row.get('date'))
        records[str(ident)] = {
            'id':str(ident),'text':str(row.get('text') or row.get('caption') or '')[:8192],
            'author':str(row.get('from',{}).get('id','')),
            'timestamp':date if type(date) is int else None,
        }
    return {'items':list(records.values()),'complete':False}


def mail_items(result):
    for channel in ('corium','etp','community','internet'):
        for row in result.get(channel, []):
            message_id = row.get('message_id') or row.get('tx_hash') or row.get('id')
            if not isinstance(message_id,str) or not message_id:
                raise ValueError('native mailbox message ID required')
            raw = row.get('payload') or row.get('content') or row
            if not isinstance(raw,dict):
                raw = {}
            yield channel, message_id, raw, row


def companion_objects(config_path, system, offset, limit):
    """Inventory an explicitly delegated application's owner-private vault."""
    import os
    import stat
    from .protocol import secure_read, strict_json
    from .safefs import Vault
    from .ufsdcpm import read_package, reference_manifest

    cfg = strict_json(secure_read(config_path))
    expected = {'ufs-objects':'ufs','dcpm':'dcpm','safefs':'safefs'}[system]
    if cfg['application'] != expected:
        raise PermissionError('native vault scope mismatch')
    root = Path(cfg['vault_root'])
    directory = root/'objects'
    for path in (root,directory):
        if not path.is_absolute() or path.is_symlink() or not path.is_dir():
            raise ValueError('native vault path')
        info = path.stat()
        if info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)&0o077:
            raise PermissionError('owner-private native vault required')
    names = []
    with os.scandir(directory) as files:
        for index, entry in enumerate(files):
            if index >= 8192:
                raise ValueError('vault inventory budget; use a bounded exporter')
            if KEY.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
                names.append(entry.name)
    selected = sorted(names)[offset:offset+limit+1]
    items, partial = [], False
    vault = Vault(root,expected,secure_read(cfg['application_key'],32)) if expected=='dcpm' else None
    for ident in selected[:limit]:
        if vault is None:
            # Ciphertext storage is a container observation, without reading
            # the encrypted bytes or claiming a plaintext digest.
            items.append({'id':ident,'kind':'container','size':(directory/ident).lstat().st_size})
            continue
        try:
            name, data = vault.get('sha256:'+ident)
            if name=='package.zip' or name.startswith('packages/') and name.endswith('.zpkg2'):
                envelope = strict_json(data,6*1024*1024)['manifest']
                authority = envelope['public_key']
                manifest = read_package(data,authority)[0] if name=='package.zip' else reference_manifest(data,authority)
                items.append({'id':ident,'kind':'package','locator':ident,
                              'name':manifest['name']+'@'+manifest['version'],'size':len(data),
                              'sha256':hashlib.sha256(data).hexdigest()})
        except (ValueError, OSError, KeyError, TypeError):
            partial = True
    return {'items':items,'complete':len(selected)<=limit,'partial':partial}


def corium_p2p(grant, offset, limit):
    """Discover manifests from the assigned local native P2P index."""
    import stat
    from .protocol import secure_read, strict_json

    if not isinstance(grant,dict) or set(grant)!={'index','objects'}:
        raise PermissionError('explicit Corium P2P index and object directory required')
    directory = Path(grant['objects'])
    if not directory.is_absolute() or directory.is_symlink() or not directory.is_dir():
        raise ValueError('fixed native P2P objects directory required')
    with readonly(grant['index']) as db:
        rows = db.execute("""SELECT hash,size FROM local_chunks
             WHERE offset=0 AND size<=262144 ORDER BY hash LIMIT ? OFFSET ?""",(limit+1,offset)).fetchall()
    items, partial = [], False
    for ident, size in rows[:limit]:
        if not isinstance(ident,str) or not KEY.fullmatch(ident):
            partial = True
            continue
        path = directory/ident
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size != size:
                partial = True
                continue
            raw = secure_read(path,262144,private=None)
            if hashlib.sha256(raw).hexdigest() != ident:
                partial = True
                continue
            if not raw.lstrip().startswith(b'{'):
                continue
            value = strict_json(raw,262144)
        except FileNotFoundError:
            # The DHT also includes database and application objects held
            # outside the native P2P objects directory.
            continue
        except (ValueError, OSError):
            partial = True
            continue
        if isinstance(value,dict) and set(value)=={'file','size','chunk_size','chunks'}:
            file_size, chunk_size, chunks = value['size'], value['chunk_size'], value['chunks']
            if (type(file_size) is not int or not 0<=file_size<2**53 or type(chunk_size) is not int
                    or not 0<chunk_size<=999999999 or not isinstance(chunks,list)
                    or len(chunks)!=(file_size+chunk_size-1)//chunk_size
                    or any(not isinstance(chunk,str) or not KEY.fullmatch(chunk) for chunk in chunks)):
                partial = True
                continue
            items.append({'id':ident,'kind':'object','name':value['file'],'size':file_size,'locator':ident})
    return {'items':items,'complete':len(rows)<=limit,'partial':partial}


def retroshare_rows(native):
    """Keep share roots and transfer references out of byte totals."""
    items = []
    for row in native.inspect('shares')['items']:
        if not isinstance(row,dict):
            raise ValueError('RetroShare native share shape')
        # Directories can disclose a host path. Use only a local opaque
        # identifier and a declared virtual name where the API provides one.
        from .protocol import encoded
        ident = hashlib.sha256(encoded(row)).hexdigest()
        item = {'id':'share:'+ident,'kind':'container'}
        name = row.get('virtualname') or row.get('virtualName')
        if isinstance(name,str) and '/' not in name and '\\' not in name:
            item['name'] = name
        items.append(item)
    for ident in native.inspect('downloads')['items']:
        items.append({'id':'download:'+ident.lower(),'kind':'transfer','locator':ident.lower()})
    # A share root is not a recursive directory listing or an offer receipt.
    return {'items':items,'complete':False}


def corium_broadcast(gateway_config, owner_channels, channel, offset):
    """Read messages from an explicitly delegated Corium one-way broadcast channel."""
    allowed = owner_channels if isinstance(owner_channels, (list, set, tuple)) else []
    if not isinstance(channel, str) or not KEY.fullmatch(channel) or channel not in allowed:
        raise PermissionError('explicit native Corium broadcast channel delegation required')
    with readonly(gateway_config['forum_db']) as db:
        sub = db.execute(
            "SELECT 1 FROM subscriptions WHERE id=? AND type='broadcast'",
            (channel,),
        ).fetchone()
        if not sub:
            raise PermissionError('native Corium broadcast subscription required')
        sql = """SELECT tx_hash id, sender_id author, timestamp, content_hash version,
                        substr(inline_content, 1, 8192) text
                 FROM messages WHERE source_type='BROADCAST' AND recipient_id=?
                 ORDER BY timestamp DESC, tx_hash LIMIT ? OFFSET ?"""
        return rows_page(db.execute(sql, (channel, PAGE + 1, offset)).fetchall(), PAGE)


def corium_packages_meta(db_path, offset, limit):
    """Read Corium slotted package metadata cache (packages table)."""
    with readonly(db_path) as db:
        rows = db.execute(
            """SELECT id, version, coalesce(depends,'') depends, coalesce(source_repo,'') repo
               FROM packages ORDER BY id LIMIT ? OFFSET ?""",
            (limit + 1, offset),
        ).fetchall()
    out = []
    for r in rows[:limit]:
        pkg_id = str(r['id'])
        name_part, slot_part = (pkg_id.rsplit(':', 1) if ':' in pkg_id else (pkg_id, '0'))
        item = {'id': pkg_id, 'name': name_part[:255], 'slot': slot_part[:64], 'version': str(r['version'])[:128], 'kind': 'package'}
        if r['depends']:
            item['depends'] = str(r['depends'])[:512]
        if r['repo']:
            item['repo'] = str(r['repo'])[:128]
        out.append(item)
    return {'items': out, 'complete': len(rows) <= limit}


def corium_templates(db_path, offset, limit):
    """Read Corium active_app_templates table."""
    with readonly(db_path) as db:
        cols = {r[1] for r in db.execute("PRAGMA table_info(active_app_templates)").fetchall()}
        if not cols:
            return {'items': [], 'complete': True}
        id_col = 'template_id' if 'template_id' in cols else ('id' if 'id' in cols else next(iter(cols)))
        ver_col = 'version' if 'version' in cols else "''"
        rows = db.execute(
            f"SELECT {id_col} AS tid, {ver_col} AS ver FROM active_app_templates ORDER BY {id_col} LIMIT ? OFFSET ?",
            (limit + 1, offset),
        ).fetchall()
    items = [{'id': str(r['tid']), 'name': str(r['tid'])[:255], 'version': str(r['ver'] or '1')[:128], 'kind': 'template'} for r in rows[:limit]]
    return {'items': items, 'complete': len(rows) <= limit}


def corium_agents(chain_db, offset, limit):
    """Read registered Corium native on-chain Agent identities."""
    with readonly(chain_db) as db:
        cols = {r[1] for r in db.execute("PRAGMA table_info(onchain_identities)").fetchall()}
        if not cols:
            return {'items': [], 'complete': True}
        id_col = 'identity_id' if 'identity_id' in cols else ('id' if 'id' in cols else 'public_key_hash')
        rows = db.execute(
            f"SELECT {id_col} AS aid FROM onchain_identities ORDER BY {id_col} LIMIT ? OFFSET ?",
            (limit + 1, offset),
        ).fetchall()
    items = [{'id': str(r['aid']), 'name': str(r['aid'])[:255], 'kind': 'agent', 'status': 'registered'} for r in rows[:limit]]
    return {'items': items, 'complete': len(rows) <= limit}


def corium_local_dir_packages(root_dir, kind, offset, limit):
    """Read Corium local mods/ or dapps/ package directories (no symlinks)."""
    base = Path(root_dir)
    if not base.is_absolute() or base.is_symlink() or not base.is_dir():
        raise FileNotFoundError('native Corium package directory unavailable')
    found = []
    for entry in sorted(base.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or entry.name.startswith('.'):
            continue
        if entry.is_dir():
            meta = {}
            for mf in ('manifest.json', 'package.json', 'meta.json'):
                mp = entry / mf
                if mp.is_file() and not mp.is_symlink() and mp.stat().st_size <= 65536:
                    try:
                        meta = json.loads(mp.read_text(encoding='utf-8'))
                    except Exception:
                        meta = {}
                    break
            item = {
                'id': str(meta.get('id') or entry.name)[:512],
                'name': str(meta.get('name') or entry.name)[:255],
                'kind': kind,
            }
            if meta.get('version'):
                item['version'] = str(meta['version'])[:128]
            found.append(item)
    return {'items': found[offset:offset + limit], 'complete': len(found) <= offset + limit}


def corium_strata_inventory(config_path, offset, limit):
    """Read Corium Strata external package manager inventory JSON (bounded, read-only)."""
    p = Path(config_path)
    if not p.is_absolute() or p.is_symlink() or not p.is_file() or p.stat().st_size > 1048576:
        raise FileNotFoundError('native Corium strata inventory unavailable')
    doc = json.loads(p.read_text(encoding='utf-8'))
    raw_list = doc.get('packages', []) if isinstance(doc, dict) else []
    items = []
    for r in raw_list:
        if not isinstance(r, dict) or not r.get('id'):
            continue
        item = {'id': str(r['id'])[:512], 'name': str(r.get('name') or r['id'])[:255], 'kind': 'strata'}
        if r.get('version'):
            item['version'] = str(r['version'])[:128]
        if r.get('manager') or r.get('repo'):
            item['repo'] = str(r.get('manager') or r.get('repo'))[:128]
        items.append(item)
    return {'items': items[offset:offset + limit], 'complete': len(items) <= offset + limit}


def shadow6_local_packages(pkg_root, offset, limit):
    """Read Shadow6 Package-Manager installed signed manifests (crosed-mod / plugin / app)."""
    root = Path(pkg_root)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise FileNotFoundError('Shadow6 package root unavailable')
    found = []
    for mf in sorted(root.rglob('manifest.json')):
        if mf.is_symlink() or mf.stat().st_size > 262144:
            continue
        try:
            doc = json.loads(mf.read_text(encoding='utf-8'))
        except Exception:
            continue
        if not isinstance(doc, dict) or not doc.get('id') or doc.get('kind') not in {'crosed-mod', 'plugin', 'app'}:
            continue
        item = {
            'id': f"{doc['kind']}:{doc['id']}@{doc.get('version', '0.0.0')}"[:512],
            'name': str(doc['id'])[:255],
            'kind': doc['kind'],
            'version': str(doc.get('version', '0.0.0'))[:128],
        }
        if isinstance(doc.get('signer'), str) and doc['signer']:
            item['signer'] = doc['signer'][:128]
        if isinstance(doc.get('files'), dict):
            item['size'] = sum(int(v.get('size', 0)) for v in doc['files'].values() if isinstance(v, dict) and isinstance(v.get('size'), int))
        found.append(item)
    return {'items': found[offset:offset + limit], 'complete': len(found) <= offset + limit}


def shadow6_repo_index(index_path, offset, limit):
    """Read Shadow6 Online-Repository signed index.json."""
    p = Path(index_path)
    if not p.is_absolute() or p.is_symlink() or not p.is_file() or p.stat().st_size > 1048576:
        raise FileNotFoundError('Shadow6 repository index unavailable')
    doc = json.loads(p.read_text(encoding='utf-8'))
    pkgs = doc.get('packages', []) if isinstance(doc, dict) else []
    items = []
    for entry in pkgs:
        if not isinstance(entry, dict) or not entry.get('id'):
            continue
        k = entry.get('kind') if entry.get('kind') in {'crosed-mod', 'plugin', 'app', 'package'} else 'package'
        item = {
            'id': f"{entry['id']}@{entry.get('version', '0.0.0')}"[:512],
            'name': str(entry['id'])[:255],
            'kind': k,
            'version': str(entry.get('version', '0.0.0'))[:128],
            'repo': str(doc.get('repository') or 'shadow6-repo')[:128],
        }
        if isinstance(entry.get('sha256'), str) and KEY.fullmatch(entry['sha256']):
            item['sha256'] = entry['sha256']
        if isinstance(entry.get('size'), int) and entry['size'] >= 0:
            item['size'] = entry['size']
        items.append(item)
    return {'items': items[offset:offset + limit], 'complete': len(items) <= offset + limit}


def app_center_packages(db_path, offset, limit):
    """Read Ziokt App Center published catalog & installed ZSA records."""
    with readonly(db_path) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        items = []
        if 'catalog_entries' in tables:
            for r in db.execute("SELECT app_id, version, publisher_id, artifact_digest FROM catalog_entries ORDER BY app_id, version").fetchall():
                item = {
                    'id': f"{r['app_id']}@{r['version']}"[:512],
                    'name': str(r['app_id'])[:255],
                    'version': str(r['version'])[:128],
                    'kind': 'zsa',
                    'status': 'published',
                }
                if r['publisher_id']:
                    item['signer'] = str(r['publisher_id'])[:128]
                if isinstance(r['artifact_digest'], str) and KEY.fullmatch(r['artifact_digest']):
                    item['sha256'] = r['artifact_digest']
                items.append(item)
        if 'installed_apps' in tables:
            for r in db.execute("SELECT app_id, version, artifact_digest FROM installed_apps ORDER BY app_id, version").fetchall():
                item = {
                    'id': f"installed:{r['app_id']}@{r['version']}"[:512],
                    'name': str(r['app_id'])[:255],
                    'version': str(r['version'])[:128],
                    'kind': 'zsa',
                    'status': 'installed',
                }
                if isinstance(r['artifact_digest'], str) and KEY.fullmatch(r['artifact_digest']):
                    item['sha256'] = r['artifact_digest']
                items.append(item)
    return {'items': items[offset:offset + limit], 'complete': len(items) <= offset + limit}


def openci_releases(grant, offset, limit):
    """Read verified OpenCI releases strictly filtered by explicit project authorization & visibility.

    Only reads the `releases` table (never raw build logs, scratch artifacts, or worker receipts).
    Preserves strict status separation: a signed release is reported as `signed-not-installed`.
    """
    if isinstance(grant, dict):
        db_path = grant.get('db')
        allowed_projects = set(grant.get('projects') or [])
        include_public = bool(grant.get('include_public', False))
    else:
        raise PermissionError('explicit OpenCI grant dict {db, projects, include_public?} required')
    if not isinstance(db_path, str) or not db_path:
        raise PermissionError('explicit OpenCI state DB path required')
    if not allowed_projects and not include_public:
        raise PermissionError('explicit OpenCI project allowlist or include_public required')

    with readonly(db_path) as db:
        rows = db.execute(
            """SELECT r.id, r.pipeline, r.task, r.project, r.name, r.version, r.publisher,
                      r.state, r.request, r.publication, t.verification
               FROM releases r
               LEFT JOIN tasks t ON t.pipeline = r.pipeline AND t.id = r.task
               ORDER BY r.created DESC, r.id ASC"""
        ).fetchall()

    items = []
    for r in rows:
        try:
            req = json.loads(r['request'] or '{}')
            pub = json.loads(r['publication'] or '{}') if r['publication'] else {}
            ver = json.loads(r['verification'] or '{}') if r['verification'] else {}
        except Exception:
            continue
        vis = str(pub.get('content_fabric_visibility') or pub.get('visibility') or 'private')
        if r['project'] not in allowed_projects and not (include_public and vis == 'public'):
            continue

        src_obj = req.get('source') if isinstance(req.get('source'), dict) else {}
        art_obj = req.get('artifact_set') if isinstance(req.get('artifact_set'), dict) else {}
        prov_obj = pub.get('provenance_reference') if isinstance(pub.get('provenance_reference'), dict) else {}

        art_digest = str(art_obj.get('digest') or '')
        ver_status = str(ver.get('status') or ('matched' if pub.get('release_signed') else 'unverified'))
        rel_status = 'published' if (r['state'] == 'completed' and pub.get('release_signed')) else str(r['state'])
        # Preserve strict state separation: signed release != installed != activated
        lifecycle = 'signed-not-installed' if pub.get('release_signed') and not pub.get('installed') else rel_status

        item = {
            'id': str(r['id'])[:512],
            'name': str(r['name'])[:255],
            'version': str(r['version'])[:128],
            'kind': 'package',
            'project': str(r['project'])[:128],
            'pipeline_id': str(r['pipeline'])[:128],
            'task_id': str(r['task'])[:128],
            'verification_status': ver_status[:64],
            'release_status': rel_status[:64],
            'visibility': vis[:64],
            'status': lifecycle[:64],
            'signer': str(r['publisher'])[:128],
        }
        src_commit = str(src_obj.get('commit') or src_obj.get('digest') or '')
        if src_commit:
            item['source_commit'] = src_commit[:128]
        if art_digest:
            item['artifact_digest'] = art_digest[:128]
            if art_digest.startswith('sha256:') and KEY.fullmatch(art_digest[7:]):
                item['sha256'] = art_digest[7:]
        if pub.get('package_id'):
            item['package_id'] = str(pub['package_id'])[:256]
        prov_ref = str(prov_obj.get('digest') or prov_obj.get('object') or '')
        if prov_ref:
            item['provenance_reference'] = prov_ref[:256]
        items.append(item)

    return {'items': items[offset:offset + limit], 'complete': len(items) <= offset + limit}


def ziokt_releases_manifest(path, offset, limit):
    """Read Ziokt-Releases sources.json or release catalog manifest (bounded, read-only)."""
    p = Path(path)
    if not p.is_absolute() or p.is_symlink() or not p.is_file() or p.stat().st_size > 1048576:
        raise FileNotFoundError('Ziokt-Releases manifest unavailable')
    doc = json.loads(p.read_text(encoding='utf-8'))
    items = []
    if isinstance(doc, dict) and isinstance(doc.get('sources'), list):
        for src in doc['sources']:
            if not isinstance(src, dict) or not src.get('repository'):
                continue
            repo = str(src['repository'])[:128]
            for pref in (src.get('prefixes') or ['release']):
                items.append({
                    'id': f'{repo}:{pref}'[:512],
                    'name': str(pref).rstrip('-')[:255],
                    'kind': 'package',
                    'repo': repo,
                    'status': 'mirror-source',
                })
    elif isinstance(doc, dict) and isinstance(doc.get('releases'), list):
        for rel in doc['releases']:
            if not isinstance(rel, dict) or not rel.get('id'):
                continue
            item = {
                'id': str(rel['id'])[:512],
                'name': str(rel.get('name') or rel['id'])[:255],
                'version': str(rel.get('version') or '')[:128],
                'kind': 'package',
                'repo': str(rel.get('repository') or 'ziokt-releases')[:128],
            }
            if isinstance(rel.get('sha256'), str) and KEY.fullmatch(rel['sha256']):
                item['sha256'] = rel['sha256']
            items.append(item)
    return {'items': items[offset:offset + limit], 'complete': len(items) <= offset + limit}
