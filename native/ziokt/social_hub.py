"""Account-isolated projections over original authorized read-only MCP tools.

No transport or decryption protocol is introduced. Every query rechecks source
permissions and rereads native data before exposing the local search projection.
"""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import hashlib,json,sqlite3
from pathlib import Path
from .protocol import encoded


def field(value,path,default=None):
    if path=='':return value
    for part in path.split('.'):
        if not isinstance(value,dict) or part not in value:return default
        value=value[part]
    return value

class SocialHub:
    def __init__(self,path,service,principal,config):
        self.service,self.principal,self.config=service,principal,config
        self.owner=principal['client'];path=Path(path);self.identity_path=path.with_name("social-identities.sqlite")
        if path.is_symlink():raise ValueError('social index symlink')
        path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
        self.db=sqlite3.connect(path,timeout=15);path.chmod(0o600)
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS social_items(owner TEXT,source TEXT,id TEXT,version TEXT,kind TEXT,deleted INTEGER,payload TEXT,PRIMARY KEY(owner,source,id));
        CREATE TABLE IF NOT EXISTS social_seen(owner TEXT,source TEXT,id TEXT,version TEXT,PRIMARY KEY(owner,source,id));
        CREATE TABLE IF NOT EXISTS social_subscriptions(owner TEXT,source TEXT,enabled INTEGER,PRIMARY KEY(owner,source));
        CREATE VIRTUAL TABLE IF NOT EXISTS social_search USING fts5(owner UNINDEXED,source UNINDEXED,id UNINDEXED,text,tokenize='unicode61');
        ''')
    def close(self):self.db.close()
    def sources(self):
        from .social_catalog import sources as configured_sources
        sources=configured_sources(self.config,self.owner)
        if not isinstance(sources,dict) or len(sources)>32:raise ValueError('at most 32 explicit per-account sources')
        return sources
    def subscribe(self,source,enabled):
        if source not in self.sources() or type(enabled)is not bool:raise ValueError('configured source required')
        with self.db:self.db.execute('INSERT OR REPLACE INTO social_subscriptions VALUES(?,?,?)',(self.owner,source,enabled))
        return {'source':source,'enabled':enabled}
    def acknowledge(self,source,id,version):
        row=self.db.execute('SELECT version FROM social_items WHERE owner=? AND source=? AND id=?',(self.owner,source,id)).fetchone()
        if not row or row[0]!=version:raise ValueError('current item revision required')
        with self.db:self.db.execute('INSERT OR REPLACE INTO social_seen VALUES(?,?,?,?)',(self.owner,source,id,version))
        return {'acknowledged':True,'version':version}
    def refresh(self):
        from .hub_snapshot import read as read_snapshot, social_rows
        from .social_catalog import snapshot_scope
        unavailable=[];sources=self.sources();live=[];status=[]
        for alias,s in sources.items():
            subscription=self.db.execute('SELECT enabled FROM social_subscriptions WHERE owner=? AND source=?',(self.owner,alias)).fetchone()
            if subscription and not subscription[0]:
                status.append({'source':alias,'state':'disabled'})
                continue
            try:
                complete=None
                if not isinstance(s,dict):raise ValueError('exact source configuration')
                if 'snapshot' in s:
                    if set(s)!={'snapshot','kind','system','fields'} or s['system'] is None:
                        raise ValueError('exact snapshot source')
                    if snapshot_scope(s['system']) not in self.principal['scopes']:
                        raise PermissionError('original source scope required')
                    result=social_rows(read_snapshot(s['snapshot'],hub='social',owner=self.owner,alias=alias,system=s['system']))
                    rows=result['items'];complete=result['complete']
                else:
                    allowed={'tool','arguments','items','fields','kind','offset','pages','limit','system','preset'}
                    if not isinstance(s,dict) or set(s)-allowed or not {'tool','items','fields','kind'}<=set(s) or s['kind'] not in {'inbox','content'}:
                        raise ValueError('exact source configuration')
                    tool=self.service.tools.get(s['tool'])
                    if not tool or tool['annotations']['destructiveHint'] or s['tool'].startswith('bin_') or (s['tool'].startswith('social_') and s['tool']!='social_feed_read') or not self.service.permitted(self.principal,tool):
                        raise PermissionError('original source scope required')
                    args=dict(s.get('arguments',{}));pages=s.get('pages',8 if s.get('system')=='cbb' else 1);limit=s.get('limit',100)
                    if type(pages)is not int or not 1<=pages<=(32 if s.get('system')=='cbb' else capacity('SOCIAL_PAGES',pages)) or type(limit)is not int or not 1<=limit<=100:raise ValueError('source pagination quota')
                    rows=[]
                    news=s.get('system')=='etp-darknews'
                    if news:args['limit']=limit
                    projected_bytes=0
                    for page in range(pages if not news or 'pages' in s else capacity('SOCIAL_NEWS_PAGES',2**53-1)):
                        if s.get('offset'):args[s['offset']]=page*limit
                        result=self.service.call(self.principal,s['tool'],args)
                        if result.get('isError'):raise PermissionError('native read rejected')
                        value=result['structuredContent']
                        items=field(value,s['items'])
                        if not isinstance(items,list) or len(items)>1000:raise ValueError('source item budget')
                        if news:
                            projected_bytes+=sum(len(encoded(item)) for item in items)
                            if projected_bytes>capacity('SOCIAL_INDEX_BYTES',RPC_BYTES):raise ValueError('source index byte quota')
                        rows.extend(items)
                        if len(rows)>(3200 if s.get('system')=='cbb' else capacity('SOCIAL_ROWS',max(3200,RPC_BYTES//256))):raise ValueError('source projection quota')
                        complete=value.get('complete')
                        if news:
                            if complete is True:break
                            cursor=value.get('next_cursor')
                            if not isinstance(cursor,str) or cursor<=args.get('after',''):raise ValueError('DarkNews cursor did not advance')
                            args['after']=cursor
                            continue
                        if s.get('system')=='cbb':
                            cursor=value.get('next_cursor')
                            if complete is True or cursor is None:break
                            if cursor==args.get('cursor'):raise ValueError('CBB cursor did not advance')
                            args['cursor']=cursor
                            continue
                        if not s.get('offset') or complete is True or len(items)<limit:break
                    if complete is None and s.get('offset'):complete=len(items)<limit
                normalized={};used=0
                for raw in rows:
                    mapping=s['fields'];native=field(raw,mapping.get('id','id'))
                    if not isinstance(native,str) or not 1<=len(native)<=512:raise ValueError('native item identity required')
                    item={k:field(raw,v) for k,v in mapping.items()}
                    if set(item)-{'id','title','text','author','proof','version','deleted','permissions','origin','url','timestamp'}:raise ValueError('projection field allowlist')
                    # Only explicitly configured summaries are indexed. Ciphertext
                    # and private keys have no field and are never decrypted here.
                    item.update(id=native,source=alias,kind=s['kind'])
                    if s.get('system'):item['system']=s['system']
                    if s.get('preset'):item['native_bridge']=True
                    item['deleted']=item.get('deleted') is True
                    item['version']=str(item.get('version') or hashlib.sha256(encoded(item)).hexdigest())
                    size=len(encoded(item))
                    if size>(524288 if s.get('system')=='cbb' else capacity('SOCIAL_ITEM_BYTES',RPC_BYTES)):raise ValueError('item projection budget')
                    if native in normalized:
                        if item!=normalized[native]:raise ValueError('conflicting native item revisions')
                        continue
                    used+=size
                    if used>(8*1024*1024 if s.get('system')=='cbb' else capacity('SOCIAL_INDEX_BYTES',RPC_BYTES)):raise ValueError('source index byte quota')
                    normalized[native]=item
                with self.db:
                    self.db.execute('DELETE FROM social_items WHERE owner=? AND source=?',(self.owner,alias))
                    self.db.execute('DELETE FROM social_search WHERE owner=? AND source=?',(self.owner,alias))
                    for item in normalized.values():
                        self.db.execute('INSERT INTO social_items VALUES(?,?,?,?,?,?,?)',(self.owner,alias,item['id'],item['version'],s['kind'],item['deleted'],json.dumps(item)))
                        if not item['deleted']:self.db.execute('INSERT INTO social_search VALUES(?,?,?,?)',(self.owner,alias,item['id'],str(item.get('title') or '')+' '+str(item.get('text') or '')))
                live.append(alias)
                status.append({'source':alias,'state':'complete' if complete is True else 'partial' if complete is False else 'bounded','observed':len(normalized)})
            except Exception as error:
                unavailable.append({'source':alias,'reason':type(error).__name__})
                status.append({'source':alias,'state':'unavailable'})
        # Fail closed on revocation, offline sources, removed grants or disabled
        # subscriptions: an old private projection cannot outlive source access.
        with self.db:
            for table in ['social_items','social_search']:
                if live:self.db.execute('DELETE FROM '+table+' WHERE owner=? AND source NOT IN ('+','.join('?' for _ in live)+')',(self.owner,*live))
                else:self.db.execute('DELETE FROM '+table+' WHERE owner=?',(self.owner,))
        return unavailable,status
    def query(self,kind='all',query='',limit=50,offset=0,unread=False):
        if kind not in {'all','inbox','content'} or type(limit)is not int or not 1<=limit<=100 or type(offset)is not int or not 0<=offset or not isinstance(query,str) or len(query)>512:raise ValueError('query bounds')
        unavailable,status=self.refresh();sql='SELECT i.payload,s.version FROM social_items i LEFT JOIN social_seen s ON s.owner=i.owner AND s.source=i.source AND s.id=i.id WHERE i.owner=? AND i.deleted=0';args=[self.owner]
        if kind!='all':sql+=' AND i.kind=?';args.append(kind)
        if unread:sql+=' AND (s.version IS NULL OR s.version<>i.version)'
        if query:
            sql+=' AND EXISTS(SELECT 1 FROM social_search f WHERE f.owner=i.owner AND f.source=i.source AND f.id=i.id AND social_search MATCH ?)';args.append('"'+query.replace('"','""')+'"')
        sql+=' ORDER BY i.source,i.id LIMIT ? OFFSET ?';args.extend([limit+1,offset])
        items=[]; active=[]; output_size=0; output_capped=False
        path = self.identity_path.with_name('social-identities-pq.sqlite') if self.config.get('identity_pq') is not None else self.identity_path
        if path.is_file() and self.config.get('network'):
            from .social_identity import configured
            links=configured(self.identity_path.parent,self.config)
            try:active=[v for v in links.list(self.owner)['items'] if v['state']=='linked']
            finally:links.close()
        from .social_catalog import matching_links
        for payload,seen in self.db.execute(sql,args):
            if len(items)==limit:
                output_capped=True
                break
            item=json.loads(payload);item['unread']=seen!=item['version']
            if item.get('system'):item['identity_link_ids']=matching_links(item,item['system'],active)
            output_size+=len(encoded(item))
            if output_size>capacity('SOCIAL_OUTPUT_BYTES',RPC_BYTES) and items:
                output_capped=True
                break
            items.append(item)
        return {'items':items,'unavailable':unavailable,'sources':status,'limit':limit,'offset':offset,
                'next_offset':offset+len(items) if output_capped else None,
                'native_permissions_rechecked':True}
