"""Independent certified snapshot ledger v2. No trust in an unauthenticated parent.
The trusted policy pins the source set. Local application DBs remain provisional;
consumers read finalized snapshots from this independent ledger. Witnesses must
read their own authorized replicas, not a proposal's supplied state. This is a
quorum checkpoint protocol, not an autonomous BFT state-machine replicator.
"""
import argparse, hashlib, json, os, sqlite3
from pathlib import Path
from .governance_finality import canon, digest, verify_history, policy_check, crypt, snapshot

ZERO='0'*64

def policy(p):
    if not {'generation','network','witnesses','sources'}<=set(p) or set(p)-{'generation','network','witnesses','sources','replay','predecessor','native_communities','ordered_public','bft','federated_services','federated_reviewers','pq_verifier_sha256'}:raise ValueError('exact v2 policy required')
    if 'predecessor' in p:
        prev=p['predecessor']
        if set(prev)!={'policy','height','hash','roots'} or type(prev['height']) is not int or prev['height']<1 or set(prev['roots'])!=set(p['sources']) or any(not isinstance(h,str) or len(h)!=64 or any(c not in '0123456789abcdef' for c in h) for h in [prev['policy'],prev['hash'],*prev['roots'].values()]):raise ValueError('invalid predecessor anchor')
    unified='unified-governance-genesis-v1' in p.get('replay',{}).values()
    if unified:
        from .unified_governance import validate_policy
        validate_policy(p)
    if 'replay' in p:
        if not isinstance(p['replay'],dict) or not p['replay'] or set(p['replay'])-set(p['sources']) or any(v not in ('public-genesis-v1','pq-constitutional-genesis-v1','federated-governance-genesis-v1','unified-governance-genesis-v1') for v in p['replay'].values()) or p['generation']=='H':raise ValueError('unsupported semantic replay policy')
    pq='pq-constitutional-genesis-v1' in p.get('replay',{}).values()
    if pq:
        from .pq_replay import validate_policy
        validate_policy(p)
    elif 'pq_verifier_sha256' in p and not unified:raise ValueError('verifier pin only allowed in PQ replay policy')
    fed='federated-governance-genesis-v1' in p.get('replay',{}).values()
    if fed:
        from .federated_replay import validate_policy
        validate_policy(p)
    elif not unified and ('federated_services' in p or 'federated_reviewers' in p):raise ValueError('federated trust only valid in federated replay profile')
    if not isinstance(p['sources'],dict) or not p['sources']:raise ValueError('pin all state sources and tables')
    for name,tables in p['sources'].items():
        if not isinstance(name,str) or not name or not isinstance(tables,list) or not tables or sorted(set(tables))!=tables:raise ValueError('canonical source schema required')
    if 'ordered_public' in p:
        source=p['ordered_public']
        if not isinstance(source,str) or set(p['sources'])!={source} or set(p.get('replay',{}))!={source} or p['replay'][source] not in ('public-genesis-v1','pq-constitutional-genesis-v1','federated-governance-genesis-v1','unified-governance-genesis-v1'):raise ValueError('ordered public domain requires exactly one semantically replayed source')
    native=p.get('native_communities',{})
    if not isinstance(native,dict) or set(native)-set(p['sources']) or set(native)&set(p.get('replay',{})):raise ValueError('invalid native Community source mapping')
    for name,trust in native.items():
        if p['sources'][name]!=['policies','records'] or not isinstance(trust,dict) or set(trust) not in ({'owner','community_id'},{'owner','community_id','pq_owner'}):raise ValueError('exact native Community source contract required')
        if 'pq_owner' in trust and (p['generation'] not in ('N','O','F') or not isinstance(trust['pq_owner'],str) or len(trust['pq_owner'])!=3904 or any(c not in '0123456789abcdef' for c in trust['pq_owner'])):raise ValueError('invalid pinned native PQ owner root')
        if not isinstance(trust['owner'],str) or len(trust['owner'])!=64 or any(c not in '0123456789abcdef' for c in trust['owner']) or not isinstance(trust['community_id'],str) or not trust['community_id']:raise ValueError('invalid pinned Community trust')
    if 'bft' in p:
        from .bft_governance import PROFILE
        if p['bft']!=PROFILE:raise ValueError('unsupported BFT profile')
        names=set(p['sources']);replayed=set(p.get('replay',{}));native_names=set(native)
        if not (names==native_names or names==replayed and p.get('ordered_public') in names):raise ValueError('BFT requires native Community verification or ordered semantic replay for every source')
    return policy_check({k:p[k] for k in ('generation','network','witnesses')})

def check_sources(p, sources):
    if set(sources)!=set(p['sources']):raise ValueError('missing or extra state sources')
    for name,tables in sources.items():
        if set(tables)!=set(p['sources'][name]):raise ValueError('missing or extra tables: '+name)
        for table,data in tables.items():
            if set(data)!={'columns','rows'} or len(set(data['columns']))!=len(data['columns']) or any(len(row)!=len(data['columns']) for row in data['rows']) or data['rows']!=sorted(data['rows'],key=canon):raise ValueError('noncanonical table: '+table)
        verify_history(tables)
        if name in p.get('native_communities',{}):
            from .governance_replica import structural_verify
            structural_verify(tables,p['native_communities'][name])
        if p.get('replay',{}).get(name)=='public-genesis-v1':
            from .public_replay import verify_public_state
            verify_public_state(tables)
        if p.get('replay',{}).get(name)=='pq-constitutional-genesis-v1':
            from .pq_replay import verify_state
            verify_state(tables,p)
        if p.get('replay',{}).get(name)=='federated-governance-genesis-v1':
            from .federated_replay import verify_state
            verify_state(tables,p)
        if p.get('replay',{}).get(name)=='unified-governance-genesis-v1':
            from .unified_governance import verify_state
            verify_state(tables,p)
        if name==p.get('ordered_public') and p.get('replay',{}).get(name) not in ('federated-governance-genesis-v1','unified-governance-genesis-v1'):
            from .ordered_governance import ordered_rules
            ordered_rules(tables,allow_pq=p.get('replay',{}).get(name)=='pq-constitutional-genesis-v1')

def extend(old,new,p=None):
    if p and 'ordered_public' in p:
        source=p['ordered_public'];before=old[source]['governance_history']['rows'];after=new[source]['governance_history']['rows']
        if len(after)!=len(before)+1:raise ValueError('ordered public checkpoint requires exactly one new event')
    for name,t in old.items():
        h=t.get('governance_history',{}).get('rows',[])
        nh=new[name].get('governance_history',{}).get('rows',[])
        ordered=lambda r:sorted(r,key=lambda x:x[0])
        if ordered(nh)[:len(h)]!=ordered(h):raise ValueError('history truncation or replacement: '+name)
        if p and name in p.get('native_communities',{}):
            for table in ('policies','records'):
                if not {canon(r) for r in t[table]['rows']}<={canon(r) for r in new[name][table]['rows']}:raise ValueError('native governance history truncated or replaced: '+name+'/'+table)

def header(p,previous,sources):
    check_sources(p,sources)
    roots={k:digest(v) for k,v in sources.items()}
    if previous is None and 'ordered_public' in p and 'predecessor' not in p and sources[p['ordered_public']]['governance_history']['rows']:raise ValueError('ordered public genesis must be empty')
    if previous is None and 'predecessor' in p and roots!=p['predecessor']['roots']:raise ValueError('new epoch genesis must reproduce predecessor state')
    return {'schema':'ziokt.governance-finality.v2','policy':digest(p),'generation':p['generation'],'network':p['network'],'height':previous['height']+1 if previous else 1,'parent':digest(previous) if previous else ZERO,'roots':roots}

def verify_certificate(p,cert,previous,sources):
    h=header(p,previous,sources)
    if 'bft' in p:
        from .bft_governance import verify_final
        return verify_final(p,cert,h)
    if set(cert)!={'checkpoint','signatures'} or cert['checkpoint']!=h:raise ValueError('certificate context mismatch')
    sigs=cert['signatures']; keys=p['witnesses']
    if not isinstance(sigs,dict) or set(sigs)-set(keys) or len(sigs)<policy(p):raise ValueError('quorum not met')
    if not all(crypt(keys[k],canon(h),v) for k,v in sigs.items()):raise ValueError('invalid certificate signature')
    return h

class Ledger:
    def __init__(self,path,p):
        policy(p);self.p=p;path=Path(path).absolute()
        if any(q.is_symlink() for q in (path,*path.parents)):raise ValueError('symlink state forbidden')
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        if not path.exists():path.touch(mode=0o600,exist_ok=False)
        if path.stat().st_nlink!=1 or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077:raise ValueError('private independent state required')
        self.db=sqlite3.connect(path,timeout=20);self.db.execute('PRAGMA synchronous=FULL')
        with self.db:
            self.db.execute('CREATE TABLE IF NOT EXISTS config (id INTEGER PRIMARY KEY CHECK(id=1), policy TEXT NOT NULL)')
            self.db.execute('INSERT OR IGNORE INTO config VALUES (1,?)',(canon(p).decode(),))
            if self.db.execute('SELECT policy FROM config').fetchone()[0]!=canon(p).decode():raise ValueError('policy mismatch; use a new explicit trust domain')
            self.db.execute('CREATE TABLE IF NOT EXISTS chain (height INTEGER PRIMARY KEY, cert TEXT NOT NULL, state TEXT NOT NULL)')
            self.db.execute('CREATE TABLE IF NOT EXISTS votes (height INTEGER PRIMARY KEY, hash TEXT NOT NULL)')
            self.db.execute('CREATE TABLE IF NOT EXISTS rotation_seal (id INTEGER PRIMARY KEY CHECK(id=1),certificate TEXT NOT NULL)')
    def close(self):self.db.close()
    def validated_head(self):
        prior=None;old=None
        for height,c,s in self.db.execute('SELECT height,cert,state FROM chain ORDER BY height'):
            cert=json.loads(c);sources=json.loads(s)
            if old is not None:extend(old,sources,self.p)
            h=verify_certificate(self.p,cert,prior,sources)
            if height!=h['height']:raise ValueError('invalid ledger sequence')
            prior,old=h,sources
        return prior,old
    def require_unsealed(self):
        if self.db.execute('SELECT 1 FROM rotation_seal WHERE id=1').fetchone():raise ValueError('witness epoch sealed; use certified successor policy')
    def propose(self,sources):
        self.require_unsealed()
        prior,old=self.validated_head()
        if old is not None:extend(old,sources,self.p)
        return header(self.p,prior,sources)
    def sign(self,sources,proposed,name,keyfile,*,replicas=None):
        if 'bft' in self.p:raise ValueError('BFT domain requires prepare and commit protocol')
        # This is mandatory for every source type, including ordinary SQLite and
        # public semantic replay. Never authorize a caller-supplied snapshot alone.
        if replicas is None:raise ValueError('independent local replica verification required')
        if canon(capture_replicas(self.p,replicas))!=canon(sources):raise ValueError('local replica differs from proposed state')
        if name not in self.p['witnesses']:raise ValueError('not a witness')
        from .governance_replica import private_file
        key_material=private_file(keyfile,128*1024).decode('utf-8')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            h=self.propose(sources)
            if 'ordered_public' in self.p and h['height']>1:
                from .ordered_governance import check_clock
                check_clock(sources[self.p['ordered_public']],allow_pq=self.p['replay'][self.p['ordered_public']]=='pq-constitutional-genesis-v1')
            if h!=proposed:raise ValueError('proposal differs from independently obtained state or head')
            old=self.db.execute('SELECT hash FROM votes WHERE height=?',(h['height'],)).fetchone()
            if old and old[0]!=digest(h):raise ValueError('conflicting vote')
            sig=crypt(key_material,canon(h))
            if not crypt(self.p['witnesses'][name],canon(h),sig):raise ValueError('wrong witness key')
            self.db.execute('INSERT OR IGNORE INTO votes VALUES (?,?)',(h['height'],digest(h)))
        return sig
    def accept(self,cert,sources):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');self.require_unsealed()
            prior,old=self.validated_head()
            if old is not None:extend(old,sources,self.p)
            h=verify_certificate(self.p,cert,prior,sources)
            self.db.execute('INSERT INTO chain VALUES (?,?,?)',(h['height'],canon(cert).decode(),canon(sources).decode()))
        return h
    def read(self,anchor=None):
        h,s=self.validated_head()
        if h is None:raise ValueError('no finalized state')
        if anchor is not None:
            a=self.db.execute('SELECT cert FROM chain WHERE height=?',(anchor['height'],)).fetchone()
            if not a or digest(json.loads(a[0])['checkpoint'])!=anchor['hash']:raise ValueError('external anchor mismatch or rollback')
        return {'checkpoint':h,'state':s,'anchor':{'height':h['height'],'hash':digest(h)}}
    def import_chain(self,incoming):
        """Validate the complete suffix before a single atomic commit."""
        if not isinstance(incoming,list):raise ValueError('chain list required')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            prior,old=self.validated_head()
            existing=[{'certificate':json.loads(c),'sources':json.loads(s)} for c,s in self.db.execute('SELECT cert,state FROM chain ORDER BY height')]
            # Different valid quorum subsets may certify the same checkpoint.
            # Compare the authenticated checkpoint/state, not the particular set
            # of signatures. Validate every supplied prefix certificate as well.
            if len(incoming)<len(existing):raise ValueError('truncated chain')
            incoming_parent=None
            for local,remote in zip(existing,incoming):
                if not isinstance(remote,dict) or set(remote)!={'certificate','sources'}:raise ValueError('invalid chain entry')
                h=verify_certificate(self.p,remote['certificate'],incoming_parent,remote['sources'])
                if h!=local['certificate']['checkpoint'] or canon(remote['sources'])!=canon(local['sources']):raise ValueError('conflicting chain')
                incoming_parent=h
            if len(incoming)>len(existing):self.require_unsealed()
            for entry in incoming[len(existing):]:
                if set(entry)!={'certificate','sources'}:raise ValueError('invalid chain entry')
                cert,sources=entry['certificate'],entry['sources']
                if old is not None:extend(old,sources,self.p)
                h=verify_certificate(self.p,cert,prior,sources)
                self.db.execute('INSERT INTO chain VALUES (?,?,?)',(h['height'],canon(cert).decode(),canon(sources).decode()))
                prior,old=h,sources
            if prior is None:raise ValueError('no finalized state')
        return self.read()
    def export(self):
        self.validated_head()
        return [{'certificate':json.loads(c),'sources':json.loads(s)} for c,s in self.db.execute('SELECT cert,state FROM chain ORDER BY height')]

def capture(p,paths):
    """Capture authorized local replica DBs; no caller-provided proposal data.
    All DB write locks are acquired in fixed order before snapshotting. This
    cannot turn independently committed native actions into a distributed transaction.
    """
    if set(paths)!=set(p['sources']):raise ValueError('exact source mapping required')
    resolved=[]
    for value in paths.values():
        q=Path(value).absolute()
        if any(x.is_symlink() for x in (q,*q.parents)) or not q.is_file():raise ValueError('unsafe replica database path')
        info=q.stat()
        if info.st_uid!=os.geteuid() or info.st_mode&0o022 or info.st_nlink!=1:raise ValueError('owner-controlled independent database required')
        resolved.append(q.resolve(strict=True))
    if len({(v.stat().st_dev,v.stat().st_ino) for v in resolved})!=len(resolved):raise ValueError('duplicate physical database sources')
    connections={}
    try:
        for name,path in sorted(paths.items()):
            db=sqlite3.connect(Path(path).resolve(strict=True).as_uri()+'?mode=rw',uri=True,timeout=20)
            connections[name]=db;db.execute('BEGIN IMMEDIATE')
        sources={name:snapshot(db) for name,db in connections.items()};check_sources(p,sources);return sources
    finally:
        for db in connections.values():db.rollback();db.close()

def capture_replicas(p,replicas):
    """The operator config is independent of the proposed state and includes no remote inputs."""
    if set(replicas)!=set(p['sources']):raise ValueError('exact local replica configuration required')
    native=p.get('native_communities',{});ordinary={};sources={}
    from .governance_replica import capture_community
    for name,config in replicas.items():
        if name in native:sources[name]=capture_community(native[name],config)
        else:
            if set(config)!={'kind','path'} or config['kind']!='sqlite':raise ValueError('exact local SQLite configuration required')
            ordinary[name]=config['path']
    if ordinary:
        # Capture a subset with its actual policy schema, without silently dropping replay requirements.
        subset={**p,'sources':{k:p['sources'][k] for k in ordinary}}
        subset.pop('native_communities',None);subset.pop('predecessor',None)
        if 'replay' in subset:
            subset['replay']={k:v for k,v in subset['replay'].items() if k in ordinary}
            if not subset['replay']:subset.pop('replay')
        sources.update(capture(subset,ordinary))
    check_sources(p,sources)
    return sources

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--policy',required=True);a.add_argument('--ledger',required=True)
    sub=a.add_subparsers(dest='op',required=True)
    for op in ('propose','sign','accept'):
        s=sub.add_parser(op)
        if op=='sign':s.add_argument('--replicas',required=True,help='private local replica config, not proposal state');s.add_argument('--proposal',required=True);s.add_argument('--name',required=True);s.add_argument('--key',required=True)
        else:s.add_argument('--sources',required=True)
        if op=='accept':s.add_argument('--certificate',required=True)
    s=sub.add_parser('read');s.add_argument('--anchor');sub.add_parser('export')
    s=sub.add_parser('capture');g=s.add_mutually_exclusive_group(required=True);g.add_argument('--databases',help='legacy JSON mapping source name to local DB path');g.add_argument('--replicas',help='private typed local replica config')
    s=sub.add_parser('community-tally');s.add_argument('--source',required=True);s.add_argument('--anchor',required=True);s.add_argument('--proposal-id',required=True);s.add_argument('--replicas',required=True)
    s=sub.add_parser('import');s.add_argument('--chain',required=True)
    v=a.parse_args();load=lambda p:json.loads(Path(p).read_text());l=Ledger(v.ledger,load(v.policy))
    try:
        if v.op=='capture':
            if v.replicas:
                from .governance_replica import private_file
                r=capture_replicas(l.p,json.loads(private_file(v.replicas,1024*1024)))
            else:r=capture(l.p,load(v.databases))
        elif v.op=='propose':r=l.propose(load(v.sources))
        elif v.op=='sign':
            from .governance_replica import private_file
            replicas=json.loads(private_file(v.replicas,1024*1024));sources=capture_replicas(l.p,replicas)
            r={v.name:l.sign(sources,load(v.proposal),v.name,v.key,replicas=replicas)}
        elif v.op=='community-tally':
            from .governance_replica import private_file,certified_tally
            r=certified_tally(l,v.source,load(v.anchor),v.proposal_id,json.loads(private_file(v.replicas,1024*1024))[v.source])
        elif v.op=='accept':r=l.accept(load(v.certificate),load(v.sources))
        elif v.op=='read':r=l.read(load(v.anchor) if v.anchor else None)
        elif v.op=='export':r=l.export()
        else:
            r=l.import_chain(load(v.chain))
        print(json.dumps(r,ensure_ascii=False,indent=2))
    finally:l.close()
if __name__=='__main__':main()
