"""Opt-in, independent DCPM coin ledger. Fixed validator keys, bonded voting weights.
Finality certificates are portable; no production key, implicit bridge, or automatic mint.
Safety assumes <1/3 Byzantine active stake and durable validator vote locks.
"""
import copy, json, os, sqlite3, hashlib
from contextlib import contextmanager
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .dcpm_convergence import canonical, digest, hexid, amount, exact
from .dcpm_state_migration import patricia_root
MAX=10**12

def integer(v,lo=0,hi=MAX):
    if type(v) is not int or not lo<=v<=hi: raise ValueError('integer range')
    return v

def positive(v): return integer(v,1)
def sign(key,domain,obj): return key.sign(canonical([domain,obj])).hex()
def verify(key,domain,obj,sig):
    hexid(key)
    if not isinstance(sig,str) or len(sig)!=128: raise ValueError('signature shape')
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(sig),canonical([domain,obj]))

def genesis(g):
    exact(g,('network','balances','validators','reward','cap','unbond_delay','minimum_stake'),('protocol','signature_algorithm'))
    if g.get('protocol') is not None or 'signature_algorithm' in g:
        if g.get('protocol')!='round-v2' or g.get('signature_algorithm')!='ML-DSA-65':raise ValueError('unsupported protocol/signature policy')
    hexid(g['network']); cap=positive(g['cap']); integer(g['reward'],0,cap);integer(g['unbond_delay'],1,100000);minimum=positive(g['minimum_stake'])
    for k in ('balances','validators'):
        if not isinstance(g[k],dict) or len(g[k])>1024:raise ValueError('genesis map')
        for a,v in g[k].items():hexid(a);integer(v,0,cap)
    if not 1<=len(g['validators'])<=64 or any(v<minimum for v in g['validators'].values()):raise ValueError('validator genesis')
    s={'balances':dict(g['balances']),'stakes':dict(g['validators']),'pending':{},'nonces':{},'listings':{},'purchases':{},'supply':sum(g['balances'].values())+sum(g['validators'].values())}
    if not 0<s['supply']<=cap:raise ValueError('genesis supply')
    return s

def root(s):
    rows={b'supply':canonical(s['supply'])}
    for kind,table in s.items():
        if kind!='supply':
            for key,value in table.items():rows[(kind+':'+key).encode()]=canonical(value)
    return patricia_root(rows)
def adjust(s,a,n):
    b=s['balances'].get(a,0)+n;integer(b);s['balances'][a]=b

def transition(g,previous,txs,height,proposer):
    if not isinstance(txs,list) or len(txs)>128 or len(canonical(txs))>(900000 if g.get('protocol')=='round-v2' else 180000):raise ValueError('block budget')
    s=copy.deepcopy(previous)
    for envelope in txs:
        exact(envelope,('body','signature'));b=envelope['body'];exact(b,('chain','sender','nonce','action','params'))
        if b['chain']!=digest(g):raise ValueError('chain')
        a=hexid(b['sender']);nonce=positive(b['nonce'])
        if g.get('protocol')=='round-v2':
            from .dcpm_pq import verify as pqverify
            pqverify(a,'dcpm.coin.tx.v2',b,envelope['signature'])
        else:verify(a,'dcpm.coin.tx.v1',b,envelope['signature'])
        if nonce!=s['nonces'].get(a,0)+1:raise ValueError('nonce')
        s['nonces'][a]=nonce;p=b['params'];op=b['action']
        if op=='transfer':
            exact(p,('recipient','amount'));dest=hexid(p['recipient']);v=positive(p['amount']);adjust(s,a,-v);adjust(s,dest,v)
        elif op=='bond':
            exact(p,('amount',));v=positive(p['amount'])
            if a not in g['validators']:raise PermissionError('fixed validator electorate')
            adjust(s,a,-v);s['stakes'][a]+=v
        elif op=='unbond':
            exact(p,('amount',));v=positive(p['amount'])
            if a not in g['validators'] or s['stakes'][a]-v<g['minimum_stake'] or a in s['pending']:raise ValueError('minimum bond or pending unbond')
            s['stakes'][a]-=v;s['pending'][a]={'amount':v,'height':height+g['unbond_delay']}
        elif op=='claim':
            exact(p,());q=s['pending'].get(a)
            if not q or height<q['height']:raise ValueError('unbond not mature')
            adjust(s,a,q['amount']);del s['pending'][a]
        elif op=='list':
            exact(p,('package','price'));pkg=hexid(p['package']);price=positive(p['price']);listing=digest(['dcpm.package.v1',a,pkg])
            if len(s['listings'])>=10000 and listing not in s['listings']:raise ValueError('listing quota')
            s['listings'][listing]={'seller':a,'package':pkg,'price':price,'revision':nonce}
        elif op=='unlist':
            exact(p,('listing',));listing=hexid(p['listing'])
            if s['listings'].get(listing,{}).get('seller')!=a:raise PermissionError('seller')
            del s['listings'][listing]
        elif op=='pay':
            exact(p,('listing','package','seller','price','revision'));listing=hexid(p['listing']);q=s['listings'].get(listing)
            positive(p['price']);positive(p['revision']);hexid(p['seller']);hexid(p['package'])
            if not q or q!={k:p[k] for k in ('package','seller','price','revision')}:raise ValueError('listing changed')
            if a==q['seller']:raise ValueError('self purchase')
            if len(s['purchases'])>=100000:raise ValueError('purchase quota')
            adjust(s,a,-q['price']);adjust(s,q['seller'],q['price']);s['purchases'][digest(b)]={**q,'buyer':a,'listing':listing,'height':height}
        else:raise ValueError('action')
    reward=min(g['reward'],g['cap']-s['supply']);adjust(s,proposer,reward);s['supply']+=reward
    if s['supply']!=sum(s['balances'].values())+sum(s['stakes'].values())+sum(v['amount'] for v in s['pending'].values()):raise ValueError('supply invariant')
    if len(s['balances'])>100000 or len(s['nonces'])>100000:raise ValueError('account quota')
    return s

class Ledger:
    protocol=None
    def __init__(self,path,g):
        if g.get('protocol')!=self.protocol:raise ValueError('ledger protocol mismatch')
        self.g=copy.deepcopy(g);self.chain=digest(g);s=genesis(g);self.path=Path(path)
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        fd=os.open(self.path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            import stat
            if not stat.S_ISREG(os.fstat(fd).st_mode):raise ValueError('ledger file')
            os.fchmod(fd,0o600)
        finally:os.close(fd)
        with self.tx() as db:
            db.execute('CREATE TABLE IF NOT EXISTS head(id INTEGER PRIMARY KEY CHECK(id=1),chain TEXT,height INTEGER,hash TEXT,state TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS blocks(height INTEGER PRIMARY KEY,body TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS votes(height INTEGER,key TEXT,hash TEXT,signature TEXT,PRIMARY KEY(height,key))')
            db.execute('INSERT OR IGNORE INTO head VALUES(1,?,0,?,?)',(self.chain,self.chain,canonical(s).decode()))
            if db.execute('SELECT chain FROM head').fetchone()[0]!=self.chain:raise ValueError('genesis mismatch')
    @contextmanager
    def tx(self):
        db=sqlite3.connect(self.path,timeout=10,isolation_level=None)
        try:
            db.execute('PRAGMA trusted_schema=OFF');db.execute('BEGIN IMMEDIATE');yield db;db.commit()
        except BaseException:db.rollback();raise
        finally:db.close()
    def head(self,db):
        h,prev,s=db.execute('SELECT height,hash,state FROM head').fetchone();return h,prev,json.loads(s)
    def status(self):
        with self.tx() as db:
            h,p,s=self.head(db);return {'chain':self.chain,'height':h,'hash':p,'state_root':root(s),'state':s,'authority':'independent-dcpm-coin','consensus_confirmed':h>0}
    def propose(self,txs,proposer):
        with self.tx() as db:
            h,p,s=self.head(db);hexid(proposer)
            if proposer not in s['stakes']:raise PermissionError('validator')
            ns=transition(self.g,s,txs,h+1,proposer)
            return {'chain':self.chain,'height':h+1,'previous':p,'proposer':proposer,'transactions':txs,'state_root':root(ns)}
    def check(self,db,b):
        exact(b,('chain','height','previous','proposer','transactions','state_root'));h,p,s=self.head(db)
        if b['chain']!=self.chain or type(b['height']) is not int or b['height']!=h+1 or b['previous']!=p or b['proposer'] not in s['stakes']:raise ValueError('block continuity')
        ns=transition(self.g,s,b['transactions'],h+1,b['proposer'])
        if b['state_root']!=root(ns):raise ValueError('state root')
        return s,ns
    def vote(self,b,key):
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        a=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex();bh=digest(b)
        with self.tx() as db:
            s,_=self.check(db,b)
            if a not in s['stakes']:raise PermissionError('validator')
            row=db.execute('SELECT hash,signature FROM votes WHERE height=? AND key=?',(b['height'],a)).fetchone()
            if row:
                if row[0]!=bh:raise ValueError('conflicting vote locked')
                return {'validator':a,'signature':row[1]}
            sig=sign(key,'dcpm.coin.block.v1',b);db.execute('INSERT INTO votes VALUES(?,?,?,?)',(b['height'],a,bh,sig));return {'validator':a,'signature':sig}
    def commit(self,certificate):
        exact(certificate,('block','votes'))
        if len(canonical(certificate))>220000:raise ValueError('certificate budget')
        b=certificate['block'];vs=certificate['votes']
        if not isinstance(vs,list) or not 1<=len(vs)<=64:raise ValueError('votes')
        with self.tx() as db:
            s,ns=self.check(db,b);seen=set();weight=0
            for v in vs:
                exact(v,('validator','signature'));a=v['validator']
                if a in seen or a not in s['stakes']:raise ValueError('validator')
                verify(a,'dcpm.coin.block.v1',b,v['signature']);seen.add(a);weight+=s['stakes'][a]
            if weight*3<=sum(s['stakes'].values())*2 or b['proposer'] not in seen:raise ValueError('quorum or proposer signature')
            db.execute('INSERT INTO blocks VALUES(?,?)',(b['height'],canonical(certificate).decode()));db.execute('UPDATE head SET height=?,hash=?,state=? WHERE id=1',(b['height'],digest(b),canonical(ns).decode()))
            return {'height':b['height'],'hash':digest(b),'state_root':b['state_root'],'signed_weight':weight,'consensus_confirmed':True,'authority':'independent-dcpm-coin'}
    def block(self,height):
        positive(height)
        with self.tx() as db:
            row=db.execute('SELECT body FROM blocks WHERE height=?',(height,)).fetchone()
            if not row:raise KeyError('block')
            return json.loads(row[0])
    def packages(self,offset=0,limit=32):
        integer(offset,0,100000);integer(limit,1,50);s=self.status();rows=[]
        for k,q in sorted(s['state']['listings'].items())[offset:offset+limit]:
            rows.append({'id':k,'name':q['package'],'sha256':q['package'],'version':str(q['revision']),'repo':'dcpm-coin','status':'priced-reference-not-installable','price':q['price'],'seller':q['seller'],'authority':'independent-dcpm-coin','height':s['height']})
        return {'items':rows,'complete':offset+limit>=len(s['state']['listings'])}


def open_ledger(path,g):
    if g.get("protocol")=="round-v2":
        from .dcpm_round import RoundLedger
        return RoundLedger(path,g)
    return Ledger(path,g)
