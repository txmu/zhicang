"""Native CLI bridge to one unified certified governance ledger.
Each write uses an externally provisioned policy digest and a locally durable
trusted head. No local database mutation fallback. A changed head requires an
explicit refresh; this prevents silently using stale authorization state.
"""
from contextlib import contextmanager
import fcntl,hashlib,json,os,stat,tempfile,time
from pathlib import Path
from .governance_guard import enabled
from .governance_service import Client,advance,sync,exact_json
from .governance_finality import canon
from .certified_governance import Ledger
from .unified_governance import PROFILE,split,subpolicy

def require(x,msg):
    if not x:raise ValueError(msg)

def private(path,directory=False):
    p=Path(path).absolute();require(not any(x.is_symlink() for x in (p,*p.parents)),'unsafe governance configuration path');s=p.stat();require((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1) and s.st_uid==os.geteuid() and not s.st_mode&0o077,'private governance configuration/state required');return p

def load(path):
    p=private(path);require(p.stat().st_size<=16*1024**2,'configuration size limit');return exact_json(p.read_bytes())

def atomic(path,value):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.anchor-')
    try:
        with os.fdopen(fd,'wb') as f:f.write(canon(value));f.flush();os.fsync(f.fileno())
        os.replace(tmp,path);dfd=os.open(path.parent,os.O_RDONLY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

class NativeClient:
    def __init__(self,config):
        cfg=load(config);require(set(cfg)=={'schema','policy','policy_sha256','peers','state_root'} and cfg['schema']=='ziokt.native-certified.v1','exact native certified configuration required')
        self.root=private(cfg['state_root'],True);pf=private(cfg['policy']);raw=pf.read_bytes();require(hashlib.sha256(raw).hexdigest()==cfg['policy_sha256'],'policy digest mismatch');self.p=exact_json(raw);self.source=self.p.get('ordered_public');require(self.p.get('replay')=={self.source:PROFILE},'unified policy required');self.peers={n:Client(x,timeout=120) for n,x in load(cfg['peers']).items()};require(set(self.peers)==set(self.p['witnesses']),'peer set differs from trust policy')
    @classmethod
    def configured(cls):
        p=os.environ.get('ZIOKT_CERTIFIED_GOVERNANCE_CONFIG');require(p,'certified configuration missing');return cls(p)
    @contextmanager
    def locked(self):
        lock=self.root/'client.lock';fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            require(os.fstat(fd).st_nlink==1 and os.fstat(fd).st_uid==os.geteuid() and not os.fstat(fd).st_mode&0o077,'unsafe governance lock');fcntl.flock(fd,fcntl.LOCK_EX)
            ap=private(self.root/'anchor.json');anchor=load(ap);require(anchor is None or isinstance(anchor,dict) and set(anchor)=={'height','hash'} and type(anchor['height']) is int and anchor['height']>=1 and isinstance(anchor['hash'],str) and len(anchor['hash'])==64,'explicit trusted anchor required')
            l=Ledger(self.root/'observer.db',self.p)
            try:yield l,anchor,ap
            finally:l.close()
        finally:os.close(fd)
    def submit(self,domain,kind,args,*,at=None):
        at=int(time.time()) if at is None else at
        with self.locked() as (l,a,ap):
            r=advance(l,self.peers,a,event={'domain':domain,'kind':kind,'args':args,'at':at});atomic(ap,r['anchor']);require(r['submitted_event_finalized'],'another prepared event finalized; request not accepted');return r['result']
    def initialize(self):
        with self.locked() as (l,a,ap):
            require(a is None,'already initialized');r=advance(l,self.peers,None);atomic(ap,r['anchor']);return r['anchor']
    def refresh(self):
        with self.locked() as (l,a,ap):
            require(a is not None,'external initial anchor or explicit genesis required');sync(l,self.peers);r=l.read(a);atomic(ap,r['anchor']);return r['anchor']
    @contextmanager
    def read(self,domain):
        with self.locked() as (l,a,_):
            require(a is not None,'trusted finalized anchor required');sync(l,self.peers);s=l.read(a);require(s['anchor']==a,'certified head changed; explicitly refresh before reading');states=split(s['state'][self.source]);q=subpolicy(self.p,domain,states[domain]);state=states[domain]
            if domain=='federation':
                from .federated_replay import reconstructed
                with reconstructed(state,q) as e:yield e
            else:
                from .ordered_governance import reconstructed
                with reconstructed(state,q if q['generation'] in ('N','O','F') else True) as (e,_):yield e

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True);s=p.add_subparsers(dest='op',required=True);s.add_parser('initialize');s.add_parser('refresh');a=s.add_parser('submit');a.add_argument('--event',type=Path,required=True)
    a=p.parse_args();c=NativeClient(a.config)
    if a.op=='initialize':r=c.initialize()
    elif a.op=='refresh':r=c.refresh()
    else:
        e=load(a.event);require(set(e)=={'domain','kind','args','at'},'exact unified event required');r=c.submit(e['domain'],e['kind'],e['args'],at=e['at'])
    print(json.dumps(r,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
