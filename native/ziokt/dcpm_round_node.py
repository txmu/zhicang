"""Explicit peer, pull-based round-v2 node. No discovery or remote key access.
Loopback HTTP for local tests; HTTPS with an operator CA for non-loopback.
A fixed validator set is required. This is an experimental coordinator.
"""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import argparse,getpass,json,ipaddress,ssl,time,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.request import build_opener,ProxyHandler,HTTPSHandler,HTTPRedirectHandler
from urllib.parse import urlsplit
from pathlib import Path
from .dcpm_round import RoundLedger,NIL,MAX_CERT
from .dcpm_convergence import canonical,digest,exact,hexid
from .dcpm_coin import transition
from .dcpm_pq import Key,verify
MAX_FEED = capacity("DCPM_ROUND_NODE_MAX_FEED", 12*1024*1024)
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kw):raise ValueError('peer redirect forbidden')

def peer_url(u):
    p=urlsplit(u)
    if p.scheme not in ('http','https') or not p.hostname or p.username or p.password or p.path not in ('','/') or p.query or p.fragment or p.port is None:raise ValueError('explicit peer endpoint required')
    if p.scheme=='http' and not ipaddress.ip_address(p.hostname).is_loopback:raise ValueError('nonloopback requires TLS')
    return u.rstrip('/')

class Driver:
    def __init__(self,ledger,key,peers,bind,timeout=3,ca=None,cert=None,tls_key=None,empty=False,limit=0,transactions=()):
        self.ledger=ledger;self.key=key;self.peers=[peer_url(x) for x in peers];self.timeout=float(timeout);self.empty=empty;self.limit=limit
        if not 0.5<=self.timeout<=60 or len(self.peers)>16 or len(ledger.g['validators'])>16:raise ValueError('driver limit')
        if key.identity not in ledger.g['validators']:raise PermissionError('validator identity')
        self.ctx=ssl.create_default_context(cafile=ca);self.opener=build_opener(ProxyHandler({}),HTTPSHandler(context=self.ctx),NoRedirect());self.pending=[];self.messages={};self.lock=threading.Lock();self.feed=b'{"messages":[],"height":0,"transactions":[],"valid":null}';self.height=0
        if len(transactions)>64 or len(canonical(transactions))>900000:raise ValueError('pending transaction budget')
        for tx in transactions:self.accept_tx(tx)
        if not ipaddress.ip_address(bind[0]).is_loopback and not (cert and tls_key):raise ValueError('nonloopback TLS required')
        driver=self
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                try:
                    if self.path=='/v2/feed':
                        with driver.lock:raw=driver.feed
                    elif self.path.startswith('/v2/block/'):
                        n=self.path.removeprefix('/v2/block/');
                        if not n.isdigit() or len(n)>12:raise ValueError('height')
                        raw=canonical(driver.ledger.block(int(n)))
                    else:self.send_error(404);return
                    self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
                except (KeyError,ValueError):self.send_error(404)
                except (OSError,ConnectionError):pass
            def log_message(self,*args):pass
            def setup(self):super().setup();self.connection.settimeout(3)
        class BoundedServer(ThreadingHTTPServer):
            slots=threading.BoundedSemaphore(12)
            daemon_threads=True
            def process_request(self,request,address):
                if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
                try:super().process_request(request,address)
                except BaseException:self.slots.release();raise
            def process_request_thread(self,request,address):
                try:super().process_request_thread(request,address)
                finally:self.slots.release()
        self.server=BoundedServer(bind,Handler)
        if cert or tls_key:
            if not cert or not tls_key:raise ValueError('TLS pair')
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(cert,tls_key);self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
    def accept_tx(self,tx):
        exact(tx,('body','signature'));b=tx['body'];exact(b,('chain','sender','nonce','action','params'))
        if b['chain']!=self.ledger.chain or type(b['nonce']) is not int or not 1<=b['nonce']<=10**12 or len(canonical(tx))>20000:raise ValueError('tx context')
        if len(self.pending)>=64 or any(x['body']['sender']==b['sender'] and x['body']['nonce']==b['nonce'] for x in self.pending):return
        a=hexid(b['sender']);verify(a,'dcpm.coin.tx.v2',b,tx['signature'])
        if b['nonce']<=self.ledger.status()['state']['nonces'].get(a,0):return
        self.pending.append(tx)
    def prune(self):
        s=self.ledger.status()['state'];self.pending=[x for x in self.pending if x['body']['nonce']>s['nonces'].get(x['body']['sender'],0)]
    def select_transactions(self):
        self.prune();status=self.ledger.status();s=status['state'];selected=[]
        for x in sorted(self.pending,key=lambda x:(x['body']['sender'],x['body']['nonce'])):
            try:transition(self.ledger.g,s,selected+[x],status['height']+1,self.key.identity);selected.append(x)
            except (ValueError,PermissionError,TypeError,KeyError):pass
        return selected
    def get(self,peer,path,cap):
        with self.opener.open(peer+path,timeout=min(2,self.timeout)) as r:
            data=r.read(cap+1)
            if len(data)>cap:raise ValueError('peer response budget')
            return json.loads(data)
    def add(self,m,height,r):
        b=m['body'];rr=b['round'];phase='proposal' if 'block' in b else b['phase'];key=b.get('leader',b.get('validator'))
        if type(rr)is not int or b['height']!=height or not max(0,r-4)<=rr<=r+4:return
        k=(rr,phase,key)
        if k in self.messages:return # first validated message per signer/phase/round
        self.ledger.check_message(m);self.messages[k]=m
    def qc(self,r,phase,bh):
        votes=[v for (rr,p,k),v in self.messages.items() if rr==r and p==phase and v['body']['block_hash']==bh]
        s=self.ledger.status()['state']['stakes']
        if sum(s[v['body']['validator']] for v in votes)*3<=sum(s.values())*2:return None
        return {'round':r,'votes':sorted(votes,key=lambda v:v['body']['validator'])}
    def publish(self,h,r):
        own=self.ledger.signed_messages();data=canonical({'height':h-1,'messages':own,'transactions':self.pending,'valid':self.ledger.round_status()['valid']})
        if len(data)>MAX_FEED:raise ValueError('feed budget')
        with self.lock:self.feed=data
    def run(self):
        t=threading.Thread(target=self.server.serve_forever,daemon=True);t.start();phase_key=None;started=0;did_prev=did_pre=False;proposed=False
        try:
            while True:
                st=self.ledger.round_status();h,r=st['height'],st['round'];now=time.monotonic()
                if self.limit and h>self.limit:
                    self.prune();self.publish(h,r);print('FINAL',json.dumps(self.ledger.status(),sort_keys=True),flush=True);time.sleep(min(5,self.timeout*2));return
                if phase_key!=(h,r):
                    if self.height!=h:self.messages.clear();self.height=h
                    self.messages={k:v for k,v in self.messages.items() if max(0,r-4)<=k[0]<=r+4};phase_key=(h,r);started=now;did_prev=did_pre=proposed=False
                for m in self.ledger.signed_messages():self.add(m,h,r)
                self.publish(h,r)
                caught=False
                for peer in self.peers:
                    try:
                        f=self.get(peer,'/v2/feed',MAX_FEED);exact(f,('height','messages','transactions','valid'))
                        if type(f['height']) is not int or not isinstance(f['messages'],list) or len(f['messages'])>64:raise ValueError('feed')
                        if f['height']>=h:
                            c=self.get(peer,'/v2/block/'+str(h),MAX_CERT);self.ledger.commit(c);caught=True;break
                        if not isinstance(f['transactions'],list) or len(f['transactions'])>64:raise ValueError('tx feed')
                        if f['valid'] is not None:
                            try:self.ledger.observe_valid(f['valid'])
                            except (ValueError,KeyError,TypeError,PermissionError):pass
                        for tx in f['transactions']:
                            try:self.accept_tx(tx)
                            except (ValueError,KeyError,TypeError,PermissionError):pass
                        for m in f['messages']:
                            try:self.add(m,h,r)
                            except (ValueError,KeyError,TypeError,PermissionError):pass
                    except (OSError,ValueError,KeyError,TypeError,PermissionError):pass
                if caught:
                    self.prune();continue
                # A quorum of future-round votes may accelerate a lagging node; never discard locks.
                jumped=False
                for rr in range(r+4,r,-1):
                    for phase in ('precommit','prevote'):
                        votes=[m for (rv,p,k),m in self.messages.items() if rv==rr and p==phase]
                        if votes:
                            try:self.ledger.catchup_round(rr,votes,phase);jumped=True;break
                            except ValueError:pass
                    if jumped:break
                if jumped:continue
                # Commit from any observed round, including older certificates.
                proposals=[(rr,m['body']['block'],m) for (rr,p,k),m in self.messages.items() if p=='proposal' and rr<=r]
                carries=[];committed=False
                for rr,b,m in proposals:
                    bh=digest(b);q=self.qc(rr,'prevote',bh)
                    if q:
                        c=self.qc(rr,'precommit',bh)
                        if c:
                            self.ledger.commit({'block':b,'prevotes':q,'precommits':c});self.prune();committed=True;break
                        if rr<r:
                            carry={'block':b,'qc':q};self.ledger.observe_valid(carry);carries.append(carry)
                if committed:continue
                st=self.ledger.round_status()
                if st['valid'] and st['valid']['qc']['round']<r:carries.append(st['valid'])
                deadline=min(60,self.timeout*(1+r*.25));elapsed=time.monotonic()-started
                if st['leader']==self.key.identity and not proposed:
                    existing=self.messages.get((r,'proposal',self.key.identity))
                    if existing:proposed=True
                    elif self.empty or self.pending or carries or st['valid']:
                        try:
                            txs=self.select_transactions()
                            if txs or self.empty or carries or st['valid']:
                                m=self.ledger.make_proposal(self.key,txs,max(carries,key=lambda x:x['qc']['round']) if carries else None);self.add(m,h,r);proposed=True
                        except (ValueError,PermissionError):proposed=True
                proposal=self.messages.get((r,'proposal',st['leader']))
                if not did_prev and (proposal is not None or elapsed>=deadline):
                    if (r,'prevote',self.key.identity) not in self.messages:self.add(self.ledger.prevote(self.key,proposal),h,r)
                    did_prev=True
                if not did_pre and did_prev:
                    b=proposal['body']['block'] if proposal else None;q=self.qc(r,'prevote',digest(b)) if b else None
                    nil=self.qc(r,'prevote',NIL)
                    if q or nil or elapsed>=2*deadline:
                        if (r,'precommit',self.key.identity) not in self.messages:self.add(self.ledger.precommit(self.key,b if q else None,q or nil),h,r)
                        did_pre=True
                self.publish(h,r)
                if did_pre and elapsed>=3*deadline:
                    self.ledger.advance(r+1);print('VIEW',h,r+1,flush=True)
                time.sleep(.08)
        finally:self.server.shutdown();self.server.server_close();t.join(3)

def main():
    p=argparse.ArgumentParser();p.add_argument('--config',required=True);a=p.parse_args();c=json.loads(Path(a.config).read_text());exact(c,('genesis','genesis_sha256','db','key','bind','peers'),('timeout','ca','cert','tls_key','produce_empty','max_height','transactions'))
    if digest(c['genesis'])!=c['genesis_sha256']:raise ValueError('genesis pin')
    key=Key(c['key'],getpass.getpass('DCPM ML-DSA key password: ').encode());host,port=c['bind'].rsplit(':',1)
    d=Driver(RoundLedger(c['db'],c['genesis']),key,c['peers'],(host,int(port)),c.get('timeout',3),c.get('ca'),c.get('cert'),c.get('tls_key'),c.get('produce_empty',False),c.get('max_height',0),c.get('transactions',[]));d.run()
if __name__=='__main__':main()
