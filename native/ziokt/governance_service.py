"""Independent governance witness RPC and bounded quorum coordinator.
Transport is an owner-private Unix socket or explicitly pinned mutual TLS 1.3.
No request is accepted as final until a verified prepare/commit certificate is
stored. No native business operation is invoked by a witness. Local raw databases
remain provisional; applications must consume the authenticated ledger interface.
"""
from __future__ import annotations
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import argparse,hashlib,json,os,socket,ssl,stat,struct,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from .governance_finality import canon,digest,crypt
from .certified_governance import Ledger,verify_certificate,extend
from .bft_governance import Replica,leader,quorum,check_changes,finalize,vote_body

DEFAULT_LIMIT=64*1024**2
MAX_LIMIT = capacity("GOVERNANCE_SERVICE_MAX_LIMIT", 512*1024**2)


def require(ok,msg):
    if not ok:raise ValueError(msg)


def private_socket(path, *, exists):
    path=Path(path).absolute();require(not any(x.is_symlink() for x in (path,*path.parents)),'symlink socket path')
    parent=path.parent.stat();require(parent.st_uid==os.geteuid() and not parent.st_mode&0o077,'private socket directory required')
    if exists:
        s=path.stat();require(stat.S_ISSOCK(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,'private Unix socket required')
    else:require(not path.exists(),'socket already exists')
    return str(path)


def exact_json(raw):
    def pairs(x):
        o={}
        for k,v in x:require(k not in o,'duplicate JSON key');o[k]=v
        return o
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('nonfinite JSON')))


def read_exact(conn,n):
    data=bytearray()
    while len(data)<n:
        b=conn.recv(min(65536,n-len(data)))
        if not b:raise EOFError('truncated RPC message')
        data.extend(b)
    return bytes(data)


def recv(conn,limit):
    n=struct.unpack('!I',read_exact(conn,4))[0];require(0<n<=limit,'RPC message too large');return exact_json(read_exact(conn,n))


def send(conn,obj,limit):
    data=canon(obj);require(len(data)<=limit,'RPC response exceeds configured limit');conn.sendall(struct.pack('!I',len(data))+data)


def pin(cert):return hashlib.sha256(cert).hexdigest()


def tls_context(config,server):
    ctx=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH if server else ssl.Purpose.SERVER_AUTH,cafile=config['ca']);ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(config['cert'],config['key']);return ctx


def bounds(limit,timeout):
    require(type(limit) is int and 1024<=limit<=MAX_LIMIT,'invalid RPC size budget');require(type(timeout) in (int,float) and 0<timeout<=600,'invalid RPC timeout')


class Client:
    def __init__(self,config,*,limit=DEFAULT_LIMIT,timeout=15):
        bounds(limit,timeout);self.config=config;self.limit=limit;self.timeout=timeout
        require(isinstance(config,dict),'explicit peer configuration required')
        if config.get('transport')=='unix':require(set(config)=={'transport','path'},'exact Unix peer configuration required')
        else:require(config.get('transport')=='tls' and set(config)=={'transport','host','port','server_name','server_sha256','ca','cert','key'},'exact pinned TLS peer configuration required')
    def call(self,op,**args):
        c=self.config
        if c['transport']=='unix':
            conn=socket.socket(socket.AF_UNIX);conn.settimeout(self.timeout)
            try:conn.connect(private_socket(c['path'],exists=True))
            except BaseException:conn.close();raise
        else:
            raw=socket.create_connection((c['host'],c['port']),timeout=self.timeout)
            try:
                conn=tls_context(c,False).wrap_socket(raw,server_hostname=c['server_name']);require(pin(conn.getpeercert(binary_form=True))==c['server_sha256'],'peer TLS certificate pin mismatch')
            except BaseException:raw.close();raise
        with conn:
            send(conn,{'op':op,'args':args},self.limit);r=recv(conn,self.limit)
        require(isinstance(r,dict) and set(r) in ({'ok','value'},{'ok','error'}),'invalid response')
        require(r['ok'] is True,'witness refused: '+str(r.get('error','unknown'))[:512]);return r['value']


def ordered_service(ledger):
    source=ledger.p.get('ordered_public');profile=ledger.p.get('replay',{}).get(source)
    if profile=='unified-governance-genesis-v1':
        from .unified_governance import OrderedUnified
        return OrderedUnified(ledger)
    if profile=='federated-governance-genesis-v1':
        from .federated_replay import OrderedFederated
        return OrderedFederated(ledger)
    if profile in ('public-genesis-v1','constitutional-genesis-v2','pq-constitutional-genesis-v1'):
        from .ordered_governance import OrderedPublic
        return OrderedPublic(ledger)
    raise ValueError('this policy requires independently captured native sources')


RPC={
 'status':set(),'export':set(),'import':{'chain'},'derive':{'event'},'native-capture':set(),'read':{'anchor'},
 'propose':{'sources','view','changes'},'prepare':{'proposal'},'commit':{'proposal','prepares'},'change-view':{'view'},'candidate':{'identifier'},'accept':{'certificate','sources'},
}


def dispatch(replica,request):
    require(isinstance(request,dict) and set(request)=={'op','args'},'exact RPC envelope required');op=request['op'];a=request['args'];require(op in RPC and isinstance(a,dict) and set(a)==RPC[op],'invalid RPC operation arguments')
    if op=='status':return replica.status()
    if op=='export':return replica.ledger.export()
    if op=='import':return replica.ledger.import_chain(a['chain'])
    if op=='derive':return ordered_service(replica.ledger).propose(a['event'])
    if op=='native-capture':
        from .certified_governance import capture_replicas
        require(replica.p.get('native_communities') and replica.replicas,'native local replica configuration required');return capture_replicas(replica.p,replica.replicas)
    if op=='read':
        require(isinstance(a['anchor'],dict) and set(a['anchor'])=={'height','hash'},'trusted anchor required');result=replica.ledger.read(a['anchor']);require(result['anchor']==a['anchor'],'stale anchor');return result
    if op=='propose':return replica.propose(**a)
    if op=='prepare':return replica.prepare(**a)
    if op=='commit':return replica.commit(**a)
    if op=='change-view':return replica.change_view(**a)
    if op=='candidate':return replica.candidate(**a)
    if op=='accept':return replica.accept(**a)
    raise ValueError('unknown operation')


def serve(replica,config,*,limit=DEFAULT_LIMIT,timeout=30):
    bounds(limit,timeout);require(isinstance(config,dict),'explicit witness bind required');path=None;ctx=None
    if config.get('transport')=='unix':
        require(set(config)=={'transport','path'},'exact Unix bind configuration required');path=private_socket(config['path'],exists=False);server=socket.socket(socket.AF_UNIX)
        mask=os.umask(0o177)
        try:server.bind(path)
        finally:os.umask(mask)
        os.chmod(path,0o600)
    else:
        require(config.get('transport')=='tls' and set(config)=={'transport','host','port','ca','cert','key','client_sha256'},'exact mutual TLS bind configuration required')
        pins=config['client_sha256'];require(isinstance(pins,list) and pins and len(set(pins))==len(pins) and all(isinstance(x,str) and len(x)==64 and all(c in '0123456789abcdef' for c in x) for x in pins),'client certificate pins required')
        ctx=tls_context(config,True);family=socket.AF_INET6 if ':' in config['host'] else socket.AF_INET;server=socket.socket(family);server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);server.bind((config['host'],config['port']))
    try:
        with server:
            server.listen(16)
            while True:
                raw,_=server.accept();raw.settimeout(timeout);conn=raw
                try:
                    if ctx:
                        conn=ctx.wrap_socket(raw,server_side=True);require(pin(conn.getpeercert(binary_form=True)) in pins,'untrusted client certificate')
                    request=recv(conn,limit)
                    try:result={'ok':True,'value':dispatch(replica,request)}
                    except (ValueError,TypeError,KeyError,OSError,RuntimeError) as exc:result={'ok':False,'error':type(exc).__name__+': '+str(exc)[:512]}
                    send(conn,result,limit)
                except (ValueError,OSError,EOFError,ssl.SSLError):pass
                finally:conn.close();raw.close()
    finally:
        if path and Path(path).exists():Path(path).unlink()


def fanout(peers,op,**args):
    def one(item):
        name,peer=item
        try:return name,peer.call(op,**args),None
        except Exception as exc:return name,None,type(exc).__name__
    with ThreadPoolExecutor(max_workers=min(16,max(1,len(peers)))) as ex:results=list(ex.map(one,peers.items()))
    return {n:r for n,r,e in results if e is None},{n:e for n,r,e in results if e is not None}


def validate_chain(policy,chain):
    require(isinstance(chain,list),'invalid chain');prior=None;old=None
    for entry in chain:
        require(isinstance(entry,dict) and set(entry)=={'certificate','sources'},'invalid chain entry');s=entry['sources']
        if old is not None:extend(old,s,policy)
        prior=verify_certificate(policy,entry['certificate'],prior,s);old=s
    return prior


def sync(observer,peers):
    chains,errors=fanout(peers,'export');local=observer.export();best=local;local_headers=[e['certificate']['checkpoint'] for e in local]
    for n,chain in chains.items():
        try:validate_chain(observer.p,chain)
        except Exception:errors[n]='invalid-chain';continue
        headers=[e['certificate']['checkpoint'] for e in chain];best_headers=[e['certificate']['checkpoint'] for e in best];common=min(len(headers),len(best_headers))
        require(headers[:common]==best_headers[:common],'conflicting independently certified chains; stop for recovery')
        if len(chain)>len(best):best=chain
    if len(best)>len(local):observer.import_chain(best)
    # A stale replica can catch up from the observer, but never loses its local
    # durable voting locks. Import is independently certificate checked there.
    if best:fanout(peers,'import',chain=best)
    return errors


def vote_signatures(p,phase,h,view,replies):
    body=vote_body(p,phase,h['height'],h['parent'],view,digest(h));out={}
    for n,r in replies.items():
        try:
            if r['witness']==n and r['body']==body and crypt(p['witnesses'][n],canon(body),r['signature']):out[n]=r['signature']
        except (ValueError,TypeError,KeyError):continue
    return out


def advance(observer,peers,anchor,*,event=None,native_sources=None,first_view=0,views=8):
    p=observer.p;require(set(peers)==set(p['witnesses']),'explicit endpoint for every witness required');require(type(first_view) is int and 0<=first_view<=2**31-1 and type(views) is int and 1<=views<=32,'bounded view range required')
    sync(observer,peers);head,_=observer.validated_head();actual={'height':head['height'],'hash':digest(head)} if head else None
    require(actual==anchor,'trusted anchor differs from recovered current head')
    if native_sources is not None:
        require(event is None and p.get('native_communities'),'only native domain accepts explicit native sources');wanted={'sources':native_sources,'checkpoint':observer.propose(native_sources),'result':None}
    else:wanted=ordered_service(observer).propose(event)
    h=wanted['checkpoint'];errors={};qmin=quorum(p)
    for view in range(first_view,first_view+views):
        try:
            changes={};candidate=wanted
            if view:
                changes,errors=fanout(peers,'change-view',view=view)
                # Ignore forged or malformed individual envelopes before checking
                # the quorum; a single Byzantine peer cannot poison an honest quorum.
                from .bft_governance import change_body
                valid={}
                for n,x in changes.items():
                    try:
                        b=x['body'];expected=change_body(p,h['height'],h['parent'],view,b.get('prepared'))
                        if b==expected and crypt(p['witnesses'][n],canon(b),x['signature']):valid[n]=x
                    except Exception:continue
                changes=valid;highest=check_changes(p,h['height'],h['parent'],view,changes)
                if highest and highest['candidate']!=digest(h):
                    replies,_=fanout(peers,'candidate',identifier=highest['candidate']);candidate=None
                    for data in replies.values():
                        try:
                            if digest(data['checkpoint'])==highest['candidate'] and observer.propose(data['sources'])==data['checkpoint']:candidate=data;break
                        except Exception:continue
                    require(candidate is not None,'highest prepared candidate unavailable; cannot substitute another')
            ch=candidate['checkpoint'];q=peers[leader(p,ch['height'],view)].call('propose',sources=candidate['sources'],view=view,changes=changes)
            require(q['checkpoint']==ch and q['sources']==candidate['sources'],'leader returned different candidate')
            replies,errors=fanout(peers,'prepare',proposal=q);prepares=vote_signatures(p,'prepare',ch,view,replies);require(len(prepares)>=qmin,'prepare quorum unavailable')
            replies,errors=fanout(peers,'commit',proposal=q,prepares=prepares);commits=vote_signatures(p,'commit',ch,view,replies);require(len(commits)>=qmin,'commit quorum unavailable')
            cert=finalize(p,ch,view,prepares,commits);observer.accept(cert,candidate['sources']);_,errors=fanout(peers,'accept',certificate=cert,sources=candidate['sources'])
            return {'anchor':{'height':ch['height'],'hash':digest(ch)},'certificate':cert,'submitted_event_finalized':ch==h,'result':wanted['result'] if ch==h else None,'view':view,'replication_pending':sorted(errors)}
        except (ValueError,OSError,EOFError,KeyError,TypeError,TimeoutError) as exc:errors['view-'+str(view)]=type(exc).__name__+': '+str(exc)[:200]
    raise ValueError('no finalized quorum in bounded views: '+str(errors)[:1500])


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--policy',type=Path,required=True);parser.add_argument('--ledger',type=Path,required=True);parser.add_argument('--limit',type=int,default=DEFAULT_LIMIT);parser.add_argument('--timeout',type=float,default=30);sub=parser.add_subparsers(dest='op',required=True)
    s=sub.add_parser('serve');s.add_argument('--name',required=True);s.add_argument('--key',type=Path,required=True);s.add_argument('--bind',type=Path,required=True);s.add_argument('--replicas',type=Path)
    for op in ('sync','submit'):
        s=sub.add_parser(op);s.add_argument('--peers',type=Path,required=True)
        if op=='submit':
            s.add_argument('--anchor',type=Path);g=s.add_mutually_exclusive_group();g.add_argument('--event',type=Path);g.add_argument('--native-sources',type=Path);s.add_argument('--first-view',type=int,default=0);s.add_argument('--views',type=int,default=8)
    s=sub.add_parser('read');s.add_argument('--anchor',type=Path,required=True)
    a=parser.parse_args();load=lambda path:exact_json(path.read_bytes());l=Ledger(a.ledger,load(a.policy))
    try:
        if a.op=='serve':serve(Replica(l,a.name,a.key,load(a.replicas) if a.replicas else None),load(a.bind),limit=a.limit,timeout=a.timeout);return
        if a.op=='read':
            anchor=load(a.anchor);result=l.read(anchor);require(result['anchor']==anchor,'stale anchor')
        else:
            peers={n:Client(x,limit=a.limit,timeout=a.timeout) for n,x in load(a.peers).items()};require(set(peers)==set(l.p['witnesses']),'peer set differs from trust policy')
            if a.op=='sync':result={'errors':sync(l,peers),'head':l.validated_head()[0]}
            else:result=advance(l,peers,load(a.anchor) if a.anchor else None,event=load(a.event) if a.event else None,native_sources=load(a.native_sources) if a.native_sources else None,first_view=a.first_view,views=a.views)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    finally:l.close()
if __name__=='__main__':main()
