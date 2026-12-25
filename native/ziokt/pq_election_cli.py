"""Experimental PQ election file-exchange CLI. Private material stays local."""
import argparse, json, os, secrets
from pathlib import Path
from contextlib import closing
from .pq_anonymous_elections import derive,domain,opening,statement,native,verify_audit
from .constitutional_democracy import ConstitutionalDemocracyEngine

def load(path,limit=256*1024*1024):
    p=Path(path)
    if p.stat().st_size>limit:raise ValueError('input too large')
    return json.loads(p.read_text())
def write(path,data):
    with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600),'wb') as f:f.write(data)
def secret(path):
    p=Path(path)
    if p.is_symlink() or p.stat().st_mode&0o077 or p.stat().st_uid!=os.geteuid():raise ValueError('private secret file required')
    b=p.read_bytes()
    if len(b)!=32:raise ValueError('32-byte secret required')
    return b

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='op',required=True)
    for name,fields,db in [('configure',['binary','pin'],True),('bind',['request'],True),('open',['request'],True),('get',['ballot'],True),('enroll',['ballot','request'],True),('freeze',['ballot'],True),('commit',['ballot','request','proof'],True),('reveal',['ballot','request'],True),('tally',['ballot'],True),('audit',['ballot'],True),('verify',['audit','binary','pin','manifest-id'],False),('prepare',['manifest','secret-out'],False),('prove',['manifest','ring','secret','choice','binary','pin','proof-out','reveal-out'],False)]:
        q=s.add_parser(name)
        if db:q.add_argument('--db',required=True)
        for k in fields:q.add_argument('--'+k,required=True)
        if name=='prove':q.add_argument('--weight',type=int,default=1)
    a=p.parse_args()
    if a.op=='verify':
        audit=load(a.audit)
        if domain(audit['manifest']).hex()!=a.manifest_id:raise ValueError('out-of-band manifest digest mismatch')
        result=verify_audit(audit,a.binary,a.pin)
    elif a.op=='prepare':
        m=load(a.manifest);k=secrets.token_bytes(32);write(a.secret_out,k);key,tag=derive(domain(m),k);result={'ring_key':key}
    elif a.op=='prove':
        m=load(a.manifest);ring=load(a.ring);k=secret(a.secret);key,tag=derive(domain(m),k);salt=secrets.token_hex(32);c=opening(m,a.choice,salt,a.weight)
        if key not in ring or m['verifier_sha256']!=a.pin:raise ValueError('wrong ring or verifier')
        proof=native(a.binary,a.pin,statement(m,ring,tag,c),secret=k);write(a.proof_out,proof);write(a.reveal_out,json.dumps({'tag':tag,'choice':a.choice,'salt':salt,'weight':a.weight}).encode());result={'tag':tag,'commitment':c}
    else:
        from .governance_guard import enabled
        if enabled():
            from .native_governance_routes import pq
            print(json.dumps(pq(a,load),ensure_ascii=False,indent=2));return
        with closing(ConstitutionalDemocracyEngine(a.db)) as e:
            q=e.pq_anonymous
            if a.op=='configure':q.configure_verifier(a.binary,a.pin);result={'configured':True}
            elif a.op=='bind':result=q.bind_elector(**load(a.request))
            elif a.op=='open':result={'id':e.open_pq_ballot(**load(a.request))}
            elif a.op=='get':result=q.get(a.ballot)
            elif a.op=='enroll':q.enroll(a.ballot,**load(a.request));result={'accepted':True}
            elif a.op=='freeze':result=q.freeze(a.ballot)
            elif a.op=='commit':
                proof=Path(a.proof)
                if proof.stat().st_size>10*1024**2:raise ValueError('proof too large')
                q.commit(a.ballot,proof=proof.read_bytes(),**load(a.request));result={'accepted':True}
            elif a.op=='reveal':q.reveal(a.ballot,**load(a.request));result={'accepted':True}
            elif a.op=='tally':result=q.tally(a.ballot)
            elif a.op=='audit':result=q.export_audit(a.ballot)
    print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
