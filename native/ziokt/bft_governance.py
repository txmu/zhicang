"""Authenticated prepare/commit/view-change for independently verified governance.
A separate opt-in policy domain; legacy one-round certificates remain readable.
The protocol tolerates fewer than one third Byzantine witnesses for safety, with
persistent local signing state. Progress requires eventual synchrony and enough
responsive replicas. Transport/operator timeouts are separate from consensus.
"""
from __future__ import annotations
import argparse,json,time
from pathlib import Path
from .governance_finality import canon,digest,crypt

PROFILE='pbft-prepare-commit-v1'
MAX_VIEW=2**31-1

def require(x,msg):
    if not x:raise ValueError(msg)

def check_context(p,height,parent,view):
    require(type(height) is int and height>=1 and type(view) is int and 0<=view<=MAX_VIEW,'invalid BFT height/view')
    require(isinstance(parent,str) and len(parent)==64 and all(c in '0123456789abcdef' for c in parent),'invalid BFT parent')
    require(p.get('bft')==PROFILE,'BFT policy required')

def quorum(p):
    from .certified_governance import policy
    return policy(p)

def leader(p,height,view):
    keys=sorted(p['witnesses']);return keys[(height-1+view)%len(keys)]

def candidate_hash(value):
    require(isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value),'invalid candidate hash');return value

def vote_body(p,phase,height,parent,view,candidate):
    check_context(p,height,parent,view);require(phase in ('prepare','commit'),'invalid voting phase');candidate_hash(candidate)
    return {'schema':'ziokt.governance-bft-vote.v1','policy':digest(p),'phase':phase,'height':height,'parent':parent,'view':view,'candidate':candidate}

def verify_votes(p,phase,height,parent,view,candidate,signatures):
    msg=vote_body(p,phase,height,parent,view,candidate);keys=p['witnesses']
    require(isinstance(signatures,dict) and len(signatures)>=quorum(p) and set(signatures)<=set(keys),'BFT quorum not met')
    require(all(isinstance(s,str) and crypt(keys[n],canon(msg),s) for n,s in signatures.items()),'invalid BFT vote signature')
    return msg

def prepare_certificate(p,checkpoint,view,signatures):
    h,parent,c=checkpoint['height'],checkpoint['parent'],digest(checkpoint)
    verify_votes(p,'prepare',h,parent,view,c,signatures)
    return {'height':h,'parent':parent,'view':view,'candidate':c,'signatures':signatures}

def check_prepared(p,cert,height,parent):
    require(isinstance(cert,dict) and set(cert)=={'height','parent','view','candidate','signatures'} and cert['height']==height and cert['parent']==parent,'invalid prepared certificate context')
    verify_votes(p,'prepare',height,parent,cert['view'],cert['candidate'],cert['signatures']);return cert

def change_body(p,height,parent,view,prepared):
    check_context(p,height,parent,view);require(view>0,'view change must advance view')
    if prepared is not None:
        check_prepared(p,prepared,height,parent);require(prepared['view']<view,'prepared view must precede requested view')
    return {'schema':'ziokt.governance-bft-view-change.v1','policy':digest(p),'height':height,'parent':parent,'view':view,'prepared':prepared}

def check_changes(p,height,parent,view,changes):
    if view==0:
        require(changes=={},'initial view has no view-change proofs');return None
    require(isinstance(changes,dict) and set(changes)<=set(p['witnesses']) and len(changes)>=quorum(p),'view-change quorum not met')
    highest=None
    for name,entry in sorted(changes.items()):
        require(isinstance(entry,dict) and set(entry)=={'body','signature'},'invalid view-change envelope');b=entry['body']
        require(isinstance(b,dict) and b==change_body(p,height,parent,view,b.get('prepared')),'view-change context mismatch')
        require(crypt(p['witnesses'][name],canon(b),entry['signature']),'invalid view-change signature');pc=b['prepared']
        if pc is None:continue
        if highest is None or pc['view']>highest['view']:highest=pc
        elif pc['view']==highest['view']:require(pc['candidate']==highest['candidate'],'conflicting highest prepared certificates')
    return highest

def proposal_body(p,checkpoint,view,changes):
    h,parent,c=checkpoint['height'],checkpoint['parent'],digest(checkpoint);check_context(p,h,parent,view)
    pc=check_changes(p,h,parent,view,changes)
    require(pc is None or pc['candidate']==c,'new view must preserve highest prepared candidate')
    return {'schema':'ziokt.governance-bft-proposal.v1','policy':digest(p),'height':h,'parent':parent,'view':view,'candidate':c,'leader':leader(p,h,view),'changes_sha256':digest(changes)}

def verify_final(p,certificate,checkpoint):
    require(set(certificate)=={'checkpoint','signatures','bft'} and certificate['checkpoint']==checkpoint,'invalid BFT final certificate')
    proof=certificate['bft'];require(isinstance(proof,dict) and set(proof)=={'view','prepares'},'invalid BFT proof')
    prepared=prepare_certificate(p,checkpoint,proof['view'],proof['prepares'])
    verify_votes(p,'commit',prepared['height'],prepared['parent'],prepared['view'],prepared['candidate'],certificate['signatures']);return checkpoint

def finalize(p,checkpoint,view,prepares,commits):
    c={'checkpoint':checkpoint,'signatures':commits,'bft':{'view':view,'prepares':prepares}};verify_final(p,c,checkpoint);return c

class Replica:
    def __init__(self,ledger,name,keyfile,replicas=None):
        from .governance_replica import private_file
        self.ledger=ledger;self.p=ledger.p;self.db=ledger.db;self.name=name;self.replicas=replicas
        require(self.p.get('bft')==PROFILE and name in self.p['witnesses'],'invalid BFT witness')
        self.key=private_file(keyfile,128*1024).decode()
        probe=canon({'schema':'ziokt.bft-local-key-test.v1','policy':digest(self.p),'name':name});require(crypt(self.p['witnesses'][name],probe,crypt(self.key,probe)),'wrong witness key')
        with self.db:
            self.db.execute('CREATE TABLE IF NOT EXISTS bft_local_identity (id INTEGER PRIMARY KEY CHECK(id=1),name TEXT NOT NULL)')
            self.db.execute('INSERT OR IGNORE INTO bft_local_identity VALUES (1,?)',(name,))
            require(self.db.execute('SELECT name FROM bft_local_identity WHERE id=1').fetchone()==(name,),'one witness per durable ledger')
            self.db.execute('CREATE TABLE IF NOT EXISTS bft_views (height INTEGER PRIMARY KEY,parent TEXT NOT NULL,view INTEGER NOT NULL,prepared TEXT)')
            self.db.execute('CREATE TABLE IF NOT EXISTS bft_signed (height INTEGER,view INTEGER,phase TEXT,body TEXT NOT NULL,signature TEXT NOT NULL,PRIMARY KEY(height,view,phase))')
            self.db.execute('CREATE TABLE IF NOT EXISTS bft_candidates (id TEXT PRIMARY KEY,checkpoint TEXT NOT NULL,sources TEXT NOT NULL)')
    def context(self):
        self.ledger.require_unsealed();h,_=self.ledger.validated_head();height=h['height']+1 if h else 1;parent=digest(h) if h else '0'*64
        # The legacy joint-quorum handoff signs/locks the same next height.
        require(not self.db.execute('SELECT 1 FROM votes WHERE height=?',(height,)).fetchone(),'next height is locked by witness rotation')
        row=self.db.execute('SELECT parent,view,prepared FROM bft_views WHERE height=?',(height,)).fetchone()
        if row is not None:require(row[0]==parent,'local BFT parent mismatch')
        return height,parent,(row[1] if row else 0),(json.loads(row[2]) if row and row[2] is not None else None)
    def state_view(self,height,parent,view,prepared):
        self.db.execute('INSERT INTO bft_views VALUES (?,?,?,?) ON CONFLICT(height) DO UPDATE SET view=excluded.view,prepared=excluded.prepared',(height,parent,view,canon(prepared).decode() if prepared is not None else None))
    def sign_once(self,phase,height,view,body):
        prior=self.db.execute('SELECT body,signature FROM bft_signed WHERE height=? AND view=? AND phase=?',(height,view,phase)).fetchone();raw=canon(body).decode()
        if prior:
            require(prior[0]==raw,'conflicting BFT vote in this view');return prior[1]
        signature=crypt(self.key,canon(body));self.db.execute('INSERT INTO bft_signed VALUES (?,?,?,?,?)',(height,view,phase,raw,signature));return signature
    def verified_candidate(self,sources,checkpoint=None,*,fresh=False):
        h=self.ledger.propose(sources)
        require(checkpoint is None or checkpoint==h,'candidate differs from local head or native replay')
        # Native encrypted Community events require a truly independent local
        # replica and keyring. Ordered replay profiles reconstruct from evidence.
        if self.p.get('native_communities'):
            from .certified_governance import capture_replicas
            require(self.replicas is not None and canon(capture_replicas(self.p,self.replicas))==canon(sources),'independent native replica differs')
        elif fresh and h['height']>1:
            source=self.p['ordered_public'];profile=self.p['replay'][source]
            if profile=='unified-governance-genesis-v1':
                from .unified_governance import check_clock
                check_clock(sources[source])
            elif profile=='federated-governance-genesis-v1':
                from .federated_replay import check_clock
                check_clock(sources[source])
            else:
                from .ordered_governance import check_clock
                source=self.p['ordered_public'];check_clock(sources[source],allow_pq=self.p['replay'][source]=='pq-constitutional-genesis-v1')
        self.db.execute('INSERT OR IGNORE INTO bft_candidates VALUES (?,?,?)',(digest(h),canon(h).decode(),canon(sources).decode()))
        return h
    def propose(self,sources,view,changes):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');height,parent,current,prepared=self.context();require(view>=current and leader(self.p,height,view)==self.name,'only the current selected leader can propose')
            # A prepared candidate is already time-validated by a quorum; do not
            # strand it because its timestamp aged during view change.
            highest=check_changes(self.p,height,parent,view,changes);h=self.verified_candidate(sources,fresh=highest is None)
            body=proposal_body(self.p,h,view,changes);sig=self.sign_once('proposal',height,view,body);self.state_view(height,parent,view,prepared)
        return {'body':body,'signature':sig,'checkpoint':h,'sources':sources,'changes':changes}
    def prepare(self,proposal):
        require(isinstance(proposal,dict) and set(proposal)=={'body','signature','checkpoint','sources','changes'},'invalid leader proposal')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');height,parent,current,prepared=self.context();h=proposal['checkpoint'];view=proposal['body']['view'];require(view>=current,'obsolete view');require(h['height']==height and h['parent']==parent,'wrong local head')
            body=proposal_body(self.p,h,view,proposal['changes']);require(proposal['body']==body and crypt(self.p['witnesses'][body['leader']],canon(body),proposal['signature']),'invalid leader proposal signature')
            highest=check_changes(self.p,height,parent,view,proposal['changes']);self.verified_candidate(proposal['sources'],h,fresh=highest is None)
            self.state_view(height,parent,view,prepared);v=vote_body(self.p,'prepare',height,parent,view,digest(h));sig=self.sign_once('prepare',height,view,v)
        return {'witness':self.name,'body':v,'signature':sig}
    def commit(self,proposal,prepares):
        h=proposal['checkpoint'];view=proposal['body']['view'];pc=prepare_certificate(self.p,h,view,prepares)
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');height,parent,current,previous=self.context();require(pc['height']==height and pc['parent']==parent and current==view,'wrong or obsolete prepared view')
            local=self.db.execute("SELECT body FROM bft_signed WHERE height=? AND view=? AND phase='prepare'",(height,view)).fetchone();require(local is not None and json.loads(local[0])==vote_body(self.p,'prepare',height,parent,view,digest(h)),'local independent prepare required')
            # Persist the full quorum evidence before releasing a commit signature.
            self.state_view(height,parent,view,pc);v=vote_body(self.p,'commit',height,parent,view,digest(h));sig=self.sign_once('commit',height,view,v)
        return {'witness':self.name,'body':v,'signature':sig}
    def change_view(self,view):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE');height,parent,current,prepared=self.context();require(view>=current and view>0,'view must advance')
            prior=self.db.execute("SELECT body,signature FROM bft_signed WHERE height=? AND view=? AND phase='view-change'",(height,view)).fetchone()
            if prior:return {'body':json.loads(prior[0]),'signature':prior[1]}
            require(view>current,'view-change requires a higher view');body=change_body(self.p,height,parent,view,prepared);sig=self.sign_once('view-change',height,view,body);self.state_view(height,parent,view,prepared)
        return {'body':body,'signature':sig}
    def candidate(self,identifier):
        candidate_hash(identifier);row=self.db.execute('SELECT checkpoint,sources FROM bft_candidates WHERE id=?',(identifier,)).fetchone();require(row,'candidate unavailable');return {'checkpoint':json.loads(row[0]),'sources':json.loads(row[1])}
    def status(self):
        h,_=self.ledger.validated_head();height,parent,view,prepared=self.context();return {'head':h,'height':height,'parent':parent,'view':view,'prepared':prepared,'leader':leader(self.p,height,view)}
    def accept(self,certificate,sources):
        # A valid commit quorum is final even if this witness was offline.
        return self.ledger.accept(certificate,sources)

def main():
    from .certified_governance import Ledger
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--policy',type=Path,required=True);p.add_argument('--ledger',type=Path,required=True);p.add_argument('--name',required=True);p.add_argument('--key',type=Path,required=True);p.add_argument('--replicas',type=Path);q=p.add_subparsers(dest='op',required=True)
    q.add_parser('status');q.add_parser('export');v=q.add_parser('import');v.add_argument('--chain',type=Path,required=True)
    v=q.add_parser('propose');v.add_argument('--sources',type=Path,required=True);v.add_argument('--view',type=int,required=True);v.add_argument('--changes',type=Path,required=True)
    for op in ('prepare','commit'):
        v=q.add_parser(op);v.add_argument('--proposal',type=Path,required=True)
        if op=='commit':v.add_argument('--prepares',type=Path,required=True)
    v=q.add_parser('change-view');v.add_argument('--view',type=int,required=True)
    v=q.add_parser('candidate');v.add_argument('--hash',required=True)
    v=q.add_parser('accept');v.add_argument('--certificate',type=Path,required=True);v.add_argument('--sources',type=Path,required=True)
    a=p.parse_args();load=lambda x:json.loads(x.read_text());l=Ledger(a.ledger,load(a.policy));r=Replica(l,a.name,a.key,load(a.replicas) if a.replicas else None)
    try:
        if a.op=='status':result=r.status()
        elif a.op=='export':result=l.export()
        elif a.op=='import':result=l.import_chain(load(a.chain))
        elif a.op=='propose':result=r.propose(load(a.sources),a.view,load(a.changes))
        elif a.op=='prepare':result=r.prepare(load(a.proposal))
        elif a.op=='commit':result=r.commit(load(a.proposal),load(a.prepares))
        elif a.op=='change-view':result=r.change_view(a.view)
        elif a.op=='candidate':result=r.candidate(a.hash)
        else:result=r.accept(load(a.certificate),load(a.sources))
        print(json.dumps(result,ensure_ascii=False,indent=2))
    finally:l.close()
if __name__=='__main__':main()
