"""Ordered public governance transitions over the existing certified ledger.
Every new checkpoint in an ordered-public-v1 domain commits exactly one native
public event. Witnesses independently replay the previously certified state and
execute the proposed command; no writable application SQLite is the authority.
Quorum members explicitly choose which requests to sign. This is not an automatic
leader-election or Byzantine view-change implementation.
"""
from __future__ import annotations
import argparse, json, time, tempfile
from pathlib import Path
from contextlib import contextmanager
from .governance_guard import replay_root
from .governance_finality import canon, snapshot
from .certified_governance import Ledger, verify_certificate
from .public_replay import replay_engine
from .constitutional_democracy import ConstitutionalDemocracyEngine

# Exact allowed native argument names, no dynamic method resolution by caller.
COMMANDS={
 'charter':('set_charter',{'community_id','charter'},set()),
 'membership':('join_member',{'community_id','member_identity'},{'role'}),
 'exit':('exercise_unconditional_exit',{'community_id','member_identity','exit_proof','membership_epoch'},set()),
 'delegate':('delegate_vote',{'community_id','delegator_identity','delegate_identity','category','ttl_seconds','delegator_proof','issued_at','sequence'},{'revocable'}),
 'revoke-delegation':('revoke_vote_delegation',{'community_id','delegator_identity','category','proof','sequence'},set()),
 'ballot-open':('open_ballot',{'community_id','category','title','payload'},{'seed'}),
 'vote':('cast_vote',{'ballot_id','voter_identity','choice','voter_proof','revision'},{'weight_units','rationale'}),
 'public-tally':('tally_ballot',{'ballot_id'},set()),
 'notice':('file_due_process_notice',{'community_id','target_member_id','reason'},set()),
 'representative-appointment':('appoint_representative',{'community_id','category','member_identity','start','end','nonce','proof'},set()),
 'representative-recall':('recall_representative',{'term_id','reason','nonce','proofs'},set()),
 'notice-reply':('reply_due_process_notice',{'notice_id','member_identity','response','proof'},set()),
 'notice-disposition':('resolve_due_process_notice',{'notice_id','outcome','reason'},set()),
}

PQ_COMMANDS={
 'pq-elector-binding':('bind_elector',{'statement','native_proof','pq_signature'},{'previous_signature'}),
 'pq-open':('open',{'manifest'},set()),
 'pq-enrollment':('enroll',{'bid','member','key','signature'},set()),
 'pq-freeze':('freeze',{'bid'},set()),
 'pq-commit':('commit',{'bid','tag','commitment','proof_hex'},set()),
 'pq-reveal':('reveal',{'bid','tag','choice','salt'},{'weight'}),
 'pq-tally':('tally',{'bid'},set()),
}
def require(cond,msg):
    if not cond:raise ValueError(msg)

def history_rows(tables):return sorted(tables['governance_history']['rows'],key=lambda r:r[0])
def event_time(row,allow_pq=False):
    r=json.loads(row[2]);kind=r['kind'];body=r['body'];require(kind in COMMANDS or allow_pq and kind in PQ_COMMANDS,'unsupported ordered event')
    if kind in ('vote','exit','delegate','revoke-delegation'):
        stmt=body['statement'];require(stmt.get('schema','').endswith('.v2'),'ordered domain requires versioned member proofs')
    if kind=='membership':require(body['role'] in ('member','representative'),'invalid ordered membership role')
    t=body['manifest']['ts'] if kind=='ballot-open' else body['accepted_at'] if kind=='vote' else body['as_of'] if kind=='public-tally' else body['at']
    require(type(t) is int and t>=0,'invalid event timestamp');return t

def ordered_rules(tables,allow_pq=False):
    rows=history_rows(tables);times=[event_time(r,allow_pq) for r in rows];require(times==sorted(times),'ordered public timestamps went backwards');return rows

def check_clock(tables,*,now=None,allow_pq=False):
    rows=ordered_rules(tables,allow_pq)
    if rows:
        now=int(time.time()) if now is None else now
        require(now-300<=event_time(rows[-1],allow_pq)<=now+30,'event time outside witness clock window')

@contextmanager
def reconstructed(prior,pq_policy=None):
    if prior is None:
        with tempfile.TemporaryDirectory(prefix='ziokt-ordered-') as d, replay_root(d):
            path=Path(d)/'state.db';engine=ConstitutionalDemocracyEngine(path)
            from .personnel import init_personnel
            init_personnel(engine.db);engine.db.commit()
            if pq_policy is not None:
                from .pq_replay import initialize
                initialize(engine,pq_policy)
            try:yield engine,path
            finally:engine.close()
    else:
        # Reconstruct a fresh database by native semantic replay, not SQLite copy.
        with replay_engine(prior,pq_policy=pq_policy) as (engine,_):
            path=Path(engine.db.execute('PRAGMA database_list').fetchone()[2]);yield engine,path

class OrderedPublic:
    def __init__(self,ledger):
        self.ledger=ledger;self.source=ledger.p.get('ordered_public');profile=ledger.p.get('replay',{}).get(self.source);require(isinstance(self.source,str) and profile in ('public-genesis-v1','pq-constitutional-genesis-v1'),'ordered public/PQ policy required');self.pq_policy=ledger.p if profile=='pq-constitutional-genesis-v1' else None
    @contextmanager
    def derive(self,event):
        self.ledger.require_unsealed();head,old=self.ledger.validated_head()
        require(head is not None or 'predecessor' not in self.ledger.p,'rotated genesis must use certified predecessor state')
        with reconstructed(None if old is None else old[self.source],self.pq_policy) as (engine,path):
            before=snapshot(engine.db);result=None
            if head is None:require(event is None,'first checkpoint must certify empty public genesis')
            else:
                require(isinstance(event,dict) and set(event)=={'kind','at','args'},'exact ordered event required');kind=event['kind'];at=event['at'];args=event['args'];require((kind in COMMANDS or self.pq_policy is not None and kind in PQ_COMMANDS) and type(at) is int and at>=0 and isinstance(args,dict),'invalid event')
                rows=ordered_rules(before,self.pq_policy is not None);require(not rows or at>=event_time(rows[-1],self.pq_policy is not None),'event time goes backwards')
                method,required,optional=(COMMANDS if kind in COMMANDS else PQ_COMMANDS)[kind];require(required<=set(args)<=required|optional,'invalid native event arguments')
                if kind=='delegate':require(type(args['sequence']) is int and type(args['issued_at']) is int,'versioned delegation required')
                if kind in ('vote','revoke-delegation'):require(type(args['revision' if kind=='vote' else 'sequence']) is int,'versioned event required')
                if kind=='exit':require(type(args['membership_epoch']) is int,'versioned exit required')
                if kind=='membership':require(args.get('role','member') in ('member','representative'),'invalid ordered membership role')
                if kind in PQ_COMMANDS:
                    from .pq_replay import apply_event
                    result=apply_event(engine,self.pq_policy,kind,args,at)
                else:result=getattr(engine,method)(**args,now=at)
                after=snapshot(engine.db);new=ordered_rules(after,self.pq_policy is not None);require(len(new)==len(rows)+1 and new[:-1]==rows and json.loads(new[-1][2])['kind']==kind,'event did not create exactly one native history record')
            sources={self.source:snapshot(engine.db)};checkpoint=self.ledger.propose(sources)
            yield {'schema':'ziokt.ordered-public-proposal.v1','event':event,'sources':sources,'checkpoint':checkpoint,'result':result}, {self.source:{'kind':'sqlite','path':str(path)}}
    def propose(self,event):
        with self.derive(event) as (p,_):return p
    def sign(self,proposal,name,keyfile):
        require(isinstance(proposal,dict) and set(proposal)=={'schema','event','sources','checkpoint','result'},'invalid proposal')
        with self.derive(proposal['event']) as (local,replicas):
            require(canon(local)==canon(proposal),'independent event replay differs from proposal')
            if proposal['event'] is not None:check_clock(local['sources'][self.source],allow_pq=self.pq_policy is not None)
            sig=self.ledger.sign(local['sources'],local['checkpoint'],name,keyfile,replicas=replicas)
            return {'checkpoint':local['checkpoint'],'witness':name,'signature':sig}
    def accept(self,proposal,certificate):
        with self.derive(proposal['event']) as (local,_):
            require(canon(local)==canon(proposal),'independent event replay differs from proposal')
            require(certificate['checkpoint']==local['checkpoint'],'certificate is for a different proposal')
            return self.ledger.accept(certificate,local['sources'])
    def read(self,anchor):
        require(isinstance(anchor,dict) and set(anchor)=={'height','hash'},'explicit current external anchor required');state=self.ledger.read(anchor);require(state['anchor']==anchor,'stale external anchor');return state

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--policy',type=Path,required=True);p.add_argument('--ledger',type=Path,required=True);q=p.add_subparsers(dest='op',required=True)
    a=q.add_parser('propose');a.add_argument('--event',type=Path)
    a=q.add_parser('sign');a.add_argument('--proposal',type=Path,required=True);a.add_argument('--name',required=True);a.add_argument('--key',type=Path,required=True)
    a=q.add_parser('accept');a.add_argument('--proposal',type=Path,required=True);a.add_argument('--certificate',type=Path,required=True)
    a=q.add_parser('read');a.add_argument('--anchor',type=Path,required=True)
    args=p.parse_args();load=lambda x:json.loads(x.read_text());ledger=Ledger(args.ledger,load(args.policy));service=OrderedPublic(ledger)
    try:
        if args.op=='propose':result=service.propose(load(args.event) if args.event else None)
        elif args.op=='sign':result=service.sign(load(args.proposal),args.name,args.key)
        elif args.op=='accept':result=service.accept(load(args.proposal),load(args.certificate))
        else:result=service.read(load(args.anchor))
        print(json.dumps(result,ensure_ascii=False,indent=2))
    finally:ledger.close()
if __name__=='__main__':main()
