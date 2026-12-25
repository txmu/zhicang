"""PQ constitutional replay, with independently pinned verifier and canonical state.
No native proof is accepted without execution of the local, digest-pinned verifier.
The caller supplies neither the verifier executable nor the replay clock directly.
"""
import hashlib
from .pq_anonymous_elections import hx,require

PROFILE='pq-constitutional-genesis-v1'

def validate_policy(p):
    from .generation import IDENTITY
    require(p.get('generation')==IDENTITY['symbol'] and IDENTITY['symbol'] in ('N','O','F'),'wrong PQ generation')
    hx(p.get('pq_verifier_sha256'),32)
    source=p.get('ordered_public')
    require(p.get('replay')=={source:PROFILE} and p.get('bft')=='pbft-prepare-commit-v1' and set(p['sources'])=={source},'PQ replay requires an ordered BFT domain')

def initialize(engine,p):
    validate_policy(p)
    engine.pq_anonymous.configure_policy_pin(p['pq_verifier_sha256'])

def apply_event(engine,p,kind,args,at):
    validate_policy(p)
    require(type(at) is int and at>=0,'invalid event time')
    from .ordered_governance import PQ_COMMANDS
    method,required,optional=PQ_COMMANDS[kind]
    require(isinstance(args,dict) and required<=set(args)<=required|optional,'invalid PQ event arguments')
    args=dict(args)
    if kind=='pq-elector-binding':require(args['statement']['network']==p['network'],'wrong binding network')
    if kind=='pq-open':
        m=args['manifest'];require(m['network']==p['network'] and m['start']==at and m['verifier_sha256']==p['pq_verifier_sha256'],'manifest not bound to policy and event time')
    if kind=='pq-commit':
        proof=args.pop('proof_hex');require(isinstance(proof,str) and len(proof)<=20*1024**2,'invalid proof size');args['proof']=bytes.fromhex(proof)
    q=engine.pq_anonymous
    require(q._event_time is None,'nested replay clock')
    q._event_time=at
    try:return getattr(q,method)(**args)
    finally:q._event_time=None

def proof_bytes(tables,bid,tag,pin):
    table=tables['pq_ballots'];cols=table['columns'];require(len(set(cols))==len(cols),'invalid ballot columns')
    rows=[dict(zip(cols,row)) for row in table['rows']];rows=[r for r in rows if r['id']==bid and r['tag']==tag];require(len(rows)==1,'missing or duplicate proof')
    raw=rows[0]['proof'];require(isinstance(raw,dict) and set(raw)=={'bytes'} and len(raw['bytes'])<=20*1024**2,'invalid proof evidence')
    proof=bytes.fromhex(raw['bytes']);require(hashlib.sha256(proof).hexdigest()==pin,'proof evidence hash mismatch');return proof.hex()

def replay_event(engine,p,k,b,tables):
    at=b['at']
    if k=='pq-elector-binding':a={key:b[key] for key in ('statement','native_proof','pq_signature','previous_signature')}
    elif k=='pq-open':a={'manifest':b['manifest']}
    elif k=='pq-enrollment':a={'bid':b['id'],'member':b['member'],'key':b['key'],'signature':b['signature']}
    elif k=='pq-freeze':a={'bid':b['id']}
    elif k=='pq-commit':a={'bid':b['id'],'tag':b['tag'],'commitment':b['commitment'],'proof_hex':proof_bytes(tables,b['id'],b['tag'],b['proof_sha256'])}
    elif k=='pq-reveal':a={'bid':b['id'],'tag':b['tag'],'choice':b['choice'],'salt':b['salt'],'weight':b['weight']}
    elif k=='pq-tally':a={'bid':b['result']['id']}
    else:raise ValueError('unknown PQ election event')
    return apply_event(engine,p,k,a,at)

def verify_state(tables,p):
    from .public_replay import replay_engine
    with replay_engine(tables,pq_policy=p) as (_,count):return {'events':count,'profile':PROFILE}
