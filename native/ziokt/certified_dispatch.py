"""Explicit certified public-decision adapter. No mutable local democracy DB is
used for this dispatch. Native ACL, ticket expiry and native execution remain
independent. The supplied anchor must come from a trusted external checkpoint.
The old engine API remains provisional/legacy and is not silently redirected.
"""
import time
from contextlib import contextmanager
from .governance_finality import digest
from .public_replay import replay_engine

@contextmanager
def certified_decision(ledger,source,anchor,ballot_id,resolution_id,*,policy='recorded-decision',max_age=60):
    profile=ledger.p.get('replay',{}).get(source)
    if profile not in ('public-genesis-v1','pq-constitutional-genesis-v1','unified-governance-genesis-v1'):raise ValueError('semantic replay policy required')
    if not isinstance(anchor,dict) or set(anchor)!={'height','hash'}:raise ValueError('external anchor required')
    if policy not in ('recorded-decision','live-at-dispatch'):raise ValueError('advisory or unknown policy cannot dispatch')
    ledger.require_unsealed()
    finalized=ledger.read(anchor)
    # Require a trusted current head, not merely an ancestor anchor supplied by a caller.
    if finalized['anchor']!=anchor:raise ValueError('explicit current certified head required')
    state=finalized['state'][source];pq_policy=ledger.p if profile=='pq-constitutional-genesis-v1' else None
    if profile=='unified-governance-genesis-v1':
        from .unified_governance import split,subpolicy
        state=split(state)['constitutional'];pq_policy=subpolicy(ledger.p,'constitutional',state)
    with replay_engine(state,pq_policy=pq_policy) as (engine,_):
        history=engine.decision_history(ballot_id)
        selected=next((r for r in history if r['hash']==resolution_id and r['body']['result']['status']=='passed'),None)
        if selected is None:raise ValueError('explicit certified passing resolution required')
        if policy=='live-at-dispatch':
            now=int(time.time())
            if type(max_age) is not int or not 1<=max_age<=300:raise ValueError('freshness bound 1–300 seconds required')
            if not history or selected!=history[-1] or not 0<=now-selected['body']['as_of']<=max_age:raise ValueError('latest fresh certified passing tally required')
            # A membership/delegation change or any other event after the tally
            # requires another certified evaluation, even if still within TTL.
            tail=engine.db.execute('SELECT hash FROM governance_history ORDER BY ordinal DESC LIMIT 1').fetchone()
            if not tail or tail[0]!=selected['hash']:raise ValueError('certify a fresh tally after subsequent governance events')
            # A delegation may expire without a new governance event. Require
            # a fresh independent tally at actual dispatch time as a guard.
            if engine.tally_ballot(ballot_id,now=now)['status']!='passed':raise ValueError('current native evaluation no longer passes')
        yield engine,{'anchor':anchor,'resolution_id':resolution_id,'ballot_id':ballot_id,'policy':policy,'tally':selected['body']['result']}

def dispatch(ledger,source,anchor,ballot_id,resolution_id,governance,action,params,authority_proof,*,policy='recorded-decision',max_age=60,**native_options):
    if set(native_options)-{'ticket_id','service_endpoint','service_id','co_approvals','execute_native','proposal_nonce'}:raise ValueError('unsupported native options')
    with certified_decision(ledger,source,anchor,ballot_id,resolution_id,policy=policy,max_age=max_age) as (engine,evidence):
        result=engine.execute_passed_ballot_via_governance(ballot_id,governance,action,params,authority_proof,execution_policy='recorded-decision',resolution_id=resolution_id,**native_options)
        return {'certified_decision':evidence,'native_result':result}
