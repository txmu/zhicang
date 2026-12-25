"""Scoped bridge. No issuer keys, node signing or caller-controlled clock."""
import json
FIELDS={
 'cast_vote':'ballot_id voter_identity choice voter_proof weight_units rationale revision',
 'delegate_vote':'delegator_identity delegate_identity category ttl_seconds delegator_proof revocable issued_at sequence',
 'revoke_vote_delegation':'delegator_identity category proof sequence',
 'anonymous_ballot_manifest':'ballot_id',
 'commit_anonymous_vote':'ballot_id commitment',
 'reveal_anonymous_vote':'ballot_id reveal',
 'decision_history':'ballot_id',
}
def dispatch(engine,cid,request):
    if not engine or not cid or not isinstance(request,dict) or set(request)!={'action','args'}:
        raise ValueError('not configured or invalid request')
    action,args=request['action'],request['args']
    if not isinstance(args,dict):raise ValueError('invalid arguments')
    with engine.lock:
        if action=='list' and not args:
            return [dict(id=i,category=c,title=t,mode=m,status=s,rule=json.loads(rule))
                    for i,c,t,m,s,rule in engine.db.execute('SELECT ballot_id,category,title,mode,status,rule_json FROM democracy_ballots WHERE community_id=? ORDER BY rowid DESC',(cid,))]
        if action not in FIELDS or set(args)-set(FIELDS[action].split()):raise ValueError('unsupported action')
        if 'ballot_id' in FIELDS[action]:
            if not engine.db.execute('SELECT 1 FROM democracy_ballots WHERE community_id=? AND ballot_id=?',(cid,args.get('ballot_id'))).fetchone():
                raise ValueError('ballot outside configured community')
        else:args=dict(args,community_id=cid)
        return getattr(engine,action)(**args)
