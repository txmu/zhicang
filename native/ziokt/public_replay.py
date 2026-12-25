"""Deterministic public constitutional-democracy replay from a clean genesis.
The independent quorum authorizes operator actions (charter, membership, opening,
notice); individual actions retain original native signatures. Anonymous/union/
external actions are deliberately not accepted by this replay profile.
"""
import json, tempfile
from contextlib import contextmanager
from pathlib import Path
from .governance_guard import replay_root
from .governance_finality import canon, snapshot, verify_history


@contextmanager
def replay_engine(tables, *, pq_policy=None):
    from .constitutional_democracy import ConstitutionalDemocracyEngine
    verify_history(tables)
    with tempfile.TemporaryDirectory(prefix='ziokt-replay-') as d, replay_root(d):
        engine=ConstitutionalDemocracyEngine(Path(d)/'state.db')
        try:
            from .personnel import init_terms,init_notices
            if 'democracy_representative_terms' in tables:init_terms(engine.db)
            if 'democracy_notice_dispositions' in tables:init_notices(engine.db)
            engine.db.commit()
            if pq_policy is not None:
                from .pq_replay import initialize
                initialize(engine,pq_policy)
            def identity(cid,mid):
                row=engine.db.execute('SELECT identity_json FROM community_members WHERE community_id=? AND member_id=?',(cid,mid)).fetchone()
                if not row:raise ValueError('replay missing member')
                return json.loads(row[0])
            rows=tables.get('governance_history',{}).get('rows',[])
            for row in sorted(rows,key=lambda r:r[0]):
                event=json.loads(row[2]); k=event['kind']; b=event['body']; s=b.get('statement',{})
                if k=='charter':engine.set_charter(b['community_id'],b['charter'],now=b['at'])
                elif k=='membership':engine.join_member(b['community_id'],b['identity'],role=b['role'],now=b['at'])
                elif k=='exit':engine.exercise_unconditional_exit(s['community_id'],identity(s['community_id'],s['member_id']),b['proof'],now=b['at'],membership_epoch=s.get('membership_epoch'))
                elif k=='delegate':engine.delegate_vote(s['community_id'],identity(s['community_id'],s['delegator_id']),identity(s['community_id'],s['delegate_id']),s['category'],s['ttl_seconds'],b['proof'],revocable=s['revocable'],now=b['at'],issued_at=s.get('issued_at'),sequence=s.get('sequence'))
                elif k=='revoke-delegation':engine.revoke_vote_delegation(s['community_id'],identity(s['community_id'],s['delegator_id']),s['category'],b['proof'],sequence=s.get('sequence'),now=b['at'])
                elif k=='ballot-open':
                    m=b['manifest']
                    if m['rule'].get('ballot_privacy')=='anonymous':raise ValueError('anonymous ballot not supported by public replay')
                    engine.open_ballot(m['community_id'],m['category'],m['title'],m['payload'],seed=m['seed'],now=m['ts'])
                elif k=='vote':engine.cast_vote(s['ballot_id'],b['identity'],s['choice'],b['proof'],s['weight_units'],b['rationale_unsigned'],now=b['accepted_at'],revision=s.get('revision'))
                elif k=='public-tally':engine.tally_ballot(b['ballot_id'],now=b['as_of'])
                elif k=='notice':engine.file_due_process_notice(b['community_id'],b['target'],b.get('original_reason',b['reason']),now=b['at'])
                elif k=='representative-appointment':engine.appoint_representative(s['community_id'],s['category'],b['identity'],s['start_at'],s['end_at'],s['nonce'],b['proof'],now=b['at'])
                elif k=='representative-recall':engine.recall_representative(s['term_id'],s['reason'],s['nonce'],b['proofs'],now=b['at'])
                elif k=='notice-reply':engine.reply_due_process_notice(s['notice_id'],b['identity'],s['response'],b['proof'],now=b['at'])
                elif k=='notice-disposition':engine.resolve_due_process_notice(b['notice_id'],b['outcome'],b['reason'],now=b['at'])
                elif pq_policy is not None and k.startswith('pq-'):
                    from .pq_replay import replay_event
                    replay_event(engine,pq_policy,k,b,tables)
                else:raise ValueError('unsupported public replay event: '+k)
                actual=engine.db.execute('SELECT ordinal,parent,record_json,hash FROM governance_history ORDER BY ordinal DESC LIMIT 1').fetchone()
                if list(actual)!=row:raise ValueError('replayed event differs at ordinal '+str(row[0]))
            rebuilt=snapshot(engine.db)
            # Exact table equality also rejects hidden anonymous state, unsigned
            # projection edits, missing rows, and unknown schema additions.
            if canon(rebuilt)!=canon(tables):raise ValueError('public state differs from independently replayed history')
            yield engine,len(rows)
        finally:engine.close()


def verify_public_state(tables):
    with replay_engine(tables) as (_,count):return {'events':count,'profile':'public-genesis-v1'}
