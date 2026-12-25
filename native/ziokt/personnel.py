"""Optional bounded representatives and due process, under native governance authority.
No new tables are created until a personnel event is accepted, preserving legacy
snapshot replay. A quorum may authorize operator actions in an ordered domain;
local legacy engine operations retain the existing trusted-operator boundary.
"""
from __future__ import annotations
import json,time,math
from .anonymous_voting import transaction
from .federated_declaration import federated_identity,verify_declaration_proof
from .governance_finality import digest,record,canon

def require(x,msg):
    if not x:raise ValueError(msg)

def now_value(now):
    x=int(time.time()) if now is None else now;require(type(x) is int and x>=0,'invalid event time');return x

def has_table(db,name):return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone())
def init_terms(db):
    db.execute('CREATE TABLE IF NOT EXISTS democracy_representative_terms (id TEXT PRIMARY KEY, community_id TEXT NOT NULL, category TEXT NOT NULL, member_id TEXT NOT NULL, epoch INTEGER NOT NULL, start_at INTEGER NOT NULL, end_at INTEGER NOT NULL, status TEXT NOT NULL, acceptance TEXT NOT NULL, recall TEXT)')

def init_notices(db):
    db.execute('CREATE TABLE IF NOT EXISTS democracy_notice_dispositions (notice_id TEXT PRIMARY KEY, outcome TEXT NOT NULL, reason TEXT NOT NULL, at INTEGER NOT NULL)')

def init_personnel(db):
    init_terms(db);init_notices(db)

def rule_for(db,cid,category):
    row=db.execute('SELECT charter_json FROM democracy_charters WHERE community_id=?',(cid,)).fetchone();require(row,'no charter');rules=json.loads(row[0])['rules_by_category'];return rules.get(category,rules['default'])

def epoch_for(db,cid,mid):
    row=db.execute('SELECT epoch FROM democracy_membership_epoch WHERE community_id=? AND member_id=?',(cid,mid)).fetchone();return row[0] if row else 1

def representative_ids(db,cid,category,rule,now):
    if not rule.get('require_term',False):return {x[0] for x in db.execute("SELECT member_id FROM community_members WHERE community_id=? AND status='active' AND role='representative'",(cid,))}
    if not has_table(db,'democracy_representative_terms'):return set()
    return {x[0] for x in db.execute("SELECT t.member_id FROM democracy_representative_terms t JOIN community_members m ON m.community_id=t.community_id AND m.member_id=t.member_id LEFT JOIN democracy_membership_epoch e ON e.community_id=t.community_id AND e.member_id=t.member_id WHERE t.community_id=? AND t.category=? AND t.status='active' AND m.status='active' AND t.epoch=COALESCE(e.epoch,1) AND t.start_at<=? AND t.end_at>?",(cid,category,now,now))}

def appoint(engine,cid,category,member_identity,start,end,nonce,proof,now=None):
    t=now_value(now);mid=federated_identity(member_identity);require(type(start) is int and type(end) is int and start==t and end>start and isinstance(nonce,str) and 16<=len(nonce)<=128,'invalid exact term interval or nonce')
    with engine.lock,transaction(engine.db):
        db=engine.db;rule=rule_for(db,cid,category);require(rule['mode']=='representative_council' and rule.get('require_term') is True,'explicit term-managed representative rule required');require(end-start<=rule.get('term_days',90)*86400,'term exceeds charter');require(db.execute("SELECT 1 FROM community_members WHERE community_id=? AND member_id=? AND status='active'",(cid,mid)).fetchone(),'active member required')
        epoch=epoch_for(db,cid,mid);statement={'schema':'ziokt.representative-term.v1','community_id':cid,'category':category,'member_id':mid,'epoch':epoch,'start_at':start,'end_at':end,'nonce':nonce};require(verify_declaration_proof(statement,proof)==mid,'representative acceptance required');tid=digest(statement)
        init_terms(db);require(not db.execute("SELECT 1 FROM democracy_representative_terms WHERE community_id=? AND category=? AND member_id=? AND epoch=? AND status='active' AND end_at>?",(cid,category,mid,epoch,t)).fetchone(),'overlapping active term')
        db.execute('INSERT INTO democracy_representative_terms VALUES (?,?,?,?,?,?,?,\'active\',?,NULL)',(tid,cid,category,mid,epoch,start,end,canon(proof).decode()))
        record(db,'representative-appointment',{'statement':statement,'proof':proof,'identity':member_identity,'at':t,'term_id':tid,'authority':'governance-operator'})
    return {'term_id':tid,'member_id':mid,'end_at':end,'status':'active'}

def recall(engine,term_id,reason,nonce,proofs,now=None):
    t=now_value(now);require(isinstance(reason,str) and 10<=len(reason.strip())<=4096 and isinstance(nonce,str) and 16<=len(nonce)<=128 and isinstance(proofs,list) and 0<len(proofs)<=10000,'invalid recall evidence')
    with engine.lock,transaction(engine.db):
        db=engine.db;require(has_table(db,'democracy_representative_terms'),'no terms');row=db.execute("SELECT community_id,category,member_id,epoch,start_at,end_at,status FROM democracy_representative_terms WHERE id=?",(term_id,)).fetchone();require(row,'unknown term');cid,category,mid,epoch,start,end,status=row;require(status=='active' and start<=t<end,'term not active')
        rule=rule_for(db,cid,category);require(rule['mode']=='representative_council' and rule.get('require_term') is True,'term-managed rule required');active={x[0] for x in db.execute("SELECT member_id FROM community_members WHERE community_id=? AND status='active'",(cid,))};required=max(1,math.ceil(len(active)*rule.get('recall_threshold_pct',25)/100));statement={'schema':'ziokt.representative-recall.v1','community_id':cid,'category':category,'term_id':term_id,'member_id':mid,'reason':reason,'nonce':nonce};signers=[verify_declaration_proof(statement,p) for p in proofs];require(len(signers)==len(set(signers)) and set(signers)<=active and len(signers)>=required,'distinct active recall quorum required');require(epoch_for(db,cid,mid)==epoch,'stale membership epoch')
        db.execute("UPDATE democracy_representative_terms SET status='recalled',recall=? WHERE id=?",(canon({'statement':statement,'proofs':proofs}).decode(),term_id));record(db,'representative-recall',{'statement':statement,'proofs':proofs,'at':t,'required':required,'signers':sorted(signers)})
    return {'term_id':term_id,'status':'recalled','signers':len(signers),'required':required}

def reply(engine,notice_id,member_identity,response,proof,now=None):
    t=now_value(now);mid=federated_identity(member_identity);require(isinstance(response,str) and 1<=len(response.strip())<=8192,'invalid response');
    with engine.lock,transaction(engine.db):
        db=engine.db;row=db.execute('SELECT community_id,target_member_id,member_reply,created_at FROM due_process_notices WHERE notice_id=?',(notice_id,)).fetchone();require(row and row[1]==mid and row[2] is None and t>=row[3],'notice or recipient mismatch');require(not has_table(db,'democracy_notice_dispositions') or not db.execute('SELECT 1 FROM democracy_notice_dispositions WHERE notice_id=?',(notice_id,)).fetchone(),'notice already resolved');statement={'schema':'ziokt.due-process-reply.v1','community_id':row[0],'notice_id':notice_id,'member_id':mid,'response':response};require(verify_declaration_proof(statement,proof)==mid,'recipient signature required');db.execute('UPDATE due_process_notices SET member_reply=? WHERE notice_id=?',(response,notice_id));record(db,'notice-reply',{'statement':statement,'identity':member_identity,'proof':proof,'at':t})
    return {'notice_id':notice_id,'reply_recorded':True}

def resolve(engine,notice_id,outcome,reason,now=None):
    t=now_value(now);require(outcome in ('dismissed','upheld','referred') and isinstance(reason,str) and 10<=len(reason.strip())<=8192,'explicit disposition and reason required')
    with engine.lock,transaction(engine.db):
        db=engine.db;row=db.execute('SELECT community_id,target_member_id,member_reply,created_at FROM due_process_notices WHERE notice_id=?',(notice_id,)).fetchone();require(row and t>=row[3],'unknown notice');require(row[2] is not None or t>=row[3]+86400,'allow at least 24h for response');init_notices(db);require(not db.execute('SELECT 1 FROM democracy_notice_dispositions WHERE notice_id=?',(notice_id,)).fetchone(),'notice already resolved');db.execute('INSERT INTO democracy_notice_dispositions VALUES (?,?,?,?)',(notice_id,outcome,reason,t));record(db,'notice-disposition',{'notice_id':notice_id,'outcome':outcome,'reason':reason,'at':t,'authority':'governance-operator','native_execution':False})
    return {'notice_id':notice_id,'outcome':outcome,'native_execution':False}
