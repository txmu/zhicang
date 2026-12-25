"""Opt-in round-v2 ledger: weighted prevote/precommit certificates and durable locks.
Fixed membership; rotating leader, locally timed rounds under partial synchrony.
No automatic conversion from v1; a new pinned genesis is mandatory.
Experimental protocol, not independently audited BFT.
"""
import json
from .dcpm_coin import Ledger,root,transition,integer,positive
from .dcpm_convergence import canonical,digest,exact,hexid
from .dcpm_pq import verify
NIL='0'*64
MAX_ROUND=1000000
MAX_CERT=3*1024*1024
class RoundLedger(Ledger):
    protocol='round-v2'
    def __init__(self,path,g):
        super().__init__(path,g)
        with self.tx() as db:
            db.execute('CREATE TABLE IF NOT EXISTS round_states(height INTEGER PRIMARY KEY,round INTEGER NOT NULL,lock_round INTEGER NOT NULL,lock_hash TEXT NOT NULL,valid TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS signed_round(height INTEGER,round INTEGER,phase TEXT,key TEXT,value TEXT,message TEXT,PRIMARY KEY(height,round,phase,key))')
            db.execute('CREATE TABLE IF NOT EXISTS local_signer(id INTEGER PRIMARY KEY CHECK(id=1),key TEXT NOT NULL)')
    def status(self):
        return super().status()|{'protocol':self.protocol,'signature_algorithm':'ML-DSA-65'}
    @staticmethod
    def leader(s,height,r):
        integer(r,0,MAX_ROUND);keys=sorted(s['stakes']);return keys[(height-1+r)%len(keys)]
    def state(self,db,height):
        db.execute('INSERT OR IGNORE INTO round_states VALUES(?,0,-1,?,NULL)',(height,NIL))
        r,l,b,v=db.execute('SELECT round,lock_round,lock_hash,valid FROM round_states WHERE height=?',(height,)).fetchone();return r,l,b,json.loads(v) if v else None
    def round_status(self):
        with self.tx() as db:
            h,p,s=self.head(db);r,l,b,v=self.state(db,h+1);return {'height':h+1,'round':r,'leader':self.leader(s,h+1,r),'lock_round':l,'lock_hash':b,'valid':v}
    def advance(self,r):
        integer(r,0,MAX_ROUND)
        with self.tx() as db:
            h,_,_=self.head(db);old,*_=self.state(db,h+1)
            if r!=old+1:raise ValueError('advance exactly one round')
            db.execute('UPDATE round_states SET round=? WHERE height=?',(r,h+1))
    def catchup_round(self,r,votes,phase):
        integer(r,0,MAX_ROUND)
        if phase not in ('prevote','precommit') or not isinstance(votes,list):raise ValueError('round proof')
        with self.tx() as db:
            h,_,s=self.head(db);h+=1;old,*_=self.state(db,h)
            if r<=old or len(votes)>len(s['stakes']):raise ValueError('future round proof')
            seen=set()
            for v in votes:
                bh=hexid(v['body']['block_hash']);a=self._vote_check(v,s,h,r,phase,bh)
                if a in seen:raise ValueError('duplicate vote')
                seen.add(a)
            if sum(s['stakes'][a] for a in seen)*3<=sum(s['stakes'].values())*2:raise ValueError('round proof quorum')
            db.execute('UPDATE round_states SET round=? WHERE height=?',(r,h))
    def observe_valid(self,carry):
        # A carry certificate is validated independently; lock is not changed.
        exact(carry,('block','qc'))
        if len(canonical(carry))>MAX_CERT:raise ValueError('carry size')
        with self.tx() as db:
            h,_,s=self.head(db);h+=1;r,l,b,v=self.state(db,h);block=carry['block'];self.check(db,block)
            vr,_=self._qc(carry['qc'],s,h,'prevote',digest(block))
            if vr>r:raise ValueError('future valid round')
            if v is None or vr>v['qc']['round']:
                db.execute('UPDATE round_states SET valid=? WHERE height=?',(canonical(carry).decode(),h))
    def _signed(self,db,key,height,r,phase,value,body):
        db.execute('INSERT OR IGNORE INTO local_signer VALUES(1,?)',(key.identity,))
        if db.execute('SELECT key FROM local_signer').fetchone()[0]!=key.identity:raise PermissionError('one validator identity per database')
        row=db.execute('SELECT value,message FROM signed_round WHERE height=? AND round=? AND phase=? AND key=?',(height,r,phase,key.identity)).fetchone()
        if row:
            if row[0]!=value:raise ValueError('conflicting round signature locked')
            return json.loads(row[1])
        message={'body':body,'signature':key.sign('dcpm.coin.'+phase+'.v2',body)}
        db.execute('INSERT INTO signed_round VALUES(?,?,?,?,?,?)',(height,r,phase,key.identity,value,canonical(message).decode()));return message
    def _vote_body(self,h,r,phase,key,bh):
        return {'chain':self.chain,'height':h,'round':r,'phase':phase,'validator':key,'block_hash':bh}
    def _vote_check(self,msg,s,h,r,phase,bh):
        exact(msg,('body','signature'));b=msg['body'];exact(b,('chain','height','round','phase','validator','block_hash'));a=b['validator'];hexid(a)
        if a not in s['stakes'] or type(b['height']) is not int or type(b['round']) is not int or b!=self._vote_body(h,r,phase,a,bh):raise ValueError('vote context')
        verify(a,'dcpm.coin.'+phase+'.v2',b,msg['signature']);return a
    def _qc(self,q,s,h,phase,bh,expected_round=None):
        exact(q,('round','votes'));r=integer(q['round'],0,MAX_ROUND);vs=q['votes'];hexid(bh)
        if expected_round is not None and r!=expected_round:raise ValueError('QC round')
        if not isinstance(vs,list) or not 1<=len(vs)<=len(s['stakes']):raise ValueError('QC size')
        seen=set();weight=0
        for v in vs:
            a=self._vote_check(v,s,h,r,phase,bh)
            if a in seen:raise ValueError('duplicate vote')
            seen.add(a);weight+=s['stakes'][a]
        if weight*3<=sum(s['stakes'].values())*2:raise ValueError('QC quorum')
        return r,weight
    def make_proposal(self,key,txs=(),carry=None):
        with self.tx() as db:
            h,p,s=self.head(db);h+=1;r,l,b,v=self.state(db,h)
            if self.leader(s,h,r)!=key.identity:raise PermissionError('round leader')
            # A valid previously polled block must be re-proposed with its proof.
            if v is not None and v['qc']['round']<r and (carry is None or v['qc']['round']>carry['qc']['round']):carry=v
            if carry is None:
                txs=list(txs);block={'chain':self.chain,'height':h,'previous':p,'proposer':key.identity,'transactions':txs,'state_root':root(transition(self.g,s,txs,h,key.identity))};qc=None
            else:
                exact(carry,('block','qc'));block=carry['block'];qc=carry['qc'];self.check(db,block);vr,_=self._qc(qc,s,h,'prevote',digest(block))
                if vr>=r:raise ValueError('carry round must precede current round')
            body={'chain':self.chain,'height':h,'round':r,'leader':key.identity,'block':block,'prior_qc':qc}
            return self._signed(db,key,h,r,'proposal',digest(body),body)
    def _proposal_check(self,db,p):
        exact(p,('body','signature'));b=p['body'];exact(b,('chain','height','round','leader','block','prior_qc'));h,_,s=self.head(db);h+=1;r=integer(b['round'],0,MAX_ROUND)
        if b['chain']!=self.chain or type(b['height']) is not int or b['height']!=h or b['leader']!=self.leader(s,h,r):raise ValueError('proposal context')
        if len(canonical(p))>MAX_CERT:raise ValueError('proposal size')
        verify(b['leader'],'dcpm.coin.proposal.v2',b,p['signature']);self.check(db,b['block']);bh=digest(b['block']);prior=b['prior_qc'];vr=-1
        if prior is None:
            if b['block']['proposer']!=b['leader']:raise ValueError('fresh block proposer')
        else:
            vr,_=self._qc(prior,s,h,'prevote',bh)
            if vr>=r:raise ValueError('future proof')
        return h,r,bh,vr
    def prevote(self,key,proposal=None):
        with self.tx() as db:
            h,_,s=self.head(db);h+=1;r,l,locked,v=self.state(db,h);bh=NIL
            if key.identity not in s['stakes']:raise PermissionError('validator')
            if proposal is not None:
                ph,pr,candidate,vr=self._proposal_check(db,proposal)
                if (ph,pr)!=(h,r):raise ValueError('proposal round')
                if l<0 or candidate==locked or vr>=l:bh=candidate
            body=self._vote_body(h,r,'prevote',key.identity,bh);return self._signed(db,key,h,r,'prevote',bh,body)
    def precommit(self,key,block=None,qc=None):
        with self.tx() as db:
            h,_,s=self.head(db);h+=1;r,l,locked,v=self.state(db,h);bh=NIL
            if key.identity not in s['stakes']:raise PermissionError('validator')
            if block is not None:
                self.check(db,block);bh=digest(block);self._qc(qc,s,h,'prevote',bh,r)
                if l>r:raise ValueError('lock round')
            elif qc is not None:self._qc(qc,s,h,'prevote',NIL,r)
            body=self._vote_body(h,r,'precommit',key.identity,bh)
            result=self._signed(db,key,h,r,'precommit',bh,body)
            if bh!=NIL:
                # Lock only after a validated prevote quorum, in the same transaction as the signature.
                db.execute('UPDATE round_states SET lock_round=?,lock_hash=?,valid=? WHERE height=?',(r,bh,canonical({'block':block,'qc':qc}).decode(),h))
            return result
    def check_message(self,msg):
        """Validate remote message before storing/gossiping; no remote signing."""
        if len(canonical(msg))>MAX_CERT:raise ValueError('message budget')
        with self.tx() as db:
            h,_,s=self.head(db);h+=1
            if 'block' in msg.get('body',{}):
                self._proposal_check(db,msg);return 'proposal'
            b=msg['body'];r=integer(b['round'],0,MAX_ROUND);phase=b['phase'];bh=hexid(b['block_hash'])
            if phase not in ('prevote','precommit'):raise ValueError('phase')
            self._vote_check(msg,s,h,r,phase,bh);return phase
    def signed_messages(self):
        with self.tx() as db:
            h,_,_=self.head(db);r,*_=self.state(db,h+1)
            return [json.loads(x[0]) for x in db.execute('SELECT message FROM signed_round WHERE height=? AND round>=? ORDER BY round,phase',(h+1,max(0,r-4)))]
    def propose(self,*args,**kw):raise ValueError('round-v2 requires signed make_proposal')
    def vote(self,*args,**kw):raise ValueError('round-v2 requires prevote/precommit')
    def commit(self,cert):
        exact(cert,('block','prevotes','precommits'))
        if len(canonical(cert))>MAX_CERT:raise ValueError('certificate budget')
        b=cert['block'];bh=digest(b)
        with self.tx() as db:
            s,ns=self.check(db,b);r,w=self._qc(cert['prevotes'],s,b['height'],'prevote',bh);_,weight=self._qc(cert['precommits'],s,b['height'],'precommit',bh,r)
            db.execute('INSERT INTO blocks VALUES(?,?)',(b['height'],canonical(cert).decode()));db.execute('UPDATE head SET height=?,hash=?,state=? WHERE id=1',(b['height'],bh,canonical(ns).decode()))
            # Keep signed records for audit. Lock belongs to height, never resets on view change.
            return {'height':b['height'],'hash':bh,'state_root':b['state_root'],'round':r,'signed_weight':weight,'consensus_confirmed':True,'authority':'independent-dcpm-coin'}
