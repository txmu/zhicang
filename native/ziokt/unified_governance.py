"""One ordered BFT history for constitutional and federated governance.
The native engines retain their distinct authorization rules. A global event
references exactly one native history row, including its hash and time. Every
certificate commits both projections. No local SQLite is authoritative here.
"""
import copy,json,time
from .governance_finality import canon,digest,snapshot,verify_history

PROFILE='unified-governance-genesis-v1'
DOMAINS=('constitutional','federation')
HISTORY=['ordinal','parent','record_json','hash']

def require(ok,msg):
    if not ok:raise ValueError(msg)

def validate_policy(p):
    from .generation import IDENTITY
    source=p.get('ordered_public');g=p.get('generation')
    require(g==IDENTITY['symbol'] and g!='H','wrong unified governance generation')
    require(p.get('bft')=='pbft-prepare-commit-v1' and p.get('replay')=={source:PROFILE} and set(p['sources'])=={source},'unified ordered BFT policy required')
    require(not p.get('native_communities'),'native encrypted Community uses its own independently captured state contract')
    from .federated_replay import service_objects
    reviewers=p.get('federated_reviewers');require(isinstance(reviewers,list) and all(isinstance(x,str) for x in reviewers) and reviewers==sorted(set(reviewers)),'canonical reviewer allowlist required')
    service_objects(p)
    if g in ('N','O','F'):
        from .pq_anonymous_elections import hx
        hx(p.get('pq_verifier_sha256'),32)
    else:require('pq_verifier_sha256' not in p,'unexpected PQ verifier pin')

def subpolicy(p,domain,tables):
    require(domain in DOMAINS,'unknown governance domain')
    keys=('generation','network','witnesses','bft')
    q={k:p[k] for k in keys};q['sources']={domain:sorted(tables)};q['ordered_public']=domain
    if domain=='federation':
        q.update(federated_services=p['federated_services'],federated_reviewers=p['federated_reviewers']);profile='federated-governance-genesis-v1'
    elif p['generation'] in ('N','O','F'):
        q['pq_verifier_sha256']=p['pq_verifier_sha256'];profile='pq-constitutional-genesis-v1'
    else:profile='constitutional-genesis-v2'
    q['replay']={domain:profile};return q

def split(tables):
    require('governance_history' in tables,'global history required');out={d:{} for d in DOMAINS}
    for k,v in tables.items():
        if k=='governance_history':continue
        d,sep,n=k.partition('.')
        require(sep and n and d in out,'unknown unified state table');out[d][n]=v
    return out

def native_rows(t):return sorted(t['governance_history']['rows'],key=lambda r:r[0])

def native_time(p,domain,row):
    if domain=='federation':return json.loads(row[2])['body']['at']
    from .ordered_governance import event_time
    return event_time(row,True)

def compose(states,rows):
    out={'governance_history':{'columns':HISTORY,'rows':sorted(rows,key=canon)}}
    for d in DOMAINS:out.update({d+'.'+n:v for n,v in states[d].items()})
    return out

def verify_state(tables,p):
    validate_policy(p);verify_history(tables);states=split(tables)
    from .federated_replay import verify_state as verify_fed
    verify_fed(states['federation'],subpolicy(p,'federation',states['federation']))
    if p['generation'] in ('N','O','F'):
        from .pq_replay import verify_state as verify_pq
        verify_pq(states['constitutional'],subpolicy(p,'constitutional',states['constitutional']))
    else:
        from .public_replay import verify_constitutional_state
        verify_constitutional_state(states['constitutional'])
    from .ordered_governance import ordered_rules
    ordered_rules(states['constitutional'],True)
    histories={d:native_rows(states[d]) for d in DOMAINS};counts={d:0 for d in DOMAINS};last=-1
    for r in native_rows(tables):
        e=json.loads(r[2]);b=e['body'];d=b.get('domain')
        require(e['kind']=='native-event' and set(b)=={'domain','ordinal','hash','at'} and d in counts,'invalid global history event')
        i=counts[d];require(i<len(histories[d]),'missing native event');nr=histories[d][i]
        at=native_time(p,d,nr)
        require(type(at) is int and at>=last and b=={'domain':d,'ordinal':nr[0],'hash':nr[3],'at':at},'invalid global order or native event binding')
        counts[d]+=1;last=at
    require(all(counts[d]==len(histories[d]) for d in DOMAINS),'native event omitted from global history')
    return {'profile':PROFILE,'events':sum(counts.values()),'domains':counts}

def check_clock(tables,*,now=None):
    rows=native_rows(tables)
    if rows:
        at=json.loads(rows[-1][2])['body']['at'];now=int(time.time()) if now is None else now
        require(now-300<=at<=now+30,'global event time outside witness clock window')

class _Projection:
    """Read-only adapter for the existing native transition constructors.
    Only the outer Ledger may actually propose, accept or sign a certificate.
    """
    def __init__(self,p,domain,prior):self.p=p;self.domain=domain;self.prior=prior
    def require_unsealed(self):pass
    def validated_head(self):return (None,None) if self.prior is None else ({'height':len(native_rows(self.prior))+1},{self.domain:self.prior})
    def propose(self,sources):return None

def native_propose(p,domain,prior,event):
    q=subpolicy(p,domain,prior or {});l=_Projection(q,domain,prior)
    if domain=='federation':
        from .federated_replay import OrderedFederated as Engine
    else:
        from .ordered_governance import OrderedPublic as Engine
    x=Engine(l).propose(event);return x['sources'][domain],x['result']

def genesis(p):
    return compose({d:native_propose(p,d,None,None)[0] for d in DOMAINS},[])

class OrderedUnified:
    def __init__(self,ledger):self.ledger=ledger;self.p=ledger.p;validate_policy(self.p);self.source=self.p['ordered_public']
    def propose(self,event):
        self.ledger.require_unsealed();head,old=self.ledger.validated_head();result=None
        if head is None:
            require(event is None and 'predecessor' not in self.p,'empty genesis required; rotated genesis must use predecessor state');tables=genesis(self.p)
        else:
            require(isinstance(event,dict) and set(event)=={'domain','kind','args','at'} and event['domain'] in DOMAINS,'exact unified event required')
            d=event['domain'];previous=old[self.source];states=split(previous);rows=native_rows(previous);prior=native_rows(states[d]);at=event['at']
            require(type(at) is int and at>=0 and (not rows or at>=json.loads(rows[-1][2])['body']['at']),'global event time rollback')
            states[d],result=native_propose(self.p,d,states[d],{k:event[k] for k in ('kind','args','at')})
            after=native_rows(states[d]);require(len(after)==len(prior)+1 and after[:-1]==prior,'native transition must append exactly one event')
            row=after[-1];require(native_time(self.p,d,row)==at,'native event time differs')
            obj={'ordinal':len(rows)+1,'parent':rows[-1][3] if rows else '0'*64,'kind':'native-event','body':{'domain':d,'ordinal':row[0],'hash':row[3],'at':at}}
            rows.append([obj['ordinal'],obj['parent'],canon(obj).decode(),digest(obj)]);tables=compose(states,rows)
        sources={self.source:tables};return {'schema':'ziokt.ordered-unified-proposal.v1','event':event,'sources':sources,'checkpoint':self.ledger.propose(sources),'result':result}
