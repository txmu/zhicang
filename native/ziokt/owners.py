"""Community authority changes. The original public key remains the trust anchor."""
from .protocol import encoded, ProtocolError
from .security import sign,verify
from . import pq_community as pq
import hashlib

def require(ok):
    if not ok: raise ProtocolError('OWNER_DENIED','invalid authority, quorum or policy succession')

def digest(obj):
    return hashlib.sha256(encoded(obj)).hexdigest()

def authority(policy):
    if 'authority' in policy:return policy['authority']
    return policy.get('authority',{'kind':'private','groups':[[policy['public_key']]]})

def check(a,doc):
    require(type(a)==dict and set(a)=={'kind','groups'})
    k,g=a['kind'],a['groups']
    require(type(g)==list and 1<=len(g) and all(type(v)==list and v for v in g))
    keys=[p for v in g for p in v]
    require(all(type(p)==str and p in doc['members'] for p in keys) and len(keys)==len(set(keys)))
    require((k=='private' and len(keys)==1) or
            (k=='democratic' and len(g)==1 and set(keys)==set(doc['members'])) or
            (k=='bicameral' and len(g)==2) or (k=='federal' and len(g)>=3))
    return keys

def proposal(previous,policy,target):
    return dict(previous=digest(previous),policy=digest(policy),authority=target)

def vote(body,role,key,pq_key=None):
    require(role in ('release','accept'))
    sig=sign(body,key,'Ziokt/F/owner/'+role)
    if pq_key is not None:sig['pq']=pq.signature(pq_key,'owner-'+role,body)
    return sig

def quorum(a,doc,body,role,proofs):
    keys=check(a,doc)
    require(type(proofs)==list and 1<=len(proofs)<=len(keys))
    seen=set()
    for proof in proofs:
        sig=dict(proof);key=sig['public_key']
        require(key in keys and key not in seen)
        if 'pq_members' in doc:pq.verify(doc['pq_members'][key],'owner-'+role,body,sig.pop('pq',None))
        require(verify(sig,key,'Ziokt/F/owner/'+role)==body)
        seen.add(key)
    groups=a['groups']
    wins=sum(2*len(seen.intersection(g))>len(g) for g in groups)
    require(3*wins>=2*len(groups) if a['kind']=='federal' else wins==len(groups))

def validate(env,anchor,base):
    chain=[]
    while 'authority' in env:
        if 'parents' in env:break
        require(set(env)=={'authority','previous','policy','release','accept'})
        chain.append(env);env=env['previous']
    doc=resolve(env,anchor,base) if "parents" in env else base(env,anchor)
    for step in reversed(chain):
        new=step['policy'];target=step['authority']
        nxt=base(new,new['public_key'])
        require(new['public_key'] in check(target,nxt))
        require(nxt['community_id']==doc['community_id'] and nxt['epoch']==doc['epoch']+1)
        require(('pq_members' in doc)==('pq_members' in nxt))
        body=proposal(env,new,target)
        quorum(authority(env),doc,body,'release',step['release'])
        quorum(target,nxt,body,'accept',step['accept'])
        env,doc=step,nxt
    return doc

def successor(old,new):
    if old==new:return
    if "parents" in new:require(old in new["parents"]);return
    if 'authority' in new:require(new['previous']==old)
    else:require('authority' not in old)

def history(active,other):
    while 'authority' in active:
        if active==other:return
        if 'parents' in active:
            if other in active['parents']:return
            active=active['parents'][0]['previous']
        else:active=active['previous']
    require('authority' not in other and other['payload']['epoch']<=active['payload']['epoch'])

def reconciliation(left,right,policy,target):
    require(left['previous']==right['previous'] and left!=right)
    return dict(parents=sorted([digest(left),digest(right)]),policy=digest(policy),authority=target)

def resolve(env,anchor,base):
    require(set(env)=={'authority','parents','policy','approvals','accept'})
    parents=env['parents']
    require(type(parents)==list and len(parents)==2 and len(env['approvals'])==2)
    a,b=parents
    require(digest(a)<digest(b))
    body=reconciliation(a,b,env['policy'],env['authority'])
    new=env['policy']
    doc=base(new,new['public_key'])
    require(new['public_key'] in check(env['authority'],doc))
    for parent,votes in zip(parents,env['approvals']):
        old=validate(parent,anchor,base)
        require(old['community_id']==doc['community_id'] and old['epoch']+1==doc['epoch'])
        require(('pq_members' in old)==('pq_members' in doc))
        quorum(authority(parent),old,body,'release',votes)
    quorum(env['authority'],doc,body,'accept',env['accept'])
    return doc
