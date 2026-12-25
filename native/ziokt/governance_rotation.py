"""Joint-quorum governance witness handoff. Old and new policies are explicit.
The old quorum locks the next height; the new quorum accepts the exact old
head and source roots. First new checkpoint must reproduce those roots.
External auditors retain old policy, chain, transition certificate and new policy.
No automatic view-change or network transport is provided.
"""
import argparse,json
from pathlib import Path
from .governance_finality import canon,digest,crypt
from .certified_governance import Ledger,policy

def prepare(old,new_witnesses):
    h,_=old.validated_head()
    if h is None:raise ValueError('old finalized head required')
    p={**old.p,'witnesses':new_witnesses,'predecessor':{'policy':digest(old.p),'height':h['height'],'hash':digest(h),'roots':h['roots']}}
    policy(p);return {'schema':'ziokt.governance-rotation.v1','old_policy':digest(old.p),'old_head':h,'new_policy':p}
def check_transition(old,transition):
    if set(transition)!={'schema','old_policy','old_head','new_policy'} or transition!=prepare(old,transition['new_policy']['witnesses']):raise ValueError('rotation differs from current independently verified head')
    if transition['new_policy']['witnesses']==old.p['witnesses']:raise ValueError('unchanged witness set')
    return transition

def sign_new(old,transition,name,key):
    check_transition(old,transition);p=transition['new_policy'];return sign_key(p,transition,name,key)
def sign_key(p,transition,name,key):
    key=Path(key)
    if key.is_symlink() or key.stat().st_mode&0o077:raise ValueError('private key file required')
    sig=crypt(key.read_text(),canon(transition))
    if name not in p['witnesses'] or not crypt(p['witnesses'][name],canon(transition),sig):raise ValueError('wrong witness key')
    return sig

def sign_old(old,transition,name,key):
    with old.db:
        old.db.execute('BEGIN IMMEDIATE');old.require_unsealed();check_transition(old,transition)
        h=transition['old_head']['height']+1;d=digest(transition);row=old.db.execute('SELECT hash FROM votes WHERE height=?',(h,)).fetchone()
        if 'bft' in old.p and old.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='bft_signed'").fetchone() and old.db.execute("SELECT 1 FROM bft_signed WHERE height=? AND phase IN ('prepare','commit')",(h,)).fetchone():raise ValueError('BFT next height already has a prepare or commit vote; rotate at a quiescent height')
        if row and row[0]!=d:raise ValueError('already voted for a conflicting next checkpoint or rotation')
        sig=sign_key(old.p,transition,name,key);old.db.execute('INSERT OR IGNORE INTO votes VALUES (?,?)',(h,d))
    return sig

def verify_rotation(old,certificate):
    if set(certificate)!={'transition','old_signatures','new_signatures'}:raise ValueError('invalid rotation certificate')
    t=check_transition(old,certificate['transition'])
    for p,sigs in ((old.p,certificate['old_signatures']),(t['new_policy'],certificate['new_signatures'])):
        keys=p['witnesses']
        if not isinstance(sigs,dict) or set(sigs)-set(keys) or len(sigs)<policy(p) or not all(crypt(keys[k],canon(t),sig) for k,sig in sigs.items()):raise ValueError('rotation quorum invalid')
    return t['new_policy']

def seal(old,certificate):
    with old.db:
        old.db.execute('BEGIN IMMEDIATE');p=verify_rotation(old,certificate)
        row=old.db.execute('SELECT certificate FROM rotation_seal WHERE id=1').fetchone()
        raw=canon(certificate).decode()
        if row and row[0]!=raw:raise ValueError('conflicting sealed transition')
        old.db.execute('INSERT OR IGNORE INTO rotation_seal VALUES (1,?)',(raw,))
    return p

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--policy',required=True);a.add_argument('--ledger',required=True);sub=a.add_subparsers(dest='op',required=True)
    p=sub.add_parser('prepare');p.add_argument('--new-witnesses',required=True)
    for op in ('old-sign','new-sign'):
        p=sub.add_parser(op);p.add_argument('--transition',required=True);p.add_argument('--name',required=True);p.add_argument('--key',required=True)
    for op in ('verify','seal'):
        p=sub.add_parser(op);p.add_argument('--certificate',required=True)
    v=a.parse_args();load=lambda f:json.loads(Path(f).read_text());l=Ledger(v.ledger,load(v.policy))
    try:
        if v.op=='prepare':result=prepare(l,load(v.new_witnesses))
        elif v.op in ('old-sign','new-sign'):result={v.name:(sign_old if v.op=='old-sign' else sign_new)(l,load(v.transition),v.name,v.key)}
        else:result=(seal if v.op=='seal' else verify_rotation)(l,load(v.certificate))
        print(json.dumps(result,indent=2))
    finally:l.close()
if __name__=='__main__':main()
