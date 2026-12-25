"""Independent quorum certificates for governance projections; no Owner privilege.
Private snapshots must be transferred only to authorized witnesses. Certificates
attest independent agreement on a snapshot, not validity of unauthenticated legacy rows.
"""
import argparse, base64, hashlib, json, os, sqlite3, subprocess, tempfile
from pathlib import Path
from functools import lru_cache

def canon(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def digest(x): return hashlib.sha256(canon(x)).hexdigest()
def snapshot(db):
    tables={}
    for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        if name.startswith('finality_'): continue
        cur=db.execute('SELECT * FROM "'+name.replace('"','""')+'"')
        cols=[c[0] for c in cur.description]
        rows=[[{'bytes':v.hex()} if isinstance(v,bytes) else v for v in row] for row in cur]
        tables[name]={'columns':cols,'rows':sorted(rows,key=canon)}
    return tables

def history_init(db):
    db.execute('CREATE TABLE IF NOT EXISTS governance_history (ordinal INTEGER PRIMARY KEY, parent TEXT NOT NULL, record_json TEXT NOT NULL, hash TEXT NOT NULL UNIQUE)')
    db.execute('CREATE TABLE IF NOT EXISTS governance_manifest (ballot_id TEXT PRIMARY KEY, body TEXT NOT NULL)')

def record(db,kind,body):
    history_init(db)
    previous=db.execute('SELECT ordinal,hash FROM governance_history ORDER BY ordinal DESC LIMIT 1').fetchone()
    obj={'ordinal':previous[0]+1 if previous else 1,'parent':previous[1] if previous else '0'*64,'kind':kind,'body':body}
    h=digest(obj);db.execute('INSERT INTO governance_history VALUES (?,?,?,?)',(obj['ordinal'],obj['parent'],canon(obj).decode(),h));return h

def verify_history(tables):
    parent='0'*64
    table=tables.get('governance_history')
    if table is not None and table.get('columns')!=['ordinal','parent','record_json','hash']:raise ValueError('invalid governance history schema')
    for i,row in enumerate(sorted(tables.get('governance_history',{}).get('rows',[]),key=lambda r:r[0]),1):
        ordinal,prev,raw,h=row; obj=json.loads(raw)
        if set(obj)!={'ordinal','parent','kind','body'} or not isinstance(obj['kind'],str) or not isinstance(obj['body'],dict) or ordinal!=i or prev!=parent or obj['ordinal']!=i or obj['parent']!=parent or digest(obj)!=h: raise ValueError('broken historical chain')
        parent=h
    return parent

def policy_check(policy):
    return _policy_check(canon(policy))

@lru_cache(maxsize=128)
def _policy_check(raw):
    policy=json.loads(raw)
    if set(policy)!={'generation','network','witnesses'} or policy['generation'] not in ('H','He','Li','Be','B','C','N','O','F') or not policy['network']: raise ValueError('invalid policy')
    keys=policy['witnesses']; n=len(keys)
    if n<4 or len(set(keys.values()))!=n: raise ValueError('at least four distinct witness keys required')
    canonical_keys=set()
    for pem in keys.values():
        r=subprocess.run(['openssl','pkey','-pubin','-text','-noout'],input=pem.encode(),capture_output=True,timeout=10)
        text=r.stdout.upper()
        if r.returncode or (b'ML-DSA-65' not in text if policy['generation'] in ('N','O','F') else b'ED25519' not in text): raise ValueError('wrong witness key algorithm')
        der=subprocess.run(['openssl','pkey','-pubin','-outform','DER'],input=pem.encode(),capture_output=True,timeout=10)
        if der.returncode or der.stdout in canonical_keys:raise ValueError('duplicate or malformed canonical witness key')
        canonical_keys.add(der.stdout)
    return 2*n//3+1

def checkpoint(policy, previous, sources):
    policy_check(policy)
    if not sources: raise ValueError('no state sources')
    roots={}
    for name,tables in sources.items():
        verify_history(tables); roots[name]=digest(tables)
    return {'schema':'ziokt.governance-finality.v1','policy':digest(policy),'generation':policy['generation'],'network':policy['network'],'height':previous['height']+1 if previous else 1,'parent':digest(previous) if previous else '0'*64,'roots':roots}

def crypt(pem, message, signature=None):
    if signature is not None:
        return _verify_signature(pem,bytes(message),signature)
    return _crypt(pem,message,None)

@lru_cache(maxsize=1024)
def _verify_signature(pem,message,signature):
    return _crypt(pem,message,signature)

def _crypt(pem, message, signature=None):
    with tempfile.TemporaryDirectory() as d:
        p=Path(d); (p/'key').write_text(pem); (p/'key').chmod(0o600); (p/'msg').write_bytes(message)
        args=['openssl','pkeyutl','-rawin','-inkey',str(p/'key'),'-in',str(p/'msg')]
        if signature is None:
            r=subprocess.run(args+['-sign'],capture_output=True,timeout=15)
            if r.returncode: raise ValueError('sign failed')
            return base64.b64encode(r.stdout).decode()
        (p/'sig').write_bytes(base64.b64decode(signature,validate=True))
        return subprocess.run(args+['-verify','-pubin','-sigfile',str(p/'sig')],capture_output=True,timeout=15).returncode==0

def verify(policy, certificate, previous, sources):
    expected=checkpoint(policy,previous,sources)
    if certificate['checkpoint']!=expected: raise ValueError('checkpoint mismatch')
    sigs=certificate['signatures']; keys=policy['witnesses']
    if set(sigs)-set(keys) or len(sigs)<policy_check(policy): raise ValueError('insufficient witnesses')
    if not all(crypt(keys[k],canon(expected),s) for k,s in sigs.items()): raise ValueError('bad witness signature')
    return expected

def witness(policy, previous, sources, proposed, name, private_file, lock_db):
    if previous is not None:raise ValueError('v1 cannot authenticate parents; use certified_governance v2')
    expected=checkpoint(policy,previous,sources)
    if proposed!=expected: raise ValueError('local state differs')
    key=Path(private_file).read_text(); sig=crypt(key,canon(expected))
    if not crypt(policy['witnesses'][name],canon(expected),sig): raise ValueError('wrong private key')
    # The witness must preserve this database independently. Conflicting votes are forbidden.
    os.umask(0o077)
    with sqlite3.connect(lock_db) as db:
        db.execute('CREATE TABLE IF NOT EXISTS locks (policy TEXT,height INTEGER,hash TEXT,PRIMARY KEY(policy,height))')
        db.execute('BEGIN IMMEDIATE')
        old=db.execute('SELECT hash FROM locks WHERE policy=? AND height=?',(expected['policy'],expected['height'])).fetchone()
        if old and old[0]!=digest(expected): raise ValueError('conflicting checkpoint')
        db.execute('INSERT OR IGNORE INTO locks VALUES (?,?,?)',(expected['policy'],expected['height'],digest(expected)))
    return sig

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='op',required=True)
    s=sub.add_parser('snapshot');s.add_argument('database',nargs='+',help='name=sqlite_path')
    for op in ('propose','verify','witness'):
        s=sub.add_parser(op);s.add_argument('--policy',required=True);s.add_argument('--sources',required=True);s.add_argument('--previous');
        if op!='propose':s.add_argument('--certificate',required=True)
        if op=='witness':
            for name in ('name','private-file','lock-db'):s.add_argument('--'+name,required=True)
    a=p.parse_args(); load=lambda x:json.loads(Path(x).read_text())
    if a.op=='snapshot':
        result={}
        for spec in a.database:
            name,path=spec.split('=',1)
            with sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True) as db:
                db.execute('BEGIN');result[name]=snapshot(db)
    else:
        policy=load(a.policy);sources=load(a.sources);previous=load(a.previous) if a.previous else None
        if a.op=='propose':result=checkpoint(policy,previous,sources)
        elif a.op=='verify':result=verify(policy,load(a.certificate),previous,sources)
        else:result={a.name:witness(policy,previous,sources,load(a.certificate),a.name,a.private_file,a.lock_db)}
    print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
