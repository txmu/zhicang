"""Allowlisted counters and signed per-instance observations."""
import json,os,time,threading
from pathlib import Path

DOMAIN='Ziokt/Zhicang/contribution/v1'
lock=threading.Lock()

def number(n):
    if type(n) is not int or n<0: raise ValueError('invalid counter')
    return n

def observe(raw,previous,now):
    stamp=number(raw['updated'])
    online=0<=now-stamp<120
    jobs=[]
    for i,j in enumerate(raw['jobs']):
        row={k:number(j[k]) for k in ('size','done','uploaded','peers')}
        row.update(seeding=j['seeding'] is True,metadata=j['metadata'] is True,
                   error=j['status'] in ('held','error'))
        before=previous['jobs'][i] if i<len(previous.get('jobs',[])) else {}
        continuous=(0<=stamp-previous.get('updated',0)<180 and
                    all(before.get(k)==row[k] for k in ('size','done')))
        row['since']=before['since'] if continuous else stamp
        row['stalled']=online and not row['error'] and row['done']<row['size'] and stamp-row['since']>=600
        jobs.append(row)
    result={k:sum(int(j[k]) for j in jobs) for k in ('size','done','uploaded','peers','metadata','seeding','stalled')}
    return dict(result,budget=number(raw['budget']),count=len(jobs),updated=stamp,online=online,
                errors=sum(j['error'] for j in jobs),jobs=jobs)

def stats(directory=None):
    try:
        with lock:
            raw=json.loads(Path(os.getenv('ZC_REPORT','/run/zhicang-bt/report.json')).read_bytes())
            if directory is None:return observe(raw,{},time.time())
            from ziokt import security
            from identity import VERSION
            state=directory/'progress.json'
            previous=json.loads(state.read_bytes()) if state.exists() else {}
            data=observe(raw,previous,time.time())
            if data['online'] and data!=previous:
                temp=state.with_suffix('.tmp')
                temp.write_text(json.dumps(data), encoding='utf-8')
                temp.replace(state)
            data.update(version=VERSION,project='saveanna-metadata')
            receipt=security.sign(data,(directory/'instance.key').read_bytes(),DOMAIN)
            return dict(data,receipt=receipt)
    except (OSError,TypeError,ValueError,KeyError):return None

if __name__=='__main__':
    import argparse,identity
    parser=argparse.ArgumentParser()
    parser.add_argument('receipt',type=Path)
    parser.add_argument('--key',required=True)
    args=parser.parse_args()
    data=identity.security.verify(json.loads(args.receipt.read_bytes()),args.key,DOMAIN)
    print(json.dumps(data,indent=2))
