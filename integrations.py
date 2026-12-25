"""Private administrator actions. No imported program is executed."""
import hashlib,json,os,time
from pathlib import Path
from ziokt.security import sign,verify
from ziokt.content_fabric import merkle_verify
from ziokt.dcpm_strata import DCPMStrataManager,DCPM_DOMAIN
from ziokt.ano import defence
from identity import HERE,VERSION,APP,read

def decide(authorized,book,n,used):
    evidence=dict(authorized=authorized is True,integrity=book['status']=='ok',
        active=not bool(n['paused']),capacity=not n['capacity'] or used+book['size']<=n['capacity'])
    return defence(evidence,list(evidence))['decision']=='allow'

def stage(lib):
    pub=read(HERE/'identity.json')['publisher']['classical']
    envelope=read(HERE/'assets/volunteer.dcpm.json')
    manifest=verify(envelope,pub,DCPM_DOMAIN)
    content=(HERE/'volunteer.py').read_bytes()
    if manifest['files'][0]['sha256']!=hashlib.sha256(content).hexdigest():raise ValueError("DCPM digest")
    manager=DCPMStrataManager(lib.dir/'packages')
    folder=manager.slots_dir/'zhicang-volunteer'/'0'/VERSION
    if not folder.exists():
        manager.stage_package('app/zhicang-volunteer#'+VERSION+'@'+pub,{'volunteer.py':content},pub,signed_manifest=envelope)
    if (folder/'volunteer.py').read_bytes()!=content or read(folder/'_manifest.json')!=envelope:raise ValueError("slot mismatch")
    return dict(status='staged',manifest=envelope)

def action(lib,kind,d):
    if kind=='stage':return stage(lib)
    h=d['id'];row=lib.one('select * from books where id=?',h)
    if kind=='proof':
        pos=d.get('index',0);f=lib.fabric;oid=row['oid']
        proof=f.chunk_proof(APP,oid,pos)
        chunk=f.read_chunk(APP,oid,pos)
        root=json.loads(f.object_info(APP,oid)['metadata'])['merkle_root']
        merkle_verify(chunk,pos,proof,root)
        return sign(dict(book=h,chunk=pos,sha256=hashlib.sha256(chunk).hexdigest(),merkle_root=root,
            proof=proof,checked=int(time.time())),(lib.dir/'instance.key').read_bytes(),'Ziokt/Zhicang/chunk/v1')
    if kind=='inspect':
        from ziokt.tri import read_project,MAX_STATE,MAX_PROGRAM
        from ziokt.tc16 import assemble
        with lib.checked(h) as f:
            if d['format']=='tri':
                value=read_project(f.read(MAX_STATE+MAX_PROGRAM+4097))
                return dict(format='TRI',state_fields=len(value['state']),executed=False)
            if d['format']=='tc16':
                obj=assemble(f.read(65537).decode())
                return dict(format='TC16',bytes=len(obj),sha256=hashlib.sha256(obj).hexdigest(),executed=False)
    raise ValueError("unsupported action")
