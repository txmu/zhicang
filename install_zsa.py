"""Install in a dedicated local Ziokt catalog with an explicitly pinned publisher.
For a shared production catalog use its own admin-granted PublisherPolicy."""
import argparse,sys,os,json,hashlib,time
from pathlib import Path
VERSION='1.3.0'
def install(release,home,pin,repo,mode):
    from ziokt.pq_zsa import PublisherPolicy
    from ziokt.pq_policy import Credential
    from ziokt.app_center import AppCenter
    from ziokt.dynamic_hosting import ManagedDynamicHost
    read=lambda name:json.loads((release/(name+'.json')).read_bytes())
    manifest=read('manifest');m=manifest['manifest']
    pub=Credential(**read('publisher'))
    if pub.id!=pin or (m['app_id'],m['version'],m['publisher_identity'],m['network'])!=('zhicang',VERSION,pin,'Ziokt-TNS'):raise ValueError("ZSA identity mismatch")
    raw=(release/f'zhicang-{VERSION}.zsa').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=m['artifact_digest']:raise ValueError('digest mismatch')
    home.mkdir(mode=0o700,parents=True,exist_ok=True)
    bundle=read('policy');network=m['network']
    for filename in ('authority.json','publisher.json'):
        target=home/filename
        source=(release/filename).read_bytes()
        if not target.exists():
            with target.open('xb') as f:f.write(source)
        if target.read_bytes()!=source:raise ValueError("authority changed")
    cfg=dict(state=str(home/'policy.db'),root=str(home/'authority.json'),root_policy=bundle['document']['policy'],publishers={'zhicang':[str(home/'publisher.json')]})
    policy=PublisherPolicy(network,cfg)
    if not (home/'policy.db').exists():policy.store.apply(bundle['document'],bundle['proof'])
    db=home/'catalog.sqlite';objects=home/'objects'
    ac=AppCenter(db,objects,network,repo,publisher_policy=policy)
    try:
        if mode=='test':
            try:ac.publish(manifest,raw+b'tampered')
            except ValueError:print('tamper rejected')
            else:raise RuntimeError('tamper accepted')
        policy.verify(manifest)
        ac.publish(manifest,raw)
        ac.install('zhicang',VERSION,target_dir=home/'installed',explicit_config={'network':network})
    finally:ac.close()
    print(f'App Center installed zhicang@{VERSION}',flush=True)
    if mode=='install':return
    host=ManagedDynamicHost(home/'hosted',objects,network,repo,app_center_db=db,publisher_policy=policy)
    domain='zhicang.corix'
    try:
        if domain in [r['domain'] for r in host.list_apps()]:
            host.start(domain)
        else:host.deploy(domain,'zhicang',VERSION,health_path='/api/health')
        print('Hosted',host.get_app(domain)['upstream'],flush=True)
        def get(path):
            return host.proxy_request(domain,'GET',path,'',{},b'','127.0.0.1','localhost')
        for path,status in [('/',200),('/api/identity',200),('/api/stats',200),('/api/privacy',200),('/api/governance',200),('/api/i18n',200),('/opds',200),('/manage',404),('/desktop',404),('/library',404),('/feeds/all.atom',404),('/api/news/groups',404),('/api/feeds',404),('/api/network',404),('/api/preservation',404),('/api/elephant',404),('/api/ziokt-instance',404),('/api/ecosystem',404),('/api/cbb',404),('/metrics',404),('/explorer',404)]:
            code,_,body=get(path)
            if code!=status:raise RuntimeError((path,code))
            if path=='/api/identity':
                payload=json.loads(body)['payload']
                if payload['mode']!='hosted' or payload['publisher_identity']!=pin:raise RuntimeError('hosted identity')
            print(path,code,flush=True)
        if mode=='run':
            while True:time.sleep(60)
        host.stop(domain)
    finally:host.close()
if __name__=='__main__':
    if hasattr(os, 'umask') and os.name != 'nt':
        os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=['test','install','run'])
    parser.add_argument('--publisher',required=True)
    parser.add_argument('--repo',type=Path,required=True)
    parser.add_argument('--home',type=Path,required=True)
    parser.add_argument('--release',type=Path,default=Path(__file__).parent)
    a=parser.parse_args()
    repo_root = a.repo.resolve()
    for candidate in (repo_root/'Ziokt', repo_root/'zhicang/native', repo_root/'native'):
        if candidate.is_dir():
            sys.path.insert(0, str(candidate))
    install(a.release.resolve(),a.home.resolve(),a.publisher,repo_root,a.mode)
