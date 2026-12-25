"""Ziokt-native release proof plus a separate per-installation identity."""
from pathlib import Path
import os,sys,hashlib,json,time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'native'))
from ziokt.protocol import encoded
from ziokt.pq_policy import Policy,Credential,verify
from ziokt import security
from ziokt.app_center import inspect_core_components
APP='zhicang'
VERSION='1.3.0'
NETWORK='Ziokt-TNS'
def read(p):return json.loads(p.read_bytes())
def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def verify_release():
    obj=read(HERE/'identity.json')
    claim=obj['claim'];cred=Credential(**obj['publisher'])
    if (claim['app_id'],claim['version'],claim['network'],claim['publisher_identity'])!=(APP,VERSION,NETWORK,cred.id):raise ValueError('ZSA identity mismatch')
    pin=os.getenv('ZC_PUBLISHER')
    if pin and pin!=cred.id:raise ValueError('unexpected publisher')
    verify(Policy(**obj['policy']),cred,'publish',encoded(claim),obj['proof'],expected_scope='zsa')
    for name,digest in claim['files'].items():
        if sha(HERE/name)!=digest:raise ValueError('ZSA file changed: '+name)
    return {k:v for k,v in claim.items() if k!='files'}
def bind(lib,hosted):
    info=verify_release()
    info.update(mode='hosted' if hosted else 'standalone',domain=os.getenv('ZIOKT_HOSTED_DOMAIN',''),fabric=lib.fabric.public)
    key=lib.dir/'instance.key'
    if not key.exists():
        with key.open('xb') as f:f.write(os.urandom(32))
    signature=security.sign(info,key.read_bytes(),'Ziokt/Zhicang/installation/v1')
    security.verify(signature,signature['public_key'],signature['domain'])
    return signature
def components(lib,root):
    import library, platform_compat
    result=library.network(root)
    inv=read(HERE/'assets/inventory.json')
    return dict(gateways=result,build_inventory=inv,platform=platform_compat.capabilities(HERE),
      local=dict(fabric=lib.fabric.public,ufs='local-confined',safefs='fabric-chunks',
                 ano='assignment',dcpm='private-stage',tri='validate-only',tc16='assemble-only',reader=['epub','pdf','cbz','markdown','html','txt','zip+text'],netnews='fabric+nntp-rfc3977',feeds=['rss','atom','json','opml-2.0','opds-1.2'],i18n=['zh-CN','zh-TW','en','ja'],app_center='signed-zsa',mcp='stdio'))
