"""Run from source on the publisher's machine. Never bundle signing secrets."""
from identity import *
from ziokt.pq_policy import create_credential,sign
from ziokt.pq_cli import pem,load_private
from dataclasses import asdict
from zipfile import ZipFile,ZIP_DEFLATED
os.umask(0o077)
private=Path(os.environ['ZC_SIGNING_DIR']).resolve()
if private.is_relative_to(HERE):raise ValueError("keep signing keys outside the application")
private.mkdir(mode=0o700,parents=True,exist_ok=True)
out=Path(os.environ["ZC_OUT"]);out.mkdir(parents=True,exist_ok=True)
now=int(time.time())
policy=Policy(NETWORK,1,'PQ Standard')
def signing(scope):
    path=private/(scope+'.private')
    if not path.exists():
        credential,pq,ed=create_credential(policy,scope,'zhicang-'+scope,now-60,now+5*365*86400)
        with path.open('x', encoding='utf-8') as f:json.dump(dict(cred=asdict(credential),pq=pem(pq),ed=pem(ed)),f)
    saved=read(path)
    return Credential(**saved['cred']),load_private(saved['pq'].encode()),load_private(saved['ed'].encode())
pub,pq,ed=signing('zsa')
root,rpq,red=signing('policy')
def stamp(body):return sign(policy,pub,'publish',encoded(body),pq,ed)
(HERE/'assets/inventory.json').write_bytes(encoded(inspect_core_components(os.environ['ZC_REPO'])))
common=dict(app_id=APP,version=VERSION,network=NETWORK,publisher_identity=pub.id,entrypoint='server.py')
import tempfile
from ziokt.dcpm_strata import DCPMStrataManager
with tempfile.TemporaryDirectory() as td:
    pkg=DCPMStrataManager(td).stage_package('app/zhicang-volunteer#'+VERSION+'@'+pub.classical,{'volunteer.py':(HERE/'volunteer.py').read_bytes()},pub.classical,private_key=ed.private_bytes_raw())
    (HERE/'assets/volunteer.dcpm.json').write_bytes((Path(pkg['slot_path'])/'_manifest.json').read_bytes())
paths=[p for p in HERE.iterdir() if p.is_file() and p.name!='identity.json' and p.suffix in {'.html','.py','.sh','.md','.txt','.timer','.service','.nginx','.json'}]
paths+=[HERE/'SaveAnna.pem',HERE/'native/Corium/corix_v108.sh']+list((HERE/'native').rglob('*.py'))+[HERE/'native/etp',HERE/'assets/seed.json',HERE/'assets/inventory.json',HERE/'assets/volunteer.dcpm.json']
claim=dict(**common,files={str(p.relative_to(HERE)):sha(p) for p in sorted(paths)})
identity=HERE/'identity.json'
identity.write_bytes(encoded(dict(claim=claim,policy=asdict(policy),publisher=asdict(pub),proof=stamp(claim))))
verify_release()
artifact=out/f'zhicang-{VERSION}.zsa'
with ZipFile(artifact,'w',ZIP_DEFLATED,compresslevel=5) as z:
    for p in sorted(paths+[identity]):z.write(p,APP+"/"+str(p.relative_to(HERE)),compress_type=14 if p.name=="etp" else ZIP_DEFLATED)
m=dict(**common,schema='ziokt.zsa-manifest.pq.v1',pricing_model='free',name='知藏 · Ziokt Library',summary='公共档案观察与私有馆藏管理',social_link_id='',artifact_digest=sha(artifact),artifact_size_bytes=artifact.stat().st_size,required_core_components=[],issued_at=now,expires_at=now+365*86400)
doc={'policy':asdict(policy),'revoked':[]}
for name,obj in [('publisher',asdict(pub)),('authority',asdict(root)),('manifest',dict(manifest=m,proof=stamp(m))),('policy',dict(document=doc,proof=sign(policy,root,'update',encoded(doc),rpq,red)))]:
    (out/(name+'.json')).write_bytes(encoded(obj))
(out/'publisher.id').write_text(pub.id+'\n', encoding='utf-8')
print(pub.id,sha(artifact))
