"""Run from source on the publisher's machine. Never bundle signing secrets."""
from identity import *
from ziokt.pq_policy import create_credential, sign
from ziokt.pq_cli import pem, load_private
from dataclasses import asdict
from zipfile import ZipFile, ZIP_DEFLATED, ZIP_STORED
import tempfile
os.umask(0o077)
private = Path(os.environ['ZC_SIGNING_DIR']).resolve()
if private.is_relative_to(HERE):
    raise ValueError("keep signing keys outside the application")
private.mkdir(mode=0o700, parents=True, exist_ok=True)
out = Path(os.environ["ZC_OUT"])
out.mkdir(parents=True, exist_ok=True)
now = int(time.time())
policy = Policy(NETWORK, 1, 'PQ Standard')


def signing(scope):
    path = private / (scope + '.private')
    if not path.exists():
        credential, pq, ed = create_credential(policy, scope, 'zhicang-' + scope, now - 60, now + 5 * 365 * 86400)
        with path.open('x', encoding='utf-8') as f:
            json.dump(dict(cred=asdict(credential), pq=pem(pq), ed=pem(ed)), f)
    saved = read(path)
    return Credential(**saved['cred']), load_private(saved['pq'].encode()), load_private(saved['ed'].encode())


pub, pq, ed = signing('zsa')
root, rpq, red = signing('policy')


def stamp(body):
    return sign(policy, pub, 'publish', encoded(body), pq, ed)


(HERE / 'assets/inventory.json').write_bytes(encoded(inspect_core_components(os.environ['ZC_REPO'])))
common = dict(app_id=APP, version=VERSION, network=NETWORK, publisher_identity=pub.id, entrypoint='server.py')
from ziokt.dcpm_strata import DCPMStrataManager
with tempfile.TemporaryDirectory() as td:
    pkg = DCPMStrataManager(td).stage_package(
        'app/zhicang-volunteer#' + VERSION + '@' + pub.classical,
        {'volunteer.py': (HERE / 'volunteer.py').read_bytes()},
        pub.classical,
        private_key=ed.private_bytes_raw(),
    )
    (HERE / 'assets/volunteer.dcpm.json').write_bytes((Path(pkg['slot_path']) / '_manifest.json').read_bytes())

paths = [
    p for p in HERE.iterdir()
    if p.is_file() and p.name != 'identity.json'
    and p.suffix in {'.html', '.py', '.sh', '.md', '.txt', '.timer', '.service', '.nginx', '.json'}
]
paths += [
    HERE / 'SaveAnna.pem',
    HERE / 'native/Corium/corix_v108.sh',
] + list((HERE / 'native').rglob('*.py')) + [
    HERE / 'native/etp',
    HERE / 'assets/seed.json',
    HERE / 'assets/inventory.json',
    HERE / 'assets/volunteer.dcpm.json',
]
# Deduplicate while preserving deterministic sort
paths = sorted(set(paths))
claim = dict(**common, files={str(p.relative_to(HERE)): sha(p) for p in paths})
identity = HERE / 'identity.json'
identity.write_bytes(encoded(dict(claim=claim, policy=asdict(policy), publisher=asdict(pub), proof=stamp(claim))))
verify_release()

# Universal ZIP_DEFLATED (PKZIP 2.0) for ALL files including native/etp so Info-ZIP unzip,
# macOS Archive Utility, Windows Explorer, BSD unzip & Python zipfile all extract 100% cleanly!
artifact = out / f'zhicang-{VERSION}.zsa'
with ZipFile(artifact, 'w', ZIP_DEFLATED, compresslevel=6) as z:
    for p in sorted(paths + [identity]):
        z.write(p, APP + "/" + str(p.relative_to(HERE)), compress_type=ZIP_DEFLATED)

# Post-pack independent integrity & standard-unzip compatibility check
with ZipFile(artifact, 'r') as z:
    bad = z.testzip()
    if bad is not None:
        raise RuntimeError(f'corrupt ZIP entry in ZSA: {bad}')
    for zi in z.infolist():
        if zi.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
            raise RuntimeError(f'non-universal compress_type {zi.compress_type} on {zi.filename}')
    bundled_rel = {n[len(APP) + 1:] for n in z.namelist() if n.startswith(APP + '/') and n != APP + '/identity.json'}
    signed_rel = set(claim['files'].keys())
    if bundled_rel != signed_rel:
        missing = sorted(signed_rel - bundled_rel)
        extra = sorted(bundled_rel - signed_rel)
        raise RuntimeError(f'ZSA manifest mismatch: missing={missing}, extra={extra}')
    with tempfile.TemporaryDirectory() as check_dir:
        z.extractall(check_dir)
        ext_root = Path(check_dir) / APP
        for rel, expected_sha in claim['files'].items():
            fcheck = ext_root / rel
            if not fcheck.is_file() or sha(fcheck) != expected_sha:
                raise RuntimeError(f'extracted ZSA file verification failed: {rel}')

m = dict(
    **common,
    schema='ziokt.zsa-manifest.pq.v1',
    pricing_model='free',
    name='知藏 · Ziokt Library',
    summary='公共档案观察与私有馆藏管理',
    social_link_id='',
    artifact_digest=sha(artifact),
    artifact_size_bytes=artifact.stat().st_size,
    required_core_components=[],
    issued_at=now,
    expires_at=now + 365 * 86400,
)
doc = {'policy': asdict(policy), 'revoked': []}
for name, obj in [
    ('publisher', asdict(pub)),
    ('authority', asdict(root)),
    ('manifest', dict(manifest=m, proof=stamp(m))),
    ('policy', dict(document=doc, proof=sign(policy, root, 'update', encoded(doc), rpq, red))),
]:
    (out / (name + '.json')).write_bytes(encoded(obj))
(out / 'publisher.id').write_text(pub.id + '\n', encoding='utf-8')
print(pub.id, sha(artifact), artifact.stat().st_size)
