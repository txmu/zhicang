"""Supervise the native Corium and swarm processes of one installed node."""
import os,re,json,sys,time,subprocess,signal,socket,shutil,ipaddress
from pathlib import Path
from contextlib import suppress
from threading import Thread,Event
import identity, platform_compat
HERE=Path(__file__).resolve().parent
SEED='38fe1d1752c9bfa329995d88df1e0170564af3726186b41081bde6a657fbc39f'
CHECKPOINT='1:f05cb66cf6e389edb73bf5f3c8ef1e1ef3fe94d0eb376a1ab56234983419e6c2'
stop=Event()
def prepare():
    import libtorrent
    identity.verify_release()
    home=Path(os.environ['ZC_DATA']).resolve()
    name=os.getenv('ZC_CHAIN','SaveAnna')
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]*',name):raise ValueError('invalid ZC_CHAIN')
    default=name=='SaveAnna'
    genesis=HERE/'SaveAnna.json' if default else Path(os.environ['ZC_GENESIS'])
    if not json.loads(genesis.read_bytes()).get('genesis_validators'):raise ValueError('no genesis validators')
    peer=os.getenv('ZC_PEER','cp.2u.quest' if default else '')
    addr=str(ipaddress.IPv4Address(socket.gethostbyname(peer))) if peer else None
    if not addr:raise ValueError('missing ZC_PEER')
    peer_id=os.getenv('ZC_SEED_ID',SEED if default else '')
    if not re.fullmatch('[0-9a-f]{64}',peer_id):raise ValueError('invalid seed id')
    cert=HERE/'SaveAnna.pem' if default and peer_id==SEED else Path(os.environ['ZC_SEED_CERT'])
    port=int(os.getenv('ZC_DHT_PORT','18734'))
    seed=int(os.getenv('ZC_SEED_PORT','18734'))
    if not all(0<p<=63535 for p in [port,seed]):raise ValueError('invalid node port')
    root=home/'corium'
    etc=root/'etc/corix/networks'/name
    etc.mkdir(parents=True,exist_ok=True)
    target=etc/'genesis.json'
    if not target.exists():shutil.copyfile(genesis,target)
    if genesis.read_bytes()!=target.read_bytes():raise ValueError('refusing genesis mismatch')
    if not (root/'var/lib/corix/networks'/name/'blockchain/chain.db').exists():
        subprocess.run(['bash',str(HERE/'corium.sh'),'init'],check=True)
    path=etc/'corix.conf'
    cfg=path.read_text(encoding='utf-8').replace('id = default','id = '+name).replace('enable_upnp = true','enable_upnp = false')
    cfg=re.sub(r'(?m)^port = [0-9]+$',f'port = {port}',cfg,count=1)
    cfg=cfg.replace('weak_subjectivity_checkpoints = ""','weak_subjectivity_checkpoints = '+(CHECKPOINT if default else ''))
    path.write_text(cfg, encoding='utf-8')
    cache=root/'var/lib/corix/p2p/peer_certs'
    cache.mkdir(exist_ok=True,parents=True)
    pinned=cache/f'{addr}_{seed}.pem'
    if pinned.exists() and pinned.read_bytes()!=cert.read_bytes():raise ValueError('seed key changed')
    shutil.copyfile(cert,pinned)
    return peer_id,addr,str(seed)
def supervise(cmd,delay):
    if cmd[-1]=="relay" and stop.wait(25):return
    while not stop.is_set():
        p=subprocess.Popen(cmd,**platform_compat.popen_detached_kwargs())
        try:
            while p.poll() is None and not stop.wait(1):pass
        finally:
            platform_compat.terminate_process(p)
            p.wait()
        if p.returncode:print('node process retry',cmd[:3],p.returncode,flush=True)
        stop.wait(delay)
def start():
    import atexit
    atexit.register(stop.set)
    caps=platform_compat.capabilities(HERE)['features']
    if not caps['corium_shell_node']:
        print('Corium shell node unavailable on',platform_compat.SYSTEM,'— starting standalone mode',flush=True)
        return
    peer=prepare()
    shell=['bash',str(HERE/'corium.sh')]
    for cmd,delay in [(shell+['serve'],10),(shell+['consensus'],10),
                      ([sys.executable,str(HERE/'mesh.py'),'share'],10),
                      (shell+['sync',*peer],120),(shell+['relay'],180)]:
        Thread(target=supervise,args=(cmd,delay),daemon=True).start()
    def done(*args):
        stop.set()
        time.sleep(2)
        raise SystemExit
    for sig_name in ('SIGTERM', 'SIGINT'):
        sig=getattr(signal,sig_name,None)
        if sig is not None:
            with suppress(ValueError,OSError):signal.signal(sig,done)
