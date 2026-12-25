"""SaveAnna catalog snapshots. The chain binds both SHA-256 and the swarm."""
from pathlib import Path
import os,sys,subprocess,json,sqlite3,base64,hashlib,time,socket,re,contextlib
try:
    import libtorrent as lt
except ImportError:
    lt = None
import bt_policy
import governance
import privacy
from urllib.request import build_opener,ProxyHandler
HERE=Path(__file__).resolve().parent
home=Path(os.environ['ZC_DATA']).resolve()
chain=os.getenv('ZC_CHAIN','SaveAnna')
if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]*',chain):raise ValueError('chain')
root=home/'corium'
folder=root/'var/lib/corix/networks'/chain
gen=root/'etc/corix/networks'/chain/'genesis.json'
store=home/'swarm'/chain
store.mkdir(parents=True,exist_ok=True)
db=folder/'blockchain/chain.db'
def run(*args):
    subprocess.run(['bash',str(HERE/'corium.sh'),*args],check=True,timeout=180)
def encode(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def digest(b):return hashlib.sha256(b).hexdigest()
def ticket(b):
    info={b'name':(digest(b)+'.json').encode(),b'length':len(b),b'piece length':65536,
          b'pieces':b''.join(hashlib.sha1(b[i:i+65536]).digest() for i in range(0,len(b),65536))}
    return lt.torrent_info(lt.bencode({b'info':info}))
def atom(p,b):
    tmp=p.with_suffix('.tmp')
    tmp.write_bytes(b);tmp.replace(p)
def connect():
    return sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)
def publishers():
    """Return allowed catalog publisher public keys (multi-publisher ready)."""
    override=os.getenv('ZC_PUBLISHERS','').strip()
    if override:
        keys=[k.strip() for k in override.split(',') if k.strip()]
        if keys:return keys
    validators=json.loads(gen.read_bytes()).get('genesis_validators',[])
    return [v['public_key'].strip() for v in validators if v.get('public_key')]
def revoked_publishers():
    raw=os.getenv('ZC_REVOKED_PUBLISHERS','').strip()
    if not raw:return set()
    return {k.strip() for k in raw.split(',') if k.strip()}
def active_publishers():
    revoked=revoked_publishers()
    keys=[]
    seen=set()
    source_keys = list(publishers()) if os.getenv('ZC_PUBLISHERS','').strip() else (list(publishers()) + list(governance.active_publishers(home)))
    for k in source_keys:
        k=k.strip()
        if not k or k in revoked or digest(k.encode()) in revoked or k in seen:
            continue
        seen.add(k)
        keys.append(k)
    return keys
def publisher():
    return publishers()[0]
def history_limit():
    raw=os.getenv('ZC_HISTORY_SEEDS','5').strip()
    n=int(raw)
    if n<0:raise ValueError('ZC_HISTORY_SEEDS must be >= 0')
    return n
def history_file():
    return store/'history.json'
def load_history():
    p=history_file()
    if not p.exists():return []
    try:
        rows=json.loads(p.read_bytes())
        return rows if isinstance(rows,list) else []
    except (ValueError,OSError):
        return []
def save_history(items):
    atom(history_file(),encode(items))
def publish():
    with build_opener(ProxyHandler({})).open('http://127.0.0.1:'+os.getenv('ZC_PORT','8791')+'/api/catalog',timeout=30) as r:
        catalog=json.load(r)
    stats=catalog['stats']
    data=encode(dict(stats=stats,rows=catalog['rows']))
    if len(catalog['rows'])!=stats['total']:raise ValueError('catalog')
    info=dict(schema='zhicang.catalog.v1',chain=chain,time=stats['scrape_time'],records=stats['total'],critical=stats['critical'],size=len(data),sha256=digest(data),btih=str(ticket(data).info_hashes().v1))
    content=base64.b64encode(encode(info)).decode()
    with contextlib.closing(connect()) as c:
        if c.execute("select 1 from transactions where type='ziokt_content' and json_extract(data,'$.data_base64')=? and trim(public_key)=?",(content,publisher())).fetchone():return
    atom(store/(info['sha256']+'.json'),data)
    run('publish',encode(dict(content_type='application/json',text='Zhicang catalog '+info['sha256'],data_base64=content)).decode())
def recent(limit=None):
    """Return recent unique catalog commitments from active (non-revoked) publishers."""
    allowed=active_publishers()
    if not allowed:return []
    placeholders=','.join('?' for _ in allowed)
    results=[];seen=set()
    with contextlib.closing(connect()) as c:
        for tx,data,h,block,hashes in c.execute(f"""select t.hash,t.data,b.height,b.hash,b.transactions from transactions t join blocks b on b.height=t.block_height
             where t.type='ziokt_content' and trim(t.public_key) in ({placeholders}) order by b.height desc,t.timestamp desc""",allowed):
            if tx not in json.loads(hashes):continue
            try:
                info=json.loads(base64.b64decode(json.loads(data)['data_base64'],validate=True))
                if info['schema']=='zhicang.catalog.v1' and info['chain']==chain and re.fullmatch('[0-9a-f]{64}',info['sha256']) and re.fullmatch('[0-9a-f]{40}',info['btih']):
                    if info['btih'] in seen:continue
                    seen.add(info['btih'])
                    results.append(dict(info,tx=tx,height=h,block=block))
                    if limit and limit>0 and len(results)>=limit:
                        break
            except (ValueError,TypeError,KeyError):continue
    return results
def latest():
    rows=recent(limit=1)
    return rows[0] if rows else None
def share():
    port=int(os.getenv('ZC_BT_PORT','48856'))
    keep_history=history_limit()
    policy_file=bt_policy.policy_path(home)
    active_policy=bt_policy.load(policy_file)
    base_cfg=bt_policy.session_settings(active_policy,listen_interfaces=os.getenv('ZC_BT_BIND','0.0.0.0')+':'+str(port))
    cfg,route=privacy.apply_bt_privacy(base_cfg,data_dir=home,listen_port=port,auto_start_bridge=True)
    if route['blocked']:
        # Fail-closed anti-tracing protection: refuse clearnet BT bind when no Ziokt Multi-Hop/Tor/I2P/SOCKS5 proxy is available
        while route['blocked']:
            atom(store/'status.json',encode(dict(chain=chain,verified=False,seeding=False,peers=0,uploaded=0,received=0,dht=0,updated=int(time.time()),privacy_blocked=True,privacy_route=route,policy=bt_policy.public_summary(active_policy))))
            time.sleep(5)
            active_policy=bt_policy.load(policy_file)
            base_cfg=bt_policy.session_settings(active_policy,listen_interfaces=os.getenv('ZC_BT_BIND','0.0.0.0')+':'+str(port))
            cfg,route=privacy.apply_bt_privacy(base_cfg,data_dir=home,listen_port=port,auto_start_bridge=True)
    cfg.update(max_retry_port_bind=0,listen_system_port_fallback=False)
    ses=lt.session(cfg)
    cur=handle=None
    host=os.getenv('ZC_PEER','cp.2u.quest' if chain=='SaveAnna' else '')
    history=[]  # list of (btih, handle, verified) oldest->newest
    def _ensure_torrent(entry):
        nonlocal history
        existing=next((i for i,(b,_,_) in enumerate(history) if b==entry['btih']),None)
        path=store/(entry['sha256']+'.json')
        if existing is not None:
            _,h,v=history.pop(existing)
            history.append((entry['btih'],h,v))
            return h,v,path
        p=lt.parse_magnet_uri('magnet:?xt=urn:btih:'+entry['btih'])
        p.save_path=str(store)
        if path.exists() and digest(path.read_bytes())==entry['sha256']:
            p.ti=ticket(path.read_bytes())
        h=ses.add_torrent(p)
        if host and not os.getenv('ZC_FOUNDER'):
            h.connect_peer((socket.gethostbyname(host),int(os.getenv('ZC_SEED_BT','48856'))))
        history.append((entry['btih'],h,False))
        if keep_history>0:
            while len(history)>keep_history:
                _,old_h,_=history.pop(0)
                ses.remove_torrent(old_h)
        return h,False,path
    # Backfill recent historical catalogs from chain.db (and persisted history.json) on startup
    seeded_entries=list(reversed(recent(limit=keep_history if keep_history>0 else None)))
    if not seeded_entries:
        seeded_entries=load_history()
    for entry in seeded_entries:
        try:
            handle,verified,path=_ensure_torrent(entry)
            cur=entry
        except (ValueError,OSError,KeyError):
            continue
    if seeded_entries:
        save_history(seeded_entries)
    progress_done=0;progress_at=time.monotonic();reannounced=0
    while True:
        try:
            latest_policy=bt_policy.load(policy_file)
            if latest_policy!=active_policy:
                bt_policy.apply_session(ses,latest_policy)
                active_policy=latest_policy
        except (OSError,ValueError,TypeError):
            pass
        info=latest()
        if info and info!=cur:
            handle,verified,path=_ensure_torrent(info)
            cur=info
            save_history(list(reversed(recent(limit=keep_history if keep_history>0 else None))))
            retry=time.monotonic()+30
            progress_done=0;progress_at=time.monotonic()
        if handle:
            s=handle.status()
            now=time.monotonic()
            if s.total_done>progress_done or s.is_seeding:
                progress_done=s.total_done;progress_at=now
            elif active_policy['stall_retry_seconds']>0 and now-progress_at>=active_policy['stall_retry_seconds']:
                handle.force_reannounce()
                handle.force_dht_announce()
                progress_at=now;reannounced+=1
            if not s.is_seeding and host and not os.getenv('ZC_FOUNDER') and now>=retry:
                handle.connect_peer((socket.gethostbyname(host),int(os.getenv('ZC_SEED_BT','48856'))))
                retry=now+30
            if s.is_seeding and not verified:
                if path.is_symlink() or not path.is_file() or path.stat().st_size!=cur['size'] or digest(path.read_bytes())!=cur['sha256']:
                    handle.pause();raise ValueError('invalid catalog')
                verified=True
                if history:history[-1]=(history[-1][0],history[-1][1],True)
            history_seeding=sum(1 for _,h,_ in history if h.status().is_seeding)
            atom(store/'status.json',encode(dict(cur,verified=verified,seeding=s.is_seeding,peers=s.num_peers,uploaded=s.total_payload_upload,received=s.total_payload_download,dht=ses.status().dht_nodes,updated=int(time.time()),reannounced=reannounced,history_seeding=history_seeding,history_tracked=len(history),policy=bt_policy.public_summary(active_policy))))
        time.sleep(5)
if __name__=='__main__':
    {'publish':publish,'share':share,'latest':lambda:print(json.dumps(latest()))}[sys.argv[1]]()
