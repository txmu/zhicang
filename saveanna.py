"""Dedicated opt-in Save Anna metadata worker. Exposes only aggregate metrics."""
import os,json,time,signal,re,hashlib
from pathlib import Path
import libtorrent as lt
import bt_policy
import platform_compat
import privacy
root=Path(os.environ['STATE_DIRECTORY'])
plan=Path(os.environ['ZC_PLAN'])
budget=int(os.environ['ZC_BUDGET_BYTES'])
reserve=root/'reservation'
def allocate(n):
    platform_compat.preallocate_file(reserve, n)
targets={}
for link in plan.read_text(encoding='utf-8').splitlines():
    if not link.startswith('magnet:'):continue
    p=lt.parse_magnet_uri(link)
    if not re.fullmatch(r'annas_archive_meta__aacid__\w+\.jsonl\.seekable\.zst(?:\.torrent)?',p.name.replace('--','__')):raise ValueError('expected metadata')
    targets[str(p.info_hashes.v1)]=p
if not targets:raise ValueError('empty plan')
policy_file=bt_policy.policy_path(root)
active_policy=bt_policy.load(policy_file)
base_cfg=bt_policy.session_settings(active_policy,listen_interfaces='0.0.0.0:48851')
priv_cfg,route=privacy.apply_bt_privacy(base_cfg,data_dir=root,listen_port=48851,auto_start_bridge=True)
stopping=False
def stop(*args):
    global stopping
    stopping=True
signal.signal(signal.SIGTERM,stop)
while route['blocked'] and not stopping:
    report=dict(updated=int(time.time()),budget=budget,reserved=0,jobs=[],dht=0,reannounced=0,privacy_blocked=True,privacy_route=route,policy=bt_policy.public_summary(active_policy))
    tmp=root/'report.tmp';tmp.write_text(json.dumps(report),encoding='utf-8');tmp.replace(root/'report.json')
    time.sleep(5)
    active_policy=bt_policy.load(policy_file)
    priv_cfg,route=privacy.apply_bt_privacy(bt_policy.session_settings(active_policy,listen_interfaces='0.0.0.0:48851'),data_dir=root,listen_port=48851,auto_start_bridge=True)
if stopping:
    raise SystemExit(0)
session=lt.session(priv_cfg)
handles={}
use_queue=active_policy['active_downloads']>0 or active_policy['active_seeds']>0
for h,p in targets.items():
    p.save_path=str(root/h)
    p.flags &= ~lt.torrent_flags.paused
    if use_queue:
        p.flags |= lt.torrent_flags.auto_managed
    else:
        p.flags &= ~lt.torrent_flags.auto_managed
    p.flags |= lt.torrent_flags.upload_mode
    p.storage_mode=lt.storage_mode_t.storage_mode_allocate
    handles[h]=session.add_torrent(p)
admitted={};progress={};reannounced=0
while not stopping:
    try:
        latest_policy=bt_policy.load(policy_file)
        if latest_policy!=active_policy:
            bt_policy.apply_session(session,latest_policy)
            q_on=latest_policy['active_downloads']>0 or latest_policy['active_seeds']>0
            for t in handles.values():
                if q_on:
                    t.set_flags(lt.torrent_flags.auto_managed)
                else:
                    t.unset_flags(lt.torrent_flags.auto_managed)
            active_policy=latest_policy
    except (OSError,ValueError,TypeError):
        pass
    now=time.monotonic()
    jobs=[]
    for h,t in handles.items():
        s=t.status();state=str(s.state)
        if s.has_metadata and h not in admitted:
            info=t.torrent_file();fs=info.files()
            safe=all(fs.file_path(i).endswith(('.jsonl.seekable.zst','.jsonl.seekable.zst.idx','.jsonl.seekable.zst.seektable')) and not fs.symlink(i) for i in range(fs.num_files()))
            (root/(h+'.names')).write_text(json.dumps([fs.file_path(i) for i in range(fs.num_files())]),encoding='utf-8')
            if safe and sum(admitted.values())+info.total_size()<=budget:
                admitted[h]=info.total_size()
                allocate(min(reserve.stat().st_size if reserve.exists() else budget,budget-sum(admitted.values())))
                t.unset_flags(lt.torrent_flags.upload_mode)
            else:
                t.pause();state='held'
        if s.errc.value():state='error'
        prev_done,prev_at=progress.get(h,(s.total_done,now))
        if s.total_done>prev_done or s.is_seeding or state in ('held','error'):
            progress[h]=(s.total_done,now)
        elif active_policy['stall_retry_seconds']>0 and now-prev_at>=active_policy['stall_retry_seconds']:
            t.force_reannounce()
            t.force_dht_announce()
            progress[h]=(s.total_done,now)
            reannounced+=1
        jobs.append(dict(status=state,metadata=s.has_metadata,size=admitted.get(h,0),done=s.total_done,uploaded=s.total_payload_upload,peers=s.num_peers,seeding=s.is_seeding))
    if not reserve.exists():allocate(budget-sum(admitted.values()))
    report=dict(updated=int(time.time()),budget=budget,reserved=platform_compat.allocated_bytes(reserve),jobs=jobs,dht=session.status().dht_nodes,reannounced=reannounced,policy=bt_policy.public_summary(active_policy))
    tmp=root/'report.tmp';tmp.write_text(json.dumps(report),encoding='utf-8');tmp.replace(root/'report.json')
    time.sleep(5)
session.pause()
