"""Native Community governance projection for independent quorum witnesses.
The common state contains signed policies and immutable encrypted governance
records only, never per-node cursors, unrelated application records or keys.
A witness independently validates the native event signatures with its own
Community keyring before signing. Finality does not grant execution rights.
"""
import json, os, sqlite3, stat
from pathlib import Path
from contextlib import contextmanager, closing
from .governance_finality import canon, snapshot
from .community import Community, content_id, policy_document, MAX_EVENTS
from .protocol import identifier, strict_json


def private_file(path, limit):
    path=Path(path).absolute()
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('symlink private path')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_nlink!=1 or s.st_mode&0o077 or s.st_size>limit:raise ValueError('private owner-controlled file required')
        value=f.read(limit+1)
        if len(value)>limit:raise ValueError('private file too large')
        return value

def decode_blob(obj):
    if not isinstance(obj,dict) or set(obj)!={'bytes'} or not isinstance(obj['bytes'],str):raise ValueError('canonical bytes required')
    raw=bytes.fromhex(obj['bytes'])
    if raw.hex()!=obj['bytes']:raise ValueError('noncanonical bytes')
    return raw

def structural_verify(tables, trust):
    if set(trust) not in ({'owner','community_id'},{'owner','community_id','pq_owner'}):raise ValueError('exact Community trust root required')
    identifier(trust['community_id'],'community_id')
    if set(tables)!={'policies','records'}:raise ValueError('exact native governance projection required')
    if tables['policies']['columns']!=['id','epoch','document'] or tables['records']['columns']!=['id','sealed']:raise ValueError('native governance column schema differs')
    policies={};epochs=set();keys={}
    for pid,epoch,raw in tables['policies']['rows']:
        envelope_bytes=decode_blob(raw)
        envelope=strict_json(envelope_bytes);value=policy_document(envelope,trust['owner'])
        if content_id(envelope_bytes)!=pid or pid in policies or type(epoch) is not int or value['epoch']!=epoch or epoch in epochs or value['community_id']!=trust['community_id']:raise ValueError('invalid native Community policy row')
        if value.get('pq_members',{}).get(trust['owner'])!=trust.get('pq_owner'):raise ValueError('native PQ owner root differs from pinned trust')
        epochs.add(epoch);policies[pid]=value;keys[epoch]=pid
    if not policies:raise ValueError('missing native Community policy')
    # Native policy permits increasing epochs with gaps; subsequent certified
    # checkpoints preserve every actually observed signed policy row.
    # Initial epoch may be explicitly pinned by the committee; never invent a legacy history.
    records={}
    for eid,raw in tables['records']['rows']:
        blob=decode_blob(raw)
        if eid in records or content_id(blob)!=eid:raise ValueError('invalid encrypted event row')
        records[eid]=blob
    return policies,policies[keys[max(epochs)]],records

@contextmanager
def open_replica(trust,config):
    if set(config)!={'kind','root','key_file'} or config['kind']!='community':raise ValueError('exact local Community replica configuration required')
    root=Path(config['root']).absolute()
    db=root/'community.sqlite'
    if any(p.is_symlink() for p in (db,*db.parents)):raise ValueError('symlink Community replica')
    key=private_file(config['key_file'],32)
    if len(key)!=32:raise ValueError('32-byte local Community key required')
    with closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)) as conn:
        row=conn.execute('SELECT document FROM policies ORDER BY epoch DESC LIMIT 1').fetchone()
    if not row:raise ValueError('native replica missing policy')
    envelope=strict_json(row[0]);policy=policy_document(envelope,trust['owner'])
    if policy['community_id']!=trust['community_id']:raise ValueError('wrong native Community replica')
    with Community(root,envelope,trust['owner'],key,readonly=True) as community:
        community.db.execute('BEGIN')
        try:
            community._current()
            yield community
        finally:community.db.rollback()

def verify_native_state(tables, trust, community):
    policies,current,records=structural_verify(tables,trust)
    if community.community_id!=trust['community_id'] or community.owner!=trust['owner']:raise ValueError('wrong local native verification context')
    # Revalidate every ciphertext, policy, original signature and causal edge.
    # Use the certified policy at the checkpoint rather than current membership.
    old=community.policy
    try:
        community.policy=current
        events={eid:community._validate_event(blob,policies,historical=True) for eid,blob in records.items()}
        if any(e['domain']!='governance' or e['id']!=eid for eid,e in events.items()):raise ValueError('non-governance record in projection')
        if len(events)>current.get('limits',{}).get('events',MAX_EVENTS):raise ValueError('native event limit exceeded')
        community._check_graph(events,policies)
        return current,events
    finally:community.policy=old

def capture_community(trust,config):
    with open_replica(trust,config) as community:
        native=snapshot(community.db)
        # Validate the local DAG in full before isolating governance state.
        events=community._events();community._check_graph(events)
        native={'policies':native['policies'],'records':native['records']}
        native['records']['rows']=[r for r in native['records']['rows'] if events[r[0]]['domain']=='governance']
        verify_native_state(native,trust,community)
        return native

def certified_tally(ledger,source,anchor,proposal,config):
    """Recompute the native result from the certified state, not a live database."""
    from .community import tally_governance_events
    if not isinstance(anchor,dict) or set(anchor)!={'height','hash'}:raise ValueError('external checkpoint anchor required')
    if source not in ledger.p.get('native_communities',{}):raise ValueError('native Community policy required')
    finalized=ledger.read(anchor)
    if finalized['anchor']!=anchor:raise ValueError('explicit current certified head required')
    trust=ledger.p['native_communities'][source]
    with open_replica(trust,config) as community:
        policy,events=verify_native_state(finalized['state'][source],trust,community)
    result=tally_governance_events(proposal,events.values(),policy)
    result.update(consensus_finality_verified=True,checkpoint=finalized['anchor'],execution_authorized=False)
    return result
