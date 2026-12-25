"""Corium singleton property bridge; explicit weighted finality, persistent pins.

Quorum honesty, identical public genesis files, and durable finality journals are
protocol assumptions. This module is not an arbitrary-chain consensus light client.
"""
import hashlib, json, os, re, sqlite3, stat
from pathlib import Path
from contextlib import contextmanager
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
import dna_protocol as DNA
require, integer, encoded = (DNA.require, DNA.integer, DNA.encoded)
ZERO = '0' * 64
MAX_TTL = 86400
TYPES = {'bridge_client_create', 'bridge_client_admin', 'bridge_client_rotate', 'bridge_misbehaviour', 'bridge_lock', 'bridge_receive', 'bridge_cancel', 'bridge_unlock', 'bridge_transfer', 'bridge_burn', 'bridge_tick'}
TYPES.add('bridge_seal')
TITLE_TYPES = {'bridge_title_register', 'bridge_title_move', 'bridge_title_claim',
               'bridge_note_issue', 'bridge_note_redeem', 'bridge_vault_prepare',
               'bridge_vault_execute', 'bridge_vault_cancel'}
EDITION_FIELDS = ('edition_id TEXT PRIMARY KEY,token_id TEXT,kind TEXT,serial TEXT,'
                  'contents_digest TEXT,issuer TEXT,transaction_hash TEXT,height INTEGER')

def exact(v, fields):
    require(type(v) is dict and set(v) == set(fields.split()), 'bridge exact fields')

def digest(v):
    require(type(v) is str and re.fullmatch('[a-f0-9]{64}', v), 'bridge digest')
    return v

def network_name(v):
    require(type(v) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', v), 'bridge network')
    return v

def hashed(domain, v):
    return hashlib.sha256(('Corium/Bridge/' + domain + '/v1\x00').encode() + encoded(v)).hexdigest()

def chain_id(network, genesis):
    return hashed('chain', {'network': network_name(network), 'genesis': digest(genesis)})

def exists(db, t):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone())

def context(db, network):
    network_name(network)
    require(db.execute('SELECT hash FROM blocks WHERE height=0').fetchone(), 'bridge genesis unavailable')
    filename = db.execute('PRAGMA database_list').fetchone()[2]
    if not filename and exists(db, '_bridge_validation_context'):
        v = db.execute('SELECT commitment FROM _bridge_validation_context WHERE network=?', (network,)).fetchone()
        require(v, 'bridge validation context')
        return (chain_id(network, v[0]), v[0])
    root = None
    if filename:
        p = Path(filename).absolute()
        if len(p.parents) >= 7:
            candidate = p.parents[6]
            if p == candidate / 'var/lib/corix/networks' / network / 'blockchain/chain.db':
                root = candidate
    root = root or os.environ.get('CORIUM_ROOT')
    require(root, 'bridge public genesis required')
    p = Path(root) / 'etc/corix/networks' / network / 'genesis.json'
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and (not before.st_mode & 18) and (before.st_size <= 64 * 1024 * 1024), 'bridge owned public genesis')
        h = hashlib.sha256()
        total = 0
        while True:
            raw = os.read(fd, 1024 * 1024)
            if not raw:
                break
            total += len(raw)
            require(total <= 64 * 1024 * 1024, 'bridge genesis budget')
            h.update(raw)
        after = os.fstat(fd)
        require(total == before.st_size and (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'bridge genesis changed')
    finally:
        os.close(fd)
    g = h.hexdigest()
    return (chain_id(network, g), g)
DEFINITIONS = {'bridge_clients': 'chain_id TEXT PRIMARY KEY,network TEXT NOT NULL,genesis TEXT NOT NULL,epoch INTEGER NOT NULL,validators TEXT NOT NULL,trust_until INTEGER NOT NULL,paused INTEGER NOT NULL,nonce INTEGER NOT NULL,height INTEGER NOT NULL,block_hash TEXT NOT NULL,state_root TEXT NOT NULL', 'bridge_epochs': 'chain_id TEXT,epoch INTEGER,validators TEXT NOT NULL,PRIMARY KEY(chain_id,epoch)', 'bridge_checkpoints': 'chain_id TEXT,checkpoint_id TEXT,height INTEGER,block_hash TEXT,state_root TEXT,PRIMARY KEY(chain_id,checkpoint_id)', 'bridge_assets': 'asset_id TEXT PRIMARY KEY,descriptor TEXT NOT NULL', 'bridge_locks': 'export_id TEXT PRIMARY KEY,asset_id TEXT NOT NULL,asset_kind TEXT NOT NULL,native_id TEXT NOT NULL,destination TEXT NOT NULL,owner TEXT NOT NULL,nonce INTEGER NOT NULL,status TEXT NOT NULL,event_id TEXT NOT NULL', 'bridge_wrapped': 'mapping_id TEXT PRIMARY KEY,asset_id TEXT NOT NULL,export_id TEXT UNIQUE NOT NULL,origin TEXT NOT NULL,owner TEXT NOT NULL,nonce INTEGER NOT NULL,status TEXT NOT NULL,descriptor TEXT NOT NULL', 'bridge_receipts': 'source_chain TEXT,event_id TEXT,local_tx TEXT NOT NULL,PRIMARY KEY(source_chain,event_id)', 'bridge_outbox': 'event_id TEXT PRIMARY KEY,event TEXT NOT NULL,height INTEGER NOT NULL'}

def tables(db):
    for t, fields in DEFINITIONS.items():
        db.execute('CREATE TABLE IF NOT EXISTS ' + t + ' (' + fields + ')')
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS bridge_one_origin_lock ON bridge_locks(asset_id) WHERE status='locked'")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS bridge_one_origin_seal ON bridge_locks(asset_id) WHERE status='sealed'")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS bridge_one_live_mapping ON bridge_wrapped(asset_id) WHERE status='live'")
    db.execute('CREATE INDEX IF NOT EXISTS bridge_native_lock ON bridge_locks(asset_kind,native_id,status)')

def public_key(pem):
    require(type(pem) is str and len(pem) <= 512 and (not pem.endswith('\n')), 'bridge canonical PEM')
    k = serialization.load_pem_public_key(pem.encode())
    require(isinstance(k, ec.EllipticCurvePublicKey) and isinstance(k.curve, ec.SECP256K1), 'bridge secp256k1')
    require(k.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode().rstrip('\n') == pem, 'bridge public key encoding')
    return k

def validators(v):
    require(type(v) is list and 1 <= len(v) <= 32, 'bridge validator budget')
    ids = []
    for x in v:
        exact(x, 'id public_key weight')
        public_key(x['public_key'])
        require(digest(x['id']) == hashlib.sha256(x['public_key'].encode()).hexdigest(), 'bridge validator identity')
        integer(x['weight'], 1, 2 ** 53 - 1)
        ids.append(x['id'])
    require(ids == sorted(set(ids)) and sum((x['weight'] for x in v)) < 2 ** 53, 'bridge unique ordered validators')
    return v

def native_validators(db):
    rows = db.execute("SELECT public_key,stake FROM validators WHERE status='active' AND stake>0").fetchall()
    return validators(sorted([{'id': hashlib.sha256(p.rstrip('\n').encode()).hexdigest(), 'public_key': p.rstrip('\n'), 'weight': w} for p, w in rows], key=lambda x: x['id']))

def signing_bytes(domain, b):
    return ('Corium/Bridge/' + domain + '/v1\x00').encode() + encoded(b)

def signature(key, domain, b):
    return {'id': hashlib.sha256(DNA.public_key(key).encode()).hexdigest(), 'signature': key.sign(signing_bytes(domain, b), ec.ECDSA(hashes.SHA256())).hex()}

def quorum(v, votes, domain, b):
    validators(v)
    require(type(votes) is list and 1 <= len(votes) <= len(v), 'bridge signature budget')
    by = {x['id']: x for x in v}
    seen = set()
    weight = 0
    for vote in votes:
        exact(vote, 'id signature')
        who = digest(vote['id'])
        require(who in by and who not in seen, 'bridge unknown or repeated signer')
        sig = vote['signature']
        require(type(sig) is str and re.fullmatch('[a-f0-9]{16,144}', sig) and (len(sig) % 2 == 0), 'bridge DER signature')
        try:
            public_key(by[who]['public_key']).verify(bytes.fromhex(sig), signing_bytes(domain, b), ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError) as e:
            raise ValueError('bridge invalid signature') from e
        seen.add(who)
        weight += by[who]['weight']
    require(3 * weight > 2 * sum((x['weight'] for x in v)), 'bridge strictly over two thirds weight required')

def parent_time(db, h):
    row = db.execute('SELECT timestamp FROM blocks WHERE height<? ORDER BY height DESC LIMIT 1', (h,)).fetchone()
    require(row, 'bridge parent unavailable')
    return integer(row[0])

def client(db, remote, now, active=True):
    row = db.execute('SELECT network,genesis,epoch,validators,trust_until,paused,nonce,height,block_hash,state_root FROM bridge_clients WHERE chain_id=?', (digest(remote),)).fetchone()
    require(row, 'bridge untrusted chain')
    c = dict(zip(('network', 'genesis', 'epoch', 'validators', 'trust_until', 'paused', 'nonce', 'height', 'block_hash', 'state_root'), row))
    c['validators'] = DNA.loads(c['validators'])
    if active:
        require(not c['paused'] and now < c['trust_until'], 'bridge client paused or expired')
    return c

def checkpoint_body(cp):
    exact(cp, 'body signatures')
    b = cp['body']
    exact(b, 'schema chain_id network genesis epoch validator_set height block_hash state_root timestamp expires_at anchor_height anchor_hash')
    require(b['schema'] == 'corium.bridge-checkpoint.v1' and b['chain_id'] == chain_id(b['network'], b['genesis']), 'bridge checkpoint scope')
    for k in ('validator_set', 'block_hash', 'state_root', 'anchor_hash'):
        digest(b[k])
    integer(b['epoch'], 0, 2 ** 31 - 1)
    integer(b['height'], 0, 2 ** 53 - 1)
    integer(b['anchor_height'], 0, b['height'])
    integer(b['timestamp'])
    integer(b['expires_at'])
    require(0 < b['expires_at'] - b['timestamp'] <= MAX_TTL, 'bridge certificate lifetime')
    return b

def check_checkpoint(cp, c, remote, now, check_time=True):
    b = checkpoint_body(cp)
    require((b['chain_id'], b['network'], b['genesis'], b['epoch'], b['validator_set']) == (remote, c['network'], c['genesis'], c['epoch'], hashed('validators', c['validators'])), 'bridge checkpoint identity or epoch')
    if check_time:
        require(b['timestamp'] <= now + 120 and now < b['expires_at'], 'bridge stale or future checkpoint')
    quorum(c['validators'], cp['signatures'], 'checkpoint', b)
    return b

def accept_checkpoint(db, cp, remote, now):
    c = client(db, remote, now)
    b = check_checkpoint(cp, c, remote, now)
    cid = hashed('checkpoint', b)
    require(b['height'] >= c['height'], 'bridge checkpoint rollback')
    if b['height'] == c['height']:
        require((b['block_hash'], b['state_root']) == (c['block_hash'], c['state_root']) and db.execute('SELECT 1 FROM bridge_checkpoints WHERE chain_id=? AND checkpoint_id=?', (remote, cid)).fetchone(), 'bridge conflicting or unknown same-height checkpoint')
    else:
        require((b['anchor_height'], b['anchor_hash']) == (c['height'], c['block_hash']), 'bridge checkpoint must extend accepted anchor')
    db.execute('INSERT OR IGNORE INTO bridge_checkpoints VALUES (?,?,?,?,?)', (remote, cid, b['height'], b['block_hash'], b['state_root']))
    db.execute('UPDATE bridge_clients SET height=?,block_hash=?,state_root=? WHERE chain_id=?', (b['height'], b['block_hash'], b['state_root'], remote))
    return b

def descriptor(d):
    exact(d, 'schema origin origin_network origin_genesis kind native_id issuer metadata_digest parent_token edition_kind serial')
    require(d['schema'] == 'corium.bridge-asset.v1' and d['origin'] == chain_id(d['origin_network'], d['origin_genesis']) and (d['kind'] in {'zkn', 'zkc'}), 'bridge origin or kind')
    for k in ('native_id', 'issuer', 'parent_token'):
        digest(d[k])
    require(type(d['metadata_digest']) is str and re.fullmatch('sha256:[a-f0-9]{64}', d['metadata_digest']) and (type(d['serial']) is str) and re.fullmatch('0|[1-9][0-9]{0,127}', d['serial']), 'bridge metadata or serial')
    if d['kind'] == 'zkn':
        require(d['edition_kind'] == 'single' and d['serial'] == '0' and (d['parent_token'] == ZERO), 'bridge singleton ZKN')
    else:
        require(d['edition_kind'] in {'repeat', 'unique'} and (d['serial'] == '0') == (d['edition_kind'] == 'repeat'), 'bridge ZKC edition')
    return d

def asset_id(d):
    descriptor(d)
    return hashed('asset', {k: d[k] for k in ('origin', 'kind', 'native_id')})

def edition_id(payload):
    fields = {k: payload[k] for k in ('network_id', 'token_id', 'kind', 'serial')}
    raw = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    return hashlib.sha256(b'Ziokt/ZKC/edition/v1\n' + raw).hexdigest()

def register_descriptor(db, d):
    aid = asset_id(d)
    raw = encoded(d).decode()
    old = db.execute('SELECT descriptor FROM bridge_assets WHERE asset_id=?', (aid,)).fetchone()
    require(not old or old[0] == raw, 'bridge issuer or asset identity changed')
    db.execute('INSERT OR IGNORE INTO bridge_assets VALUES (?,?)', (aid, raw))
    return aid

def native_right(db, network, kind, native):
    local, g = context(db, network)
    digest(native)
    require(kind in {'zkn', 'zkc'}, 'bridge transparent native right required')
    d = {'schema': 'corium.bridge-asset.v1', 'origin': local, 'origin_network': network, 'origin_genesis': g, 'kind': kind, 'native_id': native, 'parent_token': ZERO, 'edition_kind': 'single', 'serial': '0'}
    if kind == 'zkn':
        row = db.execute('SELECT owner,nonce,manifest FROM zkn_tokens WHERE token_id=?', (native,)).fetchone() if exists(db, 'zkn_tokens') else None
        require(row, 'bridge native ZKN absent')
        manifest = DNA.loads(row[2])['manifest']
        d.update(issuer=manifest['packer'], metadata_digest='sha256:' + hashlib.sha256(encoded(manifest)).hexdigest())
    else:
        edition = db.execute('SELECT token_id,kind,serial,contents_digest,issuer FROM zkc_editions WHERE edition_id=?', (native,)).fetchone() if exists(db, 'zkc_editions') else None
        require(edition, 'bridge native ZKC absent')
        row = db.execute('SELECT owner,nonce FROM zkc_owners WHERE edition_id=?', (native,)).fetchone() if exists(db, 'zkc_owners') else None
        row = row or (edition[4], 0)
        d.update(parent_token=edition[0], edition_kind=edition[1], serial=edition[2], metadata_digest=edition[3], issuer=edition[4])
    descriptor(d)
    return (row[0], row[1], d)

def shield_exit_owner(source, destination, recipient, native):
    return hashed('shield-migration-owner', [digest(source),digest(destination),digest(recipient),digest(native)])

def shield_exit(db, p, local, owner, height):
    exit_id = digest(p['migration_exit'])
    require(p['asset_kind']=='zkn' and owner==shield_exit_owner(local,p['destination'],p['recipient'],p['native_id']),
            'exact terminal shield exit ownership required')
    row=db.execute('SELECT t.data FROM transactions t JOIN blocks b ON b.height=t.block_height '
                   'WHERE t.hash=? AND t.type=? AND b.height<? '
                   'AND EXISTS (SELECT 1 FROM json_each(b.transactions) WHERE value=t.hash)',
                   (exit_id,'zkn_shield_withdraw',height)).fetchone()
    require(row is not None, 'canonical prior shield withdrawal required')
    data=DNA.loads(row[0])
    require(data['token_id']==p['native_id'] and data['recipient']==owner, 'shield exit asset or recipient differs')

def native_owner(db, kind, native, owner, nonce):
    digest(owner)
    integer(nonce, 1, 2 ** 53 - 1)
    if kind == 'zkn':
        db.execute('UPDATE zkn_tokens SET owner=?,nonce=? WHERE token_id=?', (owner, nonce, native))
    else:
        db.execute('CREATE TABLE IF NOT EXISTS zkc_owners(edition_id TEXT PRIMARY KEY,owner TEXT NOT NULL,nonce INTEGER NOT NULL)')
        db.execute('INSERT OR REPLACE INTO zkc_owners VALUES (?,?,?)', (native, owner, nonce))

def availability(db, kind, native):
    row = db.execute("SELECT export_id,destination FROM bridge_locks WHERE asset_kind=? AND native_id=? AND status IN ('locked','sealed')", (kind, native)).fetchone() if exists(db, 'bridge_locks') else None
    return {'bridge_locked': bool(row), 'bridge_export_id': row[0] if row else None, 'bridge_destination': row[1] if row else None}

def native_guard(db, kind, p):
    if kind in {'zkn_transfer', 'zkn_private_transfer', 'zkn_shield_deposit', 'zkc_issue'}:
        ak, n = ('zkn', p.get('token_id'))
    elif kind == 'zkc_transfer':
        ak, n = ('zkc', p.get('edition_id'))
    else:
        return
    require(not availability(db, ak, n)['bridge_locked'], 'bridge native asset is locked')

def event_body(e):
    exact(e, 'schema type source destination export_id asset_id descriptor recipient')
    require(e['schema'] == 'corium.bridge-event.v1' and e['type'] in {'lock', 'seal', 'burn', 'cancel'}, 'bridge event type')
    for k in ('source', 'destination', 'export_id', 'asset_id', 'recipient'):
        digest(e[k])
    origin = e['source'] if e['type'] in {'lock', 'seal'} else e['destination']
    require(e['source'] != e['destination'] and asset_id(e['descriptor']) == e['asset_id'] and e['descriptor']['origin'] == origin, 'bridge event identity')
    return e

def leaf(e):
    return hashed('event', event_body(e))

def tree(ids):
    if not ids:
        return hashed('empty', [])
    while len(ids) > 1:
        ids = [hashed('node', [ids[i], ids[i + 1] if i + 1 < len(ids) else ids[i]]) for i in range(0, len(ids), 2)]
    return ids[0]

def commitment_rows(db):
    rows = db.execute('SELECT event_id,event FROM bridge_outbox').fetchall() if exists(db, 'bridge_outbox') else []
    for eid, raw in rows:
        require(eid == leaf(DNA.loads(raw)), 'bridge outbox changed')
    if exists(db, 'bridge_title_heads'):
        for state_id, raw in db.execute('SELECT state_id,state FROM bridge_title_heads'):
            require(state_id == hashed('title/state', DNA.loads(raw)), 'settlement title state changed')
            rows.append((state_id, raw))
    if exists(db, 'bridge_vault_proposals'):
        for (raw,) in db.execute('SELECT record FROM bridge_vault_proposals'):
            rows.append((hashed('vault/proposal-record', DNA.loads(raw)), raw))
    return sorted(rows)

def event_root(db):
    return tree([item[0] for item in commitment_rows(db)])

def emit(db, e, h):
    eid = leaf(e)
    db.execute('INSERT INTO bridge_outbox VALUES (?,?,?)', (eid, encoded(e).decode(), h))
    return eid

def proof_path(db, eid):
    rows = commitment_rows(db)
    ids = [r[0] for r in rows]
    require(eid in ids, 'bridge event absent')
    pos = ids.index(eid)
    e = DNA.loads(rows[pos][1])
    path = []
    while len(ids) > 1:
        sib = pos - 1 if pos % 2 else min(pos + 1, len(ids) - 1)
        path.append({'hash': ids[sib], 'left': bool(pos % 2)})
        ids = [hashed('node', [ids[i], ids[i + 1] if i + 1 < len(ids) else ids[i]]) for i in range(0, len(ids), 2)]
        pos //= 2
    return (e, path)

def path_root(leaf_id, path):
    value = digest(leaf_id)
    require(type(path) is list and len(path) <= 53, 'bridge path budget')
    for step in path:
        exact(step, 'hash left')
        digest(step['hash'])
        require(type(step['left']) is bool, 'bridge path position')
        value = hashed('node', [step['hash'], value] if step['left'] else [value, step['hash']])
    return value

def receive_proof(db, p, local, now):
    exact(p, 'checkpoint event path')
    e = event_body(p['event'])
    require(e['destination'] == local, 'bridge wrong destination')
    b = accept_checkpoint(db, p['checkpoint'], e['source'], now)
    eid = leaf(e)
    require(path_root(eid, p['path']) == b['state_root'], 'bridge event not certified')
    require(not db.execute('SELECT 1 FROM bridge_receipts WHERE source_chain=? AND event_id=?', (e['source'], eid)).fetchone(), 'bridge message consumed')
    return (e, eid)

def scoped(db, network, p):
    local, _ = context(db, network)
    require(p.get('network_id') == network and p.get('chain_id') == local, 'bridge local scope')
    return local

def admin_authorize(db, network, kind, p, h):
    scoped(db, network, p)
    quorum(native_validators(db), p['approvals'], 'admin/' + kind, {k: v for k, v in p.items() if k != 'approvals'})

def rotation_body(r):
    exact(r, 'body old_signatures new_signatures old_validators')
    b = r['body']
    exact(b, 'schema chain_id network genesis epoch next_epoch previous_set validators anchor_height anchor_hash height block_hash state_root timestamp expires_at')
    require(b['schema'] == 'corium.bridge-rotation.v1' and b['chain_id'] == chain_id(b['network'], b['genesis']), 'bridge rotation scope')
    integer(b['epoch'], 0, 2 ** 31 - 2)
    integer(b['next_epoch'], 1, 2 ** 31 - 1)
    require(b['next_epoch'] == b['epoch'] + 1, 'bridge consecutive epoch')
    validators(r['old_validators'])
    validators(b['validators'])
    require(b['previous_set'] == hashed('validators', r['old_validators']), 'bridge previous validator set')
    integer(b['anchor_height'])
    integer(b['height'], b['anchor_height'] + 1, 2 ** 53 - 1)
    for k in ('anchor_hash', 'block_hash', 'state_root'):
        digest(b[k])
    integer(b['timestamp'])
    integer(b['expires_at'])
    require(0 < b['expires_at'] - b['timestamp'] <= MAX_TTL, 'bridge rotation lifetime')
    return b

def transition(db, network, kind, p, sender, tx, h):
    require(kind in TYPES and len(encoded(p)) <= 60000, 'bridge transaction type or budget')
    integer(h, 1, 2 ** 53 - 1)
    digest(sender)
    digest(tx)
    tables(db)
    local = scoped(db, network, p)
    now = parent_time(db, h)
    if kind == 'bridge_tick':
        exact(p, 'network_id chain_id')
        return
    if kind == 'bridge_client_create':
        exact(p, 'network_id chain_id remote_network remote_genesis validators trust_until anchor_height anchor_hash approvals')
        admin_authorize(db, network, kind, p, h)
        remote = chain_id(p['remote_network'], p['remote_genesis'])
        require(remote != local and (not db.execute('SELECT 1 FROM bridge_clients WHERE chain_id=?', (remote,)).fetchone()), 'bridge client exists or is local')
        v = validators(p['validators'])
        integer(p['trust_until'], now + 1, now + 30 * 86400)
        integer(p['anchor_height'], 0, 2 ** 53 - 1)
        digest(p['anchor_hash'])
        db.execute('INSERT INTO bridge_clients VALUES (?,?,?,?,?,?,0,0,?,?,?)', (remote, p['remote_network'], p['remote_genesis'], 0, encoded(v).decode(), p['trust_until'], p['anchor_height'], p['anchor_hash'], ZERO))
        db.execute('INSERT INTO bridge_epochs VALUES (?,0,?)', (remote, encoded(v).decode()))
        return
    if kind == 'bridge_client_admin':
        exact(p, 'network_id chain_id remote nonce paused trust_until approvals')
        admin_authorize(db, network, kind, p, h)
        c = client(db, p['remote'], now, False)
        integer(p['nonce'], 1, 2 ** 53 - 1)
        require(p['nonce'] == c['nonce'] + 1 and type(p['paused']) is bool, 'bridge admin nonce or flag')
        integer(p['trust_until'], now + 1, now + 30 * 86400)
        require(c['paused'] != 2 or p['paused'], 'bridge equivocation freeze requires protocol recovery')
        db.execute('UPDATE bridge_clients SET nonce=?,paused=?,trust_until=? WHERE chain_id=?', (p['nonce'], 2 if c['paused'] == 2 else int(p['paused']), p['trust_until'], p['remote']))
        return
    if kind == 'bridge_client_rotate':
        exact(p, 'network_id chain_id rotation')
        r = p['rotation']
        b = rotation_body(r)
        c = client(db, b['chain_id'], now)
        require(b['epoch'] == c['epoch'] and r['old_validators'] == c['validators'] and ((b['anchor_height'], b['anchor_hash']) == (c['height'], c['block_hash'])), 'bridge rotation anchor or epoch')
        require(b['timestamp'] <= now + 120 and now < b['expires_at'], 'bridge rotation expired')
        quorum(c['validators'], r['old_signatures'], 'rotation', b)
        quorum(b['validators'], r['new_signatures'], 'rotation', b)
        db.execute('UPDATE bridge_clients SET epoch=?,validators=?,height=?,block_hash=?,state_root=? WHERE chain_id=?', (b['next_epoch'], encoded(b['validators']).decode(), b['height'], b['block_hash'], b['state_root'], b['chain_id']))
        db.execute('INSERT INTO bridge_epochs VALUES (?,?,?)', (b['chain_id'], b['next_epoch'], encoded(b['validators']).decode()))
        return
    if kind == 'bridge_misbehaviour':
        exact(p, 'network_id chain_id remote first second')
        c = client(db, p['remote'], now, False)
        epoch = checkpoint_body(p['first'])['epoch']
        old = db.execute('SELECT validators FROM bridge_epochs WHERE chain_id=? AND epoch=?', (p['remote'], epoch)).fetchone()
        require(old, 'bridge unknown evidence epoch')
        c = dict(c, epoch=epoch, validators=DNA.loads(old[0]))
        a = check_checkpoint(p['first'], c, p['remote'], now, False)
        b = check_checkpoint(p['second'], c, p['remote'], now, False)
        require(a['height'] == b['height'] and (a['block_hash'], a['state_root']) != (b['block_hash'], b['state_root']), 'bridge conflicting evidence required')
        db.execute('UPDATE bridge_clients SET paused=2 WHERE chain_id=?', (p['remote'],))
        return
    if kind in {'bridge_lock', 'bridge_seal'}:
        migration = kind=='bridge_seal' and 'migration_exit' in p
        exact(p, 'network_id chain_id asset_kind native_id nonce destination recipient' + (' migration_exit' if migration else ''))
        client(db, p['destination'], now)
        digest(p['recipient'])
        sealed = kind == 'bridge_seal'
        if sealed:
            require(p['recipient'] != ZERO, 'settlement owner commitment required')
        integer(p['nonce'], 1, 2 ** 53 - 2)
        owner, nonce, d = native_right(db, network, p['asset_kind'], p['native_id'])
        require(p['nonce']==nonce+1, 'bridge current native nonce required')
        if migration:
            shield_exit(db,p,local,owner,h)
        else:
            require(owner==sender, 'bridge current native owner required')
        aid = register_descriptor(db, d)
        require(not availability(db, p['asset_kind'], p['native_id'])['bridge_locked'], 'bridge asset already locked or sealed')
        e = {'schema': 'corium.bridge-event.v1', 'type': 'seal' if sealed else 'lock', 'source': local, 'destination': p['destination'], 'export_id': tx, 'asset_id': aid, 'descriptor': d, 'recipient': p['recipient']}
        eid = emit(db, e, h)
        db.execute('INSERT INTO bridge_locks VALUES (?,?,?,?,?,?,?,?,?)', (tx, aid, p['asset_kind'], p['native_id'], p['destination'], owner, p['nonce'], 'sealed' if sealed else 'locked', eid))
        native_owner(db, p['asset_kind'], p['native_id'], owner, p['nonce'])
        return
    if kind in {'bridge_receive', 'bridge_cancel', 'bridge_unlock'}:
        exact(p, 'network_id chain_id packet')
        e, eid = receive_proof(db, p['packet'], local, now)
        aid = register_descriptor(db, e['descriptor'])
        if kind != 'bridge_unlock':
            require(e['type'] == 'lock', 'bridge lock proof required')
            require(not exists(db, 'bridge_title_heads') or not db.execute('SELECT 1 FROM bridge_title_heads WHERE asset_id=?', (aid,)).fetchone(), 'asset has a settlement title')
            require(not db.execute('SELECT 1 FROM bridge_wrapped WHERE export_id=?', (e['export_id'],)).fetchone(), 'bridge export mapped or cancelled')
            require(not db.execute("SELECT 1 FROM bridge_wrapped WHERE asset_id=? AND status='live'", (aid,)).fetchone(), 'bridge mapping already live')
            mid = hashed('mapping', {'asset_id': aid, 'destination': local, 'export_id': e['export_id']})
            status = 'live' if kind == 'bridge_receive' else 'cancelled'
            if kind == 'bridge_cancel':
                require(sender == e['recipient'], 'bridge designated recipient may cancel')
                emit(db, dict(e, type='cancel', source=local, destination=e['source'], recipient=ZERO), h)
            db.execute('INSERT INTO bridge_wrapped VALUES (?,?,?,?,?,0,?,?)', (mid, aid, e['export_id'], e['source'], e['recipient'], status, encoded(e['descriptor']).decode()))
        else:
            require(e['type'] in {'burn', 'cancel'} and e['descriptor']['origin'] == local, 'bridge return proof required')
            lock = db.execute('SELECT asset_id,asset_kind,native_id,destination,owner,nonce,status FROM bridge_locks WHERE export_id=?', (e['export_id'],)).fetchone()
            require(lock and lock[0] == aid and (lock[3] == e['source']) and (lock[6] == 'locked'), 'bridge active matching lock required')
            owner, nonce, d = native_right(db, network, lock[1], lock[2])
            require((owner, nonce) == (lock[4], lock[5]) and d == e['descriptor'], 'bridge escrow custody changed')
            require(e['type'] != 'cancel' or e['recipient'] == ZERO, 'bridge cancellation recipient')
            native_owner(db, lock[1], lock[2], lock[4] if e['type'] == 'cancel' else e['recipient'], lock[5] + 1)
            db.execute("UPDATE bridge_locks SET status='released' WHERE export_id=?", (e['export_id'],))
        db.execute('INSERT INTO bridge_receipts VALUES (?,?,?)', (e['source'], eid, tx))
        return
    if kind in {'bridge_transfer', 'bridge_burn'}:
        exact(p, 'network_id chain_id mapping_id nonce recipient')
        digest(p['mapping_id'])
        digest(p['recipient'])
        integer(p['nonce'], 1, 2 ** 53 - 1)
        row = db.execute('SELECT asset_id,export_id,origin,owner,nonce,status,descriptor FROM bridge_wrapped WHERE mapping_id=?', (p['mapping_id'],)).fetchone()
        require(row and row[5] == 'live' and (row[3] == sender) and (p['nonce'] == row[4] + 1), 'bridge live mapping owner and nonce')
        client(db, row[2], now)
        if kind == 'bridge_burn':
            emit(db, {'schema': 'corium.bridge-event.v1', 'type': 'burn', 'source': local, 'destination': row[2], 'export_id': row[1], 'asset_id': row[0], 'descriptor': DNA.loads(row[6]), 'recipient': p['recipient']}, h)
        db.execute('UPDATE bridge_wrapped SET owner=?,nonce=?,status=? WHERE mapping_id=?', (p['recipient'] if kind == 'bridge_transfer' else row[3], p['nonce'], 'live' if kind == 'bridge_transfer' else 'burned', p['mapping_id']))
        return
    raise ValueError('bridge unreachable transition')

def validation_snapshot(source, target, network, kind, p, h, note=None, vault=None):
    require(type(p) is dict, 'bridge payload object')
    tables(target)
    local, g = context(source, network)
    target.execute('CREATE TABLE _bridge_validation_context(network TEXT PRIMARY KEY,commitment TEXT)')
    target.execute('INSERT INTO _bridge_validation_context VALUES (?,?)', (network, g))

    def cp(t, where='1', params=()):
        if not exists(source, t):
            return
        if not exists(target, t):
            target.execute(source.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()[0])
        rows = source.execute('SELECT * FROM ' + t + ' WHERE ' + where, params).fetchall()
        if rows:
            target.executemany('INSERT INTO ' + t + ' VALUES (' + ','.join(('?' for _ in rows[0])) + ')', rows)
    parent = source.execute('SELECT height FROM blocks WHERE height<? ORDER BY height DESC LIMIT 1', (h,)).fetchone()
    require(parent, 'bridge validation parent')
    cp('blocks', 'height IN (0,?)', (parent[0],))
    native_validators(source)
    cp('validators', "status='active' AND stake>0")
    remote = p.get('remote')
    aid = parent_aid = export = mid = eid = cpid = epoch = None

    def native(d):
        if d['kind'] == 'zkn':
            cp('zkn_tokens', 'token_id=?', (d['native_id'],))
        else:
            cp('zkc_editions', 'edition_id=?', (d['native_id'],))
            cp('zkc_owners', 'edition_id=?', (d['native_id'],))
    if kind == 'bridge_client_create':
        remote = chain_id(p.get('remote_network'), p.get('remote_genesis'))
    elif kind in {'bridge_lock', 'bridge_seal', 'bridge_title_claim'}:
        remote = p.get('destination')
        _, _, d = native_right(source, network, p.get('asset_kind'), p.get('native_id'))
        aid = asset_id(d)
        native(d)
        if kind=='bridge_seal' and 'migration_exit' in p:
            exit_id=digest(p['migration_exit'])
            cp('transactions','hash=? AND block_height<?',(exit_id,h))
            if exists(source,'transactions'):
                prior=source.execute('SELECT block_height FROM transactions WHERE hash=? AND block_height<?',(exit_id,h)).fetchone()
                if prior and prior[0] not in (0,parent[0]): cp('blocks','height=?',(prior[0],))
    elif kind in {'bridge_receive', 'bridge_cancel', 'bridge_unlock', 'bridge_title_register'}:
        packet = p.get('packet')
        exact(packet, 'checkpoint event path')
        e = event_body(packet['event'])
        b = checkpoint_body(packet['checkpoint'])
        remote, aid, export, eid = (e['source'], e['asset_id'], e['export_id'], leaf(e))
        cpid = hashed('checkpoint', b)
        if kind == 'bridge_unlock':
            native(e['descriptor'])
    elif kind == 'bridge_title_move':
        steps = p.get('steps')
        require(type(steps) is list and 1 <= len(steps) <= 32, 'settlement steps budget')
        exact(steps[0], 'intent public_key signature')
        require(type(steps[0]['intent']) is dict, 'settlement intent required')
        aid = digest(steps[0]['intent'].get('asset_id'))
    elif kind == 'bridge_note_issue':
        token, edition, series = note
        cp('zkn_tokens', 'token_id=?', (token,))
        cp('zkc_editions', 'edition_id=?', (edition,))
        cp('bridge_note_series', 'series_id=?', (series,))
        aid = hashed('asset', {'origin': local, 'kind': 'zkc', 'native_id': edition})
        parent_aid = hashed('asset', {'origin': local, 'kind': 'zkn', 'native_id': token})
    elif kind == 'bridge_note_redeem':
        signed = p.get('authorization')
        exact(signed, 'intent public_key signature')
        require(type(signed['intent']) is dict, 'note redemption intent required')
        aid = digest(signed['intent'].get('asset_id'))
        if note:
            cp('bridge_note_series', 'series_id=?', (note[2],))
    elif vault is not None:
        aid, state, proposal = vault
        cp('bridge_vault_proposals',
           "proposal_id=? OR (asset_id=? AND input_state=? AND (status='pending' OR freeze_until IS NOT NULL))",
           (proposal, aid, state))
        if note:
            cp('bridge_note_series', 'series_id=?', (note[2],))
    elif kind in {'bridge_transfer', 'bridge_burn'}:
        mid = p.get('mapping_id')
        row = source.execute('SELECT asset_id,origin FROM bridge_wrapped WHERE mapping_id=?', (mid,)).fetchone() if exists(source, 'bridge_wrapped') else None
        if row:
            aid, remote = row
    elif kind == 'bridge_client_rotate':
        remote = rotation_body(p.get('rotation'))['chain_id']
    elif kind == 'bridge_misbehaviour':
        epoch = checkpoint_body(p.get('first'))['epoch']
    if remote is not None:
        cp('bridge_clients', 'chain_id=?', (remote,))
        if epoch is not None:
            cp('bridge_epochs', 'chain_id=? AND epoch=?', (remote, epoch))
        if cpid:
            cp('bridge_checkpoints', 'chain_id=? AND checkpoint_id=?', (remote, cpid))
        if eid:
            cp('bridge_receipts', 'source_chain=? AND event_id=?', (remote, eid))
    if aid is not None:
        cp('bridge_assets', 'asset_id=?', (aid,))
        cp('bridge_title_heads', 'asset_id=?', (aid,))
    cp('bridge_locks', "export_id=? OR (asset_id IN (?,?) AND status IN ('locked','sealed'))", (export, aid, parent_aid))
    cp('bridge_wrapped', "mapping_id=? OR export_id=? OR (asset_id=? AND status='live')", (mid, export, aid))

def validate(db, network, kind, p, sender, h):
    copy = sqlite3.connect(':memory:')
    try:
        validation_snapshot(db, copy, network, kind, p, h)
        transition(copy, network, kind, p, sender, ZERO, h)
    finally:
        copy.close()

def conflict_keys(kind, p):
    result = []
    if kind in {'bridge_lock', 'bridge_seal', 'bridge_title_claim'}:
        result.append(('native:' + p['asset_kind'] + ':' + p['native_id'], True))
    elif kind == 'bridge_note_issue':
        result.append(('native:zkn:' + p['series']['parent_token'], True))
    elif kind in {'zkn_transfer', 'zkn_private_transfer', 'zkn_shield_deposit', 'zkc_issue'}:
        result.append(('native:zkn:' + str(p.get('token_id')), False))
    elif kind == 'zkc_transfer':
        result.append(('native:zkc:' + str(p.get('edition_id')), False))
    if kind in TYPES or kind in TITLE_TYPES:
        result.append(('bridge-state', True))
    return [('E' if ex else 'R') + ':' + hashlib.sha256(k.encode()).hexdigest() for k, ex in result]

def pending_guard(db, kind, p):
    wanted = {x[2:]: x[0] for x in conflict_keys(kind, p)}
    if not wanted:
        return
    for other, raw in db.execute('SELECT type,data FROM transactions WHERE block_height IS NULL LIMIT 4097'):
        for v in conflict_keys(other, DNA.loads(raw)):
            require(v[2:] not in wanted or 'E' not in (v[0], wanted[v[2:]]), 'bridge pending ownership or state conflict')

def journal_path(root, network):
    network_name(network)
    return Path(root) / 'var/lib/corix/networks' / network / 'blockchain/bridge-safety.db'

@contextmanager
def journal_open(root, network):
    p = journal_path(root, network)
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        info = p.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and (not info.st_mode & 63) and (info.st_nlink == 1), 'bridge private journal')
    else:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 384)
        os.close(fd)
    db = sqlite3.connect(p, timeout=10)
    db.execute('PRAGMA synchronous=FULL')
    db.execute('CREATE TABLE IF NOT EXISTS pins(chain_id TEXT,height INTEGER,block_hash TEXT,state_root TEXT,PRIMARY KEY(chain_id,height))')
    try:
        with db:
            yield db
    finally:
        db.close()

def safety_guard(db, root, network, ancestor=None):
    if not journal_path(root, network).exists():
        return
    local, _ = context(db, network)
    with journal_open(root, network) as j:
        pins = j.execute('SELECT height,block_hash FROM pins WHERE chain_id=? ORDER BY height', (local,)).fetchall()
    for h, block in pins:
        require(db.execute('SELECT hash FROM blocks WHERE height=?', (h,)).fetchone() == (block,), 'bridge signed finality pin conflicts with canonical chain')
    if ancestor is not None and pins:
        row = db.execute('SELECT height FROM blocks WHERE hash=?', (digest(ancestor),)).fetchone()
        require(row and row[0] >= pins[-1][0], 'bridge reorganization crosses signed finality')

def live_guard(db, network):
    root = os.environ.get('CORIUM_ROOT')
    name = db.execute('PRAGMA database_list').fetchone()[2]
    if root and name and (Path(name).resolve() == (Path(root) / 'var/lib/corix/networks' / network / 'blockchain/chain.db').resolve()):
        safety_guard(db, root, network)

def make_proof(db, network, eid, anchor_height, anchor_hash, epoch, ttl=3600):
    tables(db)
    local, g = context(db, network)
    h, bh, stamp = db.execute('SELECT height,hash,timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
    integer(anchor_height, 0, h - 1)
    digest(anchor_hash)
    integer(epoch, 0, 2 ** 31 - 1)
    integer(ttl, 1, MAX_TTL)
    require(db.execute('SELECT hash FROM blocks WHERE height=?', (anchor_height,)).fetchone() == (anchor_hash,), 'bridge canonical proof anchor')
    e, path = proof_path(db, digest(eid))
    b = {'schema': 'corium.bridge-checkpoint.v1', 'chain_id': local, 'network': network, 'genesis': g, 'epoch': epoch, 'validator_set': hashed('validators', native_validators(db)), 'height': h, 'block_hash': bh, 'state_root': event_root(db), 'timestamp': stamp, 'expires_at': stamp + ttl, 'anchor_height': anchor_height, 'anchor_hash': anchor_hash}
    return {'checkpoint': {'body': b, 'signatures': []}, 'event': e, 'path': path}

def checked_local(replayed, live, network, b):
    local, g = context(live, network)
    require((b['chain_id'], b['network'], b['genesis']) == (local, network, g), 'bridge local certificate scope')
    require(replayed.execute('SELECT height,hash,timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone() == (b['height'], b['block_hash'], b['timestamp']) and event_root(replayed) == b['state_root'], 'bridge reconstructed canonical state required')
    require(live.execute('SELECT hash FROM blocks WHERE height=?', (b['height'],)).fetchone() == (b['block_hash'],) and live.execute('SELECT hash FROM blocks WHERE height=?', (b['anchor_height'],)).fetchone() == (b['anchor_hash'],), 'bridge canonical certificate ancestry')
    return local

def pin(live, root, network, b):
    safety_guard(live, root, network)
    with journal_open(root, network) as j:
        j.execute('BEGIN IMMEDIATE')
        old = j.execute('SELECT block_hash,state_root FROM pins WHERE chain_id=? AND height=?', (b['chain_id'], b['height'])).fetchone()
        require(not old or old == (b['block_hash'], b['state_root']), 'bridge signer equivocation refused')
        j.execute('INSERT OR IGNORE INTO pins VALUES (?,?,?,?)', (b['chain_id'], b['height'], b['block_hash'], b['state_root']))

def sign_checkpoint(replayed, live, root, network, key, packet):
    exact(packet, 'checkpoint event path')
    b = checkpoint_body(packet['checkpoint'])
    checked_local(replayed, live, network, b)
    v = native_validators(replayed)
    require(b['validator_set'] == hashed('validators', v), 'bridge native signer validator set')
    vote = signature(key, 'checkpoint', b)
    require(vote['id'] in {x['id'] for x in v}, 'bridge signer membership')
    pin(live, root, network, b)
    return vote

def sign_rotation(replayed, live, root, network, key, r):
    b = rotation_body(r)
    checked_local(replayed, live, network, b)
    require(b['validators'] == native_validators(replayed), 'bridge rotation must adopt native validators')
    vote = signature(key, 'rotation', b)
    require(vote['id'] in {x['id'] for x in r['old_validators'] + b['validators']}, 'bridge rotation signer membership')
    pin(live, root, network, b)
    return vote

def finalize_checkpoint(replayed, live, root, network, packet):
    exact(packet, 'checkpoint event path')
    cp = packet['checkpoint']
    b = checkpoint_body(cp)
    checked_local(replayed, live, network, b)
    v = native_validators(replayed)
    require(b['validator_set'] == hashed('validators', v), 'bridge finalized native committee')
    quorum(v, cp['signatures'], 'checkpoint', b)
    pin(live, root, network, b)
    return {'finalized_height': b['height'], 'block_hash': b['block_hash']}

def correction_guard(db, transitions):
    if type(transitions) is dict:
        transitions = transitions.get('state_transitions')
    require(type(transitions) is list, 'bridge correction array')
    for item in transitions:
        if item.get('operation') == 'INVALIDATE_TX':
            row = db.execute('SELECT type FROM transactions WHERE hash=?', (item.get('tx_hash'),)).fetchone()
            require(not row or row[0] not in TYPES | TITLE_TYPES, 'bridge transitions cannot be retroactively invalidated')
        else:
            require(not str(item.get('table', '')).startswith('bridge_'), 'bridge tables require bridge transitions')

def validator_decentralization_audit(validator_list):
    weights = sorted((int(v.get('weight', 0)) for v in validator_list if int(v.get('weight', 0)) > 0), reverse=True)
    total = sum(weights)
    if total <= 0:
        return {'validator_count': 0, 'total_weight': 0, 'max_validator_share_bps': 0, 'quorum_nakamoto': 0, 'liveness_veto_nakamoto': 0, 'single_actor_quorum_risk': True, 'single_actor_liveness_veto_risk': True}
    max_w = weights[0]
    acc, q_nak, v_nak = 0, 0, 0
    for idx, w in enumerate(weights, 1):
        acc += w
        if v_nak == 0 and 3 * acc >= total:
            v_nak = idx
        if q_nak == 0 and 3 * acc > 2 * total:
            q_nak = idx
            break
    return {
        'validator_count': len(weights),
        'total_weight': total,
        'max_validator_share_bps': (max_w * 10000) // total,
        'quorum_nakamoto': q_nak,
        'liveness_veto_nakamoto': v_nak,
        'single_actor_quorum_risk': 3 * max_w > 2 * total,
        'single_actor_liveness_veto_risk': 3 * max_w >= total,
    }


def status(db, network):
    local, g = context(db, network)
    tip = db.execute('SELECT height,hash,timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
    vals = native_validators(db)
    r = {'schema': 'corium.bridge-status.v1', 'network': network, 'chain_id': local, 'genesis': g, 'genesis_block': db.execute('SELECT hash FROM blocks WHERE height=0').fetchone()[0], 'validators': vals, 'decentralization_audit': validator_decentralization_audit(vals), 'tip': dict(zip(('height', 'hash', 'timestamp'), tip)), 'bridge_state_root': event_root(db), 'multi_hop': False, 'record_limit': 256}
    for t in ('bridge_clients', 'bridge_locks', 'bridge_wrapped', 'bridge_receipts', 'bridge_outbox'):
        cols = [x[1] for x in db.execute('PRAGMA table_info(' + t + ')')] if exists(db, t) else []
        r[t] = [dict(zip(cols, row)) for row in db.execute('SELECT * FROM ' + t + ' ORDER BY 1 LIMIT 256')] if cols else []
    return r
