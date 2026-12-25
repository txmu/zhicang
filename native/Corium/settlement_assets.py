"""Settlement-owned titles for sealed Corium property and offline vaults."""
import hashlib
import re
import sqlite3

import bridge_assets as Bridge
import vault_policy as Vault

TYPES = Bridge.TITLE_TYPES
STATE = 'corium.settlement-title.v1'
NOTE = 'corium.settlement-note.v1'
SERIES = 'corium.note-series.v1'
REDEEM = 'corium.note-redemption.v1'
INTENT = 'corium.title-move.v1'
VAULT = 'corium.title-vault.v1'
TRUST = 'corium.title-trust.v1'
MAX_STEPS = 32
MAX_SEQUENCE = 2 ** 53 - 1
MAX_PAYLOAD = 60000
MAX_NOTES = 1_000_000
OFFER_FIELDS = {
    'bridge_title_claim': 'network_id chain_id asset_kind native_id nonce',
    'bridge_note_issue': 'network_id chain_id series index',
}
require = Bridge.require
owner_id, sign, verify = Vault.owner_id, Vault.sign, Vault.verify
VAULT_TYPES = {'bridge_vault_prepare', 'bridge_vault_execute', 'bridge_vault_cancel'}


def owner_commitment(value):
    require(Bridge.digest(value) != Bridge.ZERO, 'settlement owner commitment required')
    return value


def vault_location(genesis):
    require(type(genesis) is dict, 'settlement vault genesis')
    if genesis.get('schema') == Vault.SCHEMA:
        Vault.policy(genesis)
    else:
        Bridge.exact(genesis, 'schema settlement salt controller')
        require(genesis['schema'] == VAULT, 'settlement vault genesis schema')
        Bridge.digest(genesis['settlement'])
        Bridge.digest(genesis['salt'])
        owner_commitment(genesis['controller'])
    return {'kind': 'vault', 'id': Bridge.hashed('title/vault', genesis), 'genesis': genesis}


def vault_controller(location):
    return Vault.controller(location['genesis']) if Vault.is_policy(location) else location['genesis']['controller']


def validate_location(location, settlement):
    require(type(location) is dict, 'settlement location object')
    if location.get('kind') == 'migration':
        Bridge.exact(location, 'kind id recipient')
        require(Bridge.digest(location['id']) not in (settlement, Bridge.ZERO), 'distinct migration destination required')
        owner_commitment(location['recipient'])
        return location
    if location.get('kind') == 'chain':
        Bridge.exact(location, 'kind id')
        Bridge.digest(location['id'])
    else:
        Bridge.exact(location, 'kind id genesis')
        require(location == vault_location(location['genesis']) and location['genesis']['settlement'] == settlement,
                'settlement vault identity or scope')
    return location


def series_id(series):
    Bridge.exact(series, 'schema settlement parent_token issuer code unit minor_places denomination cap terms_digest')
    require(series['schema'] == SERIES, 'note series schema')
    for field in ('settlement', 'parent_token', 'issuer'):
        Bridge.digest(series[field])
    require(type(series['code']) is str and re.fullmatch('[A-Z0-9][A-Z0-9._-]{0,31}', series['code']), 'note series code')
    require(type(series['unit']) is str and re.fullmatch('[A-Z][A-Z0-9]{1,11}', series['unit']), 'note currency unit')
    Bridge.integer(series['minor_places'], 0, 12)
    cap = Bridge.integer(series['cap'], 1, MAX_NOTES)
    Bridge.integer(series['denomination'], 1, MAX_SEQUENCE // cap)
    require(type(series['terms_digest']) is str and re.fullmatch('sha256:[a-f0-9]{64}', series['terms_digest']),
            'note terms commitment')
    return Bridge.hashed('note/series', {field: series[field] for field in ('settlement', 'parent_token', 'code')})


def note_edition(network, series, index):
    identity = series_id(series)
    Bridge.integer(index, 1, series['cap'])
    serial = str(int(identity, 16) * (MAX_NOTES + 1) + index)
    record = {'series': series, 'index': index}
    digest = 'sha256:' + hashlib.sha256(Bridge.encoded(record)).hexdigest()
    return {'network_id': network, 'token_id': series['parent_token'], 'kind': 'unique',
            'serial': serial, 'contents_digest': digest}


def series_status(db, identity):
    Bridge.digest(identity)
    row = db.execute('SELECT policy,issued,retired FROM bridge_note_series WHERE series_id=?', (identity,)).fetchone() \
        if Bridge.exists(db, 'bridge_note_series') else None
    require(row, 'note series absent')
    raw, issued, retired = row
    series = Bridge.DNA.loads(raw)
    require(series_id(series) == identity, 'note series integrity')
    Bridge.integer(issued, 1, series['cap'])
    Bridge.integer(retired, 0, issued)
    return {'series_id': identity, 'series': series, 'issued': issued, 'retired': retired,
            'outstanding': issued - retired, 'outstanding_minor_units': (issued - retired) * series['denomination']}


def state_id(state):
    require(type(state) is dict and state.get('schema') in (STATE, NOTE), 'settlement title schema')
    fields = 'schema settlement asset_id descriptor seal owner location sequence prior'
    Bridge.exact(state, fields + ' series index redemption' if state['schema'] == NOTE else fields)
    for field in ('settlement', 'asset_id', 'seal', 'prior'):
        Bridge.digest(state[field])
    owner_commitment(state['owner'])
    descriptor = state['descriptor']
    require(state['asset_id'] == Bridge.asset_id(descriptor), 'settlement immutable asset identity')
    sequence = Bridge.integer(state['sequence'], 0, MAX_SEQUENCE)
    require((sequence == 0) == (state['prior'] == Bridge.ZERO), 'settlement title predecessor')
    location = validate_location(state['location'], state['settlement'])
    if location['kind'] == 'migration':
        require(state['schema'] == STATE and sequence > 0 and state['owner'] == migration_owner(state['settlement'], location),
                'invalid terminal migration state')
    if Vault.is_policy(location):
        require(state['owner'] == vault_controller(location), 'settlement vault policy controller')
    if sequence == 0:
        require(location == {'kind': 'chain', 'id': descriptor['origin']}, 'settlement initial location')
    if state['schema'] == NOTE:
        series = state['series']
        edition = note_edition(descriptor['origin_network'], series, state['index'])
        require((descriptor['origin'], state['settlement'], descriptor['issuer'], descriptor['kind'],
                 descriptor['edition_kind'], descriptor['parent_token'], descriptor['serial'],
                 descriptor['metadata_digest'], descriptor['native_id']) ==
                (series['settlement'], series['settlement'], series['issuer'], 'zkc', 'unique',
                 edition['token_id'], edition['serial'], edition['contents_digest'], Bridge.edition_id(edition)),
                'note title and original issuance differ')
        if state['redemption'] is not None:
            Bridge.exact(state['redemption'], 'receipt_digest')
            require(sequence > 0, 'note redemption sequence')
            require(Bridge.digest(state['redemption']['receipt_digest']) != Bridge.ZERO, 'note receipt commitment')
    return Bridge.hashed('title/state', state)


def check_offer(kind, offer):
    require(kind in OFFER_FIELDS, 'settlement acceptance operation')
    Bridge.exact(offer, OFFER_FIELDS[kind])
    Bridge.network_name(offer['network_id'])
    Bridge.digest(offer['chain_id'])
    if kind == 'bridge_title_claim':
        require(offer['asset_kind'] in ('zkn', 'zkc'), 'native title claim kind')
        Bridge.digest(offer['native_id'])
        Bridge.integer(offer['nonce'], 1, MAX_SEQUENCE)
    else:
        note_edition(offer['network_id'], offer['series'], offer['index'])
        require(offer['series']['settlement'] == offer['chain_id'], 'note series settlement scope')
    return offer


def sign_acceptance(key, kind, offer):
    check_offer(kind, offer)
    return dict(offer, acceptance=sign(key, 'title/accept/' + kind, offer))


def apply_authorization(state, signed):
    Bridge.exact(signed, 'intent public_key signature')
    intent = signed['intent']
    Bridge.exact(intent, 'schema settlement asset_id previous sequence owner location')
    sequence = Bridge.integer(intent['sequence'], 1, MAX_SEQUENCE)
    prior = state_id(state)
    require(state.get('redemption') is None, 'note already retired')
    require(
        (intent['schema'], intent['settlement'], intent['asset_id'], intent['previous'], sequence)
        == (INTENT, state['settlement'], state['asset_id'], prior, state['sequence'] + 1),
        'settlement input already spent or wrong title scope',
    )
    require(state['location']['kind'] != 'migration', 'terminal migration title cannot be spent')
    require(not Vault.is_policy(state['location']), 'vault policy authorization required')
    verify(signed, 'title/move', intent, state['owner'])
    return moved(state, intent['owner'], intent['location'], prior, sequence)


def migration_owner(settlement, location):
    return Bridge.hashed('title/migration-owner', [settlement, location['id'], location['recipient']])

def moved(state, owner, location, previous, sequence):
    new_owner = owner_commitment(owner)
    location = validate_location(location, state['settlement'])
    if location['kind'] == 'migration':
        require(state['schema'] == STATE and state['descriptor']['origin'] == state['settlement']
                    and new_owner == migration_owner(state['settlement'], location),
                'only a transparent title with the exact destination commitment may migrate')
    if location['kind'] == 'vault' and (location != state['location'] or Vault.is_policy(location)):
        require(new_owner == vault_controller(location), 'settlement vault controller required on entry')
    return dict(state, owner=new_owner, location=location, sequence=sequence, prior=previous)


def apply_steps(state, steps):
    require(type(steps) is list and 1 <= len(steps) <= MAX_STEPS, 'settlement steps budget')
    vault = state['location']
    require(len(steps) == 1 or vault['kind'] == 'vault', 'settlement batch must start in a vault')
    for index, step in enumerate(steps):
        state = apply_authorization(state, step)
        require(index == len(steps) - 1 or state['location'] == vault, 'settlement intermediate step leaves vault')
    return state


def sign_move(key, state, location, owner):
    intent = {
        'schema': INTENT, 'settlement': state['settlement'], 'asset_id': state['asset_id'],
        'previous': state_id(state), 'sequence': state['sequence'] + 1,
        'owner': owner, 'location': location,
    }
    signed = dict(intent=intent, **sign(key, 'title/move', intent))
    apply_authorization(state, signed)
    return signed


def retire(state, signed):
    Bridge.exact(signed, 'intent public_key signature')
    intent = signed['intent']
    Bridge.exact(intent, 'schema settlement asset_id previous sequence receipt_digest')
    previous = state_id(state)
    require(state['schema'] == NOTE and state['redemption'] is None, 'active settlement note required')
    sequence = Bridge.integer(intent['sequence'], 1, MAX_SEQUENCE)
    require((intent['schema'], intent['settlement'], intent['asset_id'], intent['previous'], sequence) ==
            (REDEEM, state['settlement'], state['asset_id'], previous, state['sequence'] + 1),
            'note redemption spent input or scope')
    receipt = Bridge.digest(intent['receipt_digest'])
    require(receipt != Bridge.ZERO, 'note receipt commitment')
    require(state['location']['kind'] != 'migration', 'terminal migration title cannot be spent')
    require(not Vault.is_policy(state['location']), 'vault policy authorization required')
    verify(signed, 'note/redeem', intent, state['owner'])
    return dict(state, prior=previous, sequence=sequence, redemption={'receipt_digest': receipt})


def sign_redemption(key, state, receipt_digest):
    intent = {'schema': REDEEM, 'settlement': state['settlement'], 'asset_id': state['asset_id'],
              'previous': state_id(state), 'sequence': state['sequence'] + 1, 'receipt_digest': receipt_digest}
    signed = dict(intent=intent, **sign(key, 'note/redeem', intent))
    retire(state, signed)
    return signed


def head(db, asset):
    Bridge.digest(asset)
    row = db.execute(
        'SELECT state_id,state,tx_hash,height FROM bridge_title_heads WHERE asset_id=?', (asset,)
    ).fetchone() if Bridge.exists(db, 'bridge_title_heads') else None
    require(row, 'settlement title absent')
    title = Bridge.DNA.loads(row[1])
    require(row[0] == state_id(title) and title['asset_id'] == asset, 'settlement stored title integrity')
    return {'state_id': row[0], 'state': title, 'tx_hash': row[2], 'height': row[3]}


def title_slot(db, asset):
    db.execute(
        'CREATE TABLE IF NOT EXISTS bridge_title_heads('
        'asset_id TEXT PRIMARY KEY,state_id TEXT NOT NULL UNIQUE,state TEXT NOT NULL,'
        'tx_hash TEXT NOT NULL,height INTEGER NOT NULL)'
    )
    require(not db.execute('SELECT 1 FROM bridge_title_heads WHERE asset_id=?', (asset,)).fetchone(),
            'settlement title already registered')
    Bridge.tables(db)
    require(not db.execute("SELECT 1 FROM bridge_wrapped WHERE asset_id=? AND status='live'", (asset,)).fetchone(),
            'settlement live legacy mapping')


def insert_title(db, local, descriptor, seal, owner, tx, height, note=None):
    state = {
        'schema': NOTE if note else STATE, 'settlement': local, 'asset_id': Bridge.asset_id(descriptor),
        'descriptor': descriptor, 'seal': seal, 'owner': owner,
        'location': {'kind': 'chain', 'id': descriptor['origin']}, 'sequence': 0, 'prior': Bridge.ZERO,
    }
    if note:
        state.update(series=note[0], index=note[1], redemption=None)
    db.execute('INSERT INTO bridge_title_heads VALUES (?,?,?,?,?)',
               (state['asset_id'], state_id(state), Bridge.encoded(state).decode(), tx, height))


def seal_local(db, local, descriptor, sender, nonce, owner, tx, height, note=None):
    asset = Bridge.asset_id(descriptor)
    kind, native = descriptor['kind'], descriptor['native_id']
    require(not Bridge.availability(db, kind, native)['bridge_locked'], 'bridge asset already locked or sealed')
    title_slot(db, asset)
    Bridge.register_descriptor(db, descriptor)
    seal = Bridge.hashed('title/local-seal', {'settlement': local, 'asset_id': asset, 'transaction': tx})
    db.execute('INSERT INTO bridge_locks VALUES (?,?,?,?,?,?,?,?,?)',
               (tx, asset, kind, native, local, sender, nonce, 'sealed', seal))
    Bridge.native_owner(db, kind, native, sender, nonce)
    insert_title(db, local, descriptor, seal, owner, tx, height, note)


def issue_note(db, network, local, offer, sender, owner, tx, height):
    series, index = offer['series'], offer['index']
    identity = series_id(series)
    edition = note_edition(network, series, index)
    token = edition['token_id']
    parent, _, _ = Bridge.native_right(db, network, 'zkn', token)
    require(sender == series['issuer'] == parent, 'note current parent holder and original issuer required')
    Bridge.native_guard(db, 'zkc_issue', edition)
    db.execute('CREATE TABLE IF NOT EXISTS bridge_note_series('
               'series_id TEXT PRIMARY KEY,policy TEXT NOT NULL,issued INTEGER NOT NULL,retired INTEGER NOT NULL)')
    prior = db.execute('SELECT policy FROM bridge_note_series WHERE series_id=?', (identity,)).fetchone()
    raw = Bridge.encoded(series).decode()
    require(not prior or prior[0] == raw, 'note series terms already fixed')
    native = Bridge.edition_id(edition)
    db.execute('CREATE TABLE IF NOT EXISTS zkc_editions(' + Bridge.EDITION_FIELDS + ')')
    require(not db.execute('SELECT 1 FROM zkc_editions WHERE edition_id=?', (native,)).fetchone(),
            'note serial already issued')
    db.execute('INSERT OR IGNORE INTO bridge_note_series VALUES (?,?,0,0)', (identity, raw))
    updated = db.execute('UPDATE bridge_note_series SET issued=issued+1 WHERE series_id=? AND issued<?',
                         (identity, series['cap']))
    require(updated.rowcount == 1, 'note series issuance cap')
    db.execute('INSERT INTO zkc_editions VALUES (?,?,?,?,?,?,?,?)',
               (native, token, edition['kind'], edition['serial'], edition['contents_digest'], sender, tx, height))
    _, _, descriptor = Bridge.native_right(db, network, 'zkc', native)
    seal_local(db, local, descriptor, sender, 1, owner, tx, height, (series, index))


def vault_subject(db, kind, payload):
    fields = {'bridge_vault_prepare': 'proposal approvals', 'bridge_vault_execute': 'proposal_id',
              'bridge_vault_cancel': 'cancellation approvals'}
    Bridge.exact(payload, 'network_id chain_id ' + fields[kind])
    if kind == 'bridge_vault_prepare':
        body = payload['proposal']
        return body, Vault.proposal_id(body), None
    identity = payload['proposal_id'] if kind == 'bridge_vault_execute' else Vault.cancellation(payload['cancellation'])['proposal_id']
    record = Vault.record(db, identity)['record']
    return record['proposal'], identity, record


def vault_status(db, identity):
    result = Vault.record(db, identity)
    body = result['record']['proposal']
    result['current_input'] = head(db, body['asset_id'])['state_id'] == body['input_state']
    return result


def vault_next(state, body):
    previous = state_id(state)
    Vault.proposal_id(body)
    location = state['location']
    require(Vault.is_policy(location) and state.get('redemption') is None, 'active policy vault title required')
    require((body['settlement'], body['asset_id'], body['input_state'], body['vault_id']) ==
            (state['settlement'], state['asset_id'], previous, location['id']), 'vault input already spent or wrong scope')
    role = body['role']
    group = location['genesis'][role]
    require(group is not None, 'vault role unavailable')
    sequence = Bridge.integer(state['sequence'] + 1, 1, MAX_SEQUENCE)
    action = body['action']
    if action['kind'] == 'redeem':
        require(state['schema'] == NOTE, 'active settlement note required')
        return dict(state, sequence=sequence, prior=previous,
                    redemption={'receipt_digest': action['receipt_digest']})
    target = validate_location(action['location'], state['settlement'])
    if role != 'spend':
        require(target['kind'] == 'vault' and target['id'] == group['target'] and target != location,
                'vault successor differs from preauthorized destination')
    return moved(state, action['owner'], target, previous, sequence)


def vault_cancel_group(state, record, body):
    Vault.cancellation(body)
    proposal = record['proposal']
    require((body['settlement'], body['asset_id'], body['input_state'], body['proposal_id']) ==
            (proposal['settlement'], proposal['asset_id'], proposal['input_state'], Vault.proposal_id(proposal)),
            'vault cancellation scope')
    genesis = state['location']['genesis']
    role, freeze = body['role'], body['freeze_blocks']
    if role == 'spend':
        require(freeze == 0, 'vault spending veto cannot freeze')
    else:
        require(genesis['veto'] is not None and proposal['role'] == 'spend', 'vault veto may only stop ordinary spending')
        require(freeze <= genesis['veto']['max_freeze'], 'vault freeze exceeds authorized bound')
    return genesis[role]


def replace_head(db, current, updated, tx, height):
    if updated.get('redemption') is not None:
        counter = db.execute('UPDATE bridge_note_series SET retired=retired+1 WHERE series_id=? AND retired<issued',
                             (series_id(updated['series']),))
        require(counter.rowcount == 1, 'note series retirement count')
    result = db.execute(
        'UPDATE bridge_title_heads SET state_id=?,state=?,tx_hash=?,height=? WHERE asset_id=? AND state_id=?',
        (state_id(updated), Bridge.encoded(updated).decode(), tx, height, updated['asset_id'], current['state_id']),
    )
    require(result.rowcount == 1, 'settlement concurrent input consumption')


def apply_vault(db, local, kind, payload, sender, tx, height):
    body, identity, record = vault_subject(db, kind, payload)
    current = head(db, body['asset_id'])
    state = current['state']
    require(state['settlement'] == local, 'settlement wrong local authority')
    updated = vault_next(state, body)
    key = (body['asset_id'], body['input_state'])
    role = body['role']
    if kind == 'bridge_vault_prepare':
        group = state['location']['genesis'][role]
        Vault.votes(group, payload['approvals'], 'vault/prepare', body)
        if role == 'inheritance':
            require(height >= group['not_before'], 'vault inheritance not yet enabled')
        ready = Bridge.integer(height + group['delay'], height, MAX_SEQUENCE)
        db.execute(
            'CREATE TABLE IF NOT EXISTS bridge_vault_proposals('
            'proposal_id TEXT PRIMARY KEY,asset_id TEXT NOT NULL,input_state TEXT NOT NULL,role TEXT NOT NULL,'
            'status TEXT NOT NULL,freeze_until INTEGER,record TEXT NOT NULL)'
        )
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS bridge_vault_pending ON bridge_vault_proposals("
                   "asset_id,input_state,role) WHERE status='pending'")
        db.execute('CREATE INDEX IF NOT EXISTS bridge_vault_freezes ON bridge_vault_proposals('
                   'asset_id,input_state) WHERE freeze_until IS NOT NULL')
        require(not db.execute('SELECT 1 FROM bridge_vault_proposals WHERE proposal_id=?', (identity,)).fetchone(),
                'vault proposal already recorded')
        require(not db.execute("SELECT 1 FROM bridge_vault_proposals WHERE asset_id=? AND input_state=? "
                               "AND role=? AND status='pending'", (*key, role)).fetchone(), 'vault role already pending')
        record = {'schema': Vault.RECORD, 'proposal': body, 'prepared_tx': tx, 'prepared_height': height,
                  'ready_height': ready, 'status': 'pending', 'resolution_tx': None, 'resolution_height': None,
                  'freeze_until': None}
        db.execute('INSERT INTO bridge_vault_proposals VALUES (?,?,?,?,?,NULL,?)',
                   (identity, *key, role, 'pending', Bridge.encoded(record).decode()))
        return
    require(record['status'] == 'pending', 'vault proposal resolved')
    freeze_until = None
    if kind == 'bridge_vault_execute':
        require(height >= record['ready_height'], 'vault proposal delay')
        if role == 'spend':
            require(not db.execute('SELECT 1 FROM bridge_vault_proposals WHERE asset_id=? AND input_state=? '
                                   'AND freeze_until>=?', (*key, height)).fetchone(), 'vault spending frozen')
        if body['action']['kind'] == 'redeem':
            require(sender == state['descriptor']['issuer'], 'note original issuer approval required')
        replace_head(db, current, updated, tx, height)
        status = 'executed'
    else:
        cancel = payload['cancellation']
        group = vault_cancel_group(state, record, cancel)
        Vault.votes(group, payload['approvals'], 'vault/cancel', cancel)
        if cancel['role'] == 'veto':
            require(not db.execute('SELECT 1 FROM bridge_vault_proposals WHERE asset_id=? AND input_state=? '
                                   'AND freeze_until IS NOT NULL', key).fetchone(), 'vault veto already used for this input')
            freeze_until = Bridge.integer(height + cancel['freeze_blocks'], height, MAX_SEQUENCE)
        status = 'cancelled'
    result = dict(record, status=status, resolution_tx=tx, resolution_height=height, freeze_until=freeze_until)
    Vault.record_id(result)
    changed = db.execute("UPDATE bridge_vault_proposals SET status=?,freeze_until=?,record=? "
                         "WHERE proposal_id=? AND status='pending'",
                         (status, freeze_until, Bridge.encoded(result).decode(), identity))
    require(changed.rowcount == 1, 'vault proposal concurrently resolved')


def transition(db, network, kind, payload, sender, tx, height):
    require(kind in TYPES and len(Bridge.encoded(payload)) <= MAX_PAYLOAD, 'settlement transaction type or budget')
    Bridge.digest(sender)
    Bridge.digest(tx)
    Bridge.integer(height, 1, MAX_SEQUENCE)
    local = Bridge.scoped(db, network, payload)
    if kind in VAULT_TYPES:
        return apply_vault(db, local, kind, payload, sender, tx, height)
    if kind in OFFER_FIELDS:
        Bridge.exact(payload, OFFER_FIELDS[kind] + ' acceptance')
        offer = check_offer(kind, {key: value for key, value in payload.items() if key != 'acceptance'})
        accepted = payload['acceptance']
        Bridge.exact(accepted, 'public_key signature')
        owner = verify(accepted, 'title/accept/' + kind, offer)
        if kind == 'bridge_note_issue':
            issue_note(db, network, local, offer, sender, owner, tx, height)
        else:
            native, nonce, descriptor = Bridge.native_right(db, network, offer['asset_kind'], offer['native_id'])
            require(sender == native and offer['nonce'] == nonce + 1, 'settlement current native owner and next nonce')
            seal_local(db, local, descriptor, sender, nonce + 1, owner, tx, height)
        return
    if kind == 'bridge_title_register':
        Bridge.exact(payload, 'network_id chain_id packet')
        packet = payload['packet']
        Bridge.exact(packet, 'checkpoint event path')
        event = Bridge.event_body(packet['event'])
        require(event['type'] == 'seal', 'settlement origin seal required')
        asset = event['asset_id']
        title_slot(db, asset)
        _, seal = Bridge.receive_proof(db, packet, local, Bridge.parent_time(db, height))
        Bridge.register_descriptor(db, event['descriptor'])
        db.execute('INSERT INTO bridge_receipts VALUES (?,?,?)', (event['source'], seal, tx))
        insert_title(db, local, event['descriptor'], seal, event['recipient'], tx, height)
        return
    if kind == 'bridge_title_move':
        Bridge.exact(payload, 'network_id chain_id steps')
        steps = payload['steps']
        require(type(steps) is list and 1 <= len(steps) <= MAX_STEPS, 'settlement steps budget')
        first = steps[0]
    else:
        Bridge.exact(payload, 'network_id chain_id authorization')
        first = payload['authorization']
    Bridge.exact(first, 'intent public_key signature')
    require(type(first['intent']) is dict, 'settlement intent required')
    asset = Bridge.digest(first['intent'].get('asset_id'))
    current = head(db, asset)
    require(current['state']['settlement'] == local, 'settlement wrong local authority')
    if kind == 'bridge_note_redeem':
        require(sender == current['state']['descriptor']['issuer'], 'note original issuer approval required')
        updated = retire(current['state'], first)
    else:
        updated = apply_steps(current['state'], steps)
    replace_head(db, current, updated, tx, height)


def validate(db, network, kind, payload, sender, height):
    note = None
    vault = None
    if kind == 'bridge_note_issue':
        Bridge.exact(payload, OFFER_FIELDS[kind] + ' acceptance')
        series = payload['series']
        edition = note_edition(network, series, payload['index'])
        note = (edition['token_id'], Bridge.edition_id(edition), series_id(series))
    elif kind == 'bridge_note_redeem':
        Bridge.exact(payload, 'network_id chain_id authorization')
        signed = payload['authorization']
        Bridge.exact(signed, 'intent public_key signature')
        require(type(signed['intent']) is dict, 'note redemption intent required')
        current = head(db, signed['intent'].get('asset_id'))['state']
        require(current['schema'] == NOTE, 'active settlement note required')
        note = (None, None, series_id(current['series']))
    elif kind in VAULT_TYPES:
        body, identity, _ = vault_subject(db, kind, payload)
        vault = (body['asset_id'], body['input_state'], identity)
        if kind == 'bridge_vault_execute' and body['action']['kind'] == 'redeem':
            state = head(db, body['asset_id'])['state']
            require(state['schema'] == NOTE, 'active settlement note required')
            note = (None, None, series_id(state['series']))
    copy = sqlite3.connect(':memory:')
    try:
        Bridge.validation_snapshot(db, copy, network, kind, payload, height, note, vault)
        transition(copy, network, kind, payload, sender, Bridge.ZERO, height)
    finally:
        copy.close()


def trust_pin(pin):
    Bridge.exact(pin, 'schema chain_id network genesis epoch validators height block_hash state_root')
    require(pin['schema'] == TRUST and pin['chain_id'] == Bridge.chain_id(pin['network'], pin['genesis']),
            'settlement trust scope')
    Bridge.validators(pin['validators'])
    Bridge.integer(pin['height'], 0, MAX_SEQUENCE)
    Bridge.integer(pin['epoch'], 0, 2 ** 31 - 1)
    Bridge.digest(pin['block_hash'])
    Bridge.digest(pin['state_root'])
    return pin


def verify_proof(packet, pin, now=None):
    """Authenticate an as-of receipt against a specific trusted epoch and pin."""
    Bridge.exact(packet, 'checkpoint event path')
    state = packet['event']
    return certify(packet, pin, state_id(state), state['settlement'], now)


def verify_vault_proof(packet, pin, now=None):
    Bridge.exact(packet, 'checkpoint event path')
    record = packet['event']
    proof = certify(packet, pin, Vault.record_id(record), record['proposal']['settlement'], now)
    height = record['resolution_height'] or record['prepared_height']
    require(height <= proof['checkpoint_height'], 'vault receipt predates recorded operation')
    return proof


def certify(packet, pin, sid, settlement, now):
    trust_pin(pin)
    require(settlement == pin['chain_id'], 'settlement receipt belongs to a different authority')
    checkpoint = Bridge.check_checkpoint(packet['checkpoint'], pin, pin['chain_id'], now, check_time=now is not None)
    require(checkpoint['height'] >= pin['height'], 'settlement receipt predates trusted pin')
    if checkpoint['height'] == pin['height']:
        require((checkpoint['block_hash'], checkpoint['state_root']) == (pin['block_hash'], pin['state_root']),
                'settlement conflicting receipt at trusted height')
    else:
        require((checkpoint['anchor_height'], checkpoint['anchor_hash']) == (pin['height'], pin['block_hash']),
                'settlement receipt does not extend trusted pin')
    require(Bridge.path_root(sid, packet['path']) == checkpoint['state_root'], 'settlement title not certified')
    return {
        'state': packet['event'], 'state_id': sid, 'checkpoint_height': checkpoint['height'],
        'checkpoint_hash': checkpoint['block_hash'], 'status': 'finalized-as-of',
    }
