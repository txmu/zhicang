"""Versioned offline vault authority, detached votes, and proposal receipts."""
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import bridge_assets as Bridge

SCHEMA = 'corium.title-vault.v2'
PROPOSAL = 'corium.vault-proposal.v1'
CANCEL = 'corium.vault-cancel.v1'
RECORD = 'corium.vault-proposal-record.v1'
ROLES = ('spend', 'recovery', 'inheritance')
MAX_KEYS = 16
MAX_DELAY = 1_000_000
MAX_HEIGHT = 2 ** 53 - 1
require = Bridge.require


def owner_id(public):
    return hashlib.sha256(bytes.fromhex(Bridge.digest(public))).hexdigest()


def sign(key, domain, intent):
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return {'public_key': public, 'signature': key.sign(Bridge.signing_bytes(domain, intent)).hex()}


def verify(vote, domain, intent, owner=None):
    public = vote['public_key']
    holder = owner_id(public)
    require(owner is None or holder == owner, 'settlement current owner signature required')
    signature = vote['signature']
    require(type(signature) is str and re.fullmatch('[a-f0-9]{128}', signature), 'settlement Ed25519 signature encoding')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
            bytes.fromhex(signature), Bridge.signing_bytes(domain, intent)
        )
    except InvalidSignature as error:
        raise ValueError('settlement invalid owner signature') from error
    return holder


def policy(genesis):
    Bridge.exact(genesis, 'schema settlement salt spend recovery inheritance veto')
    require(genesis['schema'] == SCHEMA, 'vault policy schema')
    Bridge.digest(genesis['settlement'])
    Bridge.digest(genesis['salt'])
    seen = set()
    for role in (*ROLES, 'veto'):
        group = genesis[role]
        if group is None and role != 'spend':
            continue
        extra = 'max_freeze' if role == 'veto' else 'delay' if role == 'spend' else 'delay target'
        if role == 'inheritance':
            extra += ' not_before'
        Bridge.exact(group, 'keys threshold ' + extra)
        keys = group['keys']
        require(type(keys) is list and 1 <= len(keys) <= MAX_KEYS, 'vault policy key budget')
        for key in keys:
            Bridge.digest(key)
        require(keys == sorted(set(keys)) and seen.isdisjoint(keys), 'vault policy distinct ordered keys')
        seen.update(keys)
        Bridge.integer(group['threshold'], 1, len(keys))
        if role == 'veto':
            Bridge.integer(group['max_freeze'], 0, MAX_DELAY)
        else:
            Bridge.integer(group['delay'], int(role != 'spend'), MAX_DELAY)
        if role in ('recovery', 'inheritance'):
            require(Bridge.digest(group['target']) != Bridge.ZERO, 'vault successor commitment required')
        if role == 'inheritance':
            Bridge.integer(group['not_before'], 1, MAX_HEIGHT)
    return genesis


def controller(genesis):
    return Bridge.hashed('vault/controller', policy(genesis))


def is_policy(location):
    return location.get('kind') == 'vault' and location['genesis'].get('schema') == SCHEMA


def proposal_id(body):
    Bridge.exact(body, 'schema settlement asset_id input_state vault_id role salt action')
    require(body['schema'] == PROPOSAL and body['role'] in ROLES, 'vault proposal scope or role')
    for field in ('settlement', 'asset_id', 'input_state', 'vault_id', 'salt'):
        Bridge.digest(body[field])
    action = body['action']
    require(type(action) is dict, 'vault action required')
    if action.get('kind') == 'move':
        Bridge.exact(action, 'kind owner location')
        Bridge.digest(action['owner'])
        require(type(action['location']) is dict, 'vault destination required')
    else:
        Bridge.exact(action, 'kind receipt_digest')
        require(action['kind'] == 'redeem' and body['role'] == 'spend', 'vault redemption requires spending role')
        require(Bridge.digest(action['receipt_digest']) != Bridge.ZERO, 'note receipt commitment')
    return Bridge.hashed('vault/proposal', body)


def cancellation(body):
    Bridge.exact(body, 'schema settlement asset_id input_state proposal_id role freeze_blocks')
    require(body['schema'] == CANCEL and body['role'] in ('spend', 'veto'), 'vault cancellation role')
    for field in ('settlement', 'asset_id', 'input_state', 'proposal_id'):
        Bridge.digest(body[field])
    Bridge.integer(body['freeze_blocks'], 0, MAX_DELAY)
    return body


def votes(group, approvals, domain, body, complete=True):
    require(group is not None, 'vault role unavailable')
    require(type(approvals) is list and int(complete) <= len(approvals) <= len(group['keys']), 'vault approval budget')
    keys = []
    for vote in approvals:
        Bridge.exact(vote, 'public_key signature')
        key = Bridge.digest(vote['public_key'])
        require(key in group['keys'], 'vault signer outside this role')
        verify(vote, domain, body)
        keys.append(key)
    require(keys == sorted(set(keys)), 'vault duplicate or unordered approval')
    if complete:
        require(len(keys) >= group['threshold'], 'vault approval threshold')


def record_id(record):
    Bridge.exact(record, 'schema proposal prepared_tx prepared_height ready_height status resolution_tx resolution_height freeze_until')
    require(record['schema'] == RECORD, 'vault proposal receipt schema')
    proposal_id(record['proposal'])
    Bridge.digest(record['prepared_tx'])
    start = Bridge.integer(record['prepared_height'], 1, MAX_HEIGHT)
    Bridge.integer(record['ready_height'], start, MAX_HEIGHT)
    status = record['status']
    require(status in ('pending', 'executed', 'cancelled'), 'vault proposal receipt status')
    if status == 'pending':
        require(record['resolution_tx'] is None and record['resolution_height'] is None
                and record['freeze_until'] is None, 'vault unresolved proposal receipt')
    else:
        Bridge.digest(record['resolution_tx'])
        height = Bridge.integer(record['resolution_height'], start, MAX_HEIGHT)
        if status == 'executed':
            require(height >= record['ready_height'] and record['freeze_until'] is None,
                    'vault executed proposal receipt')
        elif record['freeze_until'] is not None:
            Bridge.integer(record['freeze_until'], height, min(height + MAX_DELAY, MAX_HEIGHT))
    return Bridge.hashed('vault/proposal-record', record)


def record(db, identity):
    Bridge.digest(identity)
    row = db.execute('SELECT record FROM bridge_vault_proposals WHERE proposal_id=?', (identity,)).fetchone() \
        if Bridge.exists(db, 'bridge_vault_proposals') else None
    require(row, 'vault proposal absent')
    value = Bridge.DNA.loads(row[0])
    require(proposal_id(value['proposal']) == identity, 'vault stored proposal identity')
    return {'proposal_id': identity, 'state_id': record_id(value), 'record': value}
