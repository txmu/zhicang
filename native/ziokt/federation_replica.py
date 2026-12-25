"""Quorum certificates and monotonic snapshot transitions for union replicas."""
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3

from ._verified_guards import replica_can_advance, replica_quorum
from .anonymous_voting import transaction
from .federation_bundle import exact, identifier, timestamp, validate_bundle
from .federation_policy import authority_key, verify_federation_proof
from .federated_declaration import federated_identity, sign_declaration
from .social_identity import digest

GENESIS = '0' * 64


def checkpoint_statement(union_id, bundle_digest, network, trust_digest, height, previous):
    return {'schema': 'ziokt.union-checkpoint.v1', 'union_id': union_id,
            'bundle_digest': bundle_digest, 'network': network, 'trust_digest': trust_digest,
            'height': height, 'previous': previous}


def validate_trust(trust, network):
    exact(trust, 'network authorities', 'replica trust')
    if not isinstance(network, str) or trust['network'] != network or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', network):
        raise ValueError('replica network mismatch')
    committee = trust['authorities']
    if not isinstance(committee, list) or not 1 <= len(committee) <= 64:
        raise ValueError('replica committee must contain 1..64 independent authorities')
    for authority in committee:
        identifier(authority, 'replica authority ID')
    if sorted(set(committee)) != committee:
        raise ValueError('replica authorities must be unique and sorted')
    return committee


def validate_statement(statement, trust, network):
    body = exact(statement, 'schema union_id bundle_digest network trust_digest height previous',
                 'checkpoint statement')
    for field in ('union_id', 'bundle_digest', 'previous', 'trust_digest'):
        identifier(body[field], field)
    timestamp(body['height'])
    if (body['schema'] != 'ziokt.union-checkpoint.v1' or body['network'] != network
            or body['trust_digest'] != digest(trust) or body['height'] == 0):
        raise ValueError('invalid checkpoint coordinates')
    return body


def validate_checkpoint(certificate, trust, network):
    committee = validate_trust(trust, network)
    exact(certificate, 'statement proofs', 'checkpoint certificate')
    body = validate_statement(certificate['statement'], trust, network)
    proofs = certificate['proofs']
    if not isinstance(proofs, list) or len(proofs) > len(committee):
        raise ValueError('invalid checkpoint proof list')
    signers, keys = set(), set()
    for proof in proofs:
        signer = verify_federation_proof(body, proof)
        key = authority_key(proof['identity'])
        if signer not in committee or signer in signers or key in keys:
            raise ValueError('unknown or duplicate checkpoint signer')
        signers.add(signer)
        keys.add(key)
    if not replica_quorum(len(signers), len(committee)):
        raise ValueError('checkpoint requires strictly more than two-thirds of trusted authorities')
    return body


def sign_union_checkpoint(state_db, bundle, statement, *, trust, identity, private_key,
                          parent_certificate=None):
    """Persist one decision per signer, committee, union and height before releasing its proof."""
    network = trust.get('network') if isinstance(trust, dict) else None
    committee = validate_trust(trust, network)
    body = validate_statement(statement, trust, network)
    if federated_identity(identity) not in committee:
        raise ValueError('checkpoint signer is outside the trusted committee')
    pinned = validate_bundle(bundle, body['bundle_digest'])
    if pinned['union']['union_id'] != body['union_id']:
        raise ValueError('checkpoint union ID mismatch')
    if body['height'] == 1:
        if parent_certificate is not None or body['previous'] != GENESIS:
            raise ValueError('genesis checkpoint must have the zero parent')
    else:
        parent = validate_checkpoint(parent_certificate, trust, network)
        if (parent['union_id'] != body['union_id']
                or not replica_can_advance(parent['height'], body['height'], digest(parent) == body['previous'])):
            raise ValueError('checkpoint signer requires the previous quorum certificate')
    path = Path(state_db)
    if path.is_symlink():
        raise ValueError('replica signer database must not be a symlink')
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=15)) as db:
        path.chmod(0o600)
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS checkpoint_votes ('
                   'signer TEXT NOT NULL, committee TEXT NOT NULL, union_id TEXT NOT NULL, height INTEGER NOT NULL, '
                   'statement_digest TEXT NOT NULL, proof_json TEXT NOT NULL, '
                   'PRIMARY KEY (signer, committee, union_id, height))')
        key = (authority_key(identity), body['trust_digest'], body['union_id'], body['height'])
        fingerprint = digest(body)
        with transaction(db):
            prior = db.execute('SELECT statement_digest, proof_json FROM checkpoint_votes '
                               'WHERE signer=? AND committee=? AND union_id=? AND height=?', key).fetchone()
            if prior:
                if fingerprint != prior[0]:
                    raise ValueError('checkpoint signer already voted for a different statement at this height')
                return json.loads(prior[1])
            proof = sign_declaration(body, identity, private_key)
            db.execute('INSERT INTO checkpoint_votes VALUES (?,?,?,?,?,?)',
                       (*key, fingerprint, json.dumps(proof, sort_keys=True)))
        return proof


def check_snapshot_transition(before, after):
    if before['union'] != after['union']:
        raise ValueError('checkpoint cannot change the founding charter')
    old_members = {m['community_id']: m for m in before['members']}
    new_members = {m['community_id']: m for m in after['members']}
    for cid, old in old_members.items():
        new = new_members.get(cid)
        if not new or old['joined_at'] != new['joined_at'] or (old['status'] == 'exited' and old != new):
            raise ValueError('checkpoint would erase a membership or exit')
    new_resolutions = {r['resolution_id']: r for r in after['resolutions']}
    for old in before['resolutions']:
        new = new_resolutions.get(old['resolution_id'])
        if not new or (old['status'] != 'open' and new != old):
            raise ValueError('checkpoint would erase or change a finalized resolution')
        if any(old[key] != new[key] for key in old if key not in ('status', 'votes')):
            raise ValueError('checkpoint would change a resolution')
        if {v['community_id'] for v in old['votes']} - {v['community_id'] for v in new['votes']}:
            raise ValueError('checkpoint would remove a recorded vote')
    old_g, new_g = before.get('governance', {}), after.get('governance', {})
    for field in ('electorates', 'admissions'):
        previous = old_g.get(field, {})
        current = new_g.get(field, {})
        if any(current.get(key) != value for key, value in previous.items()):
            raise ValueError('checkpoint would change a frozen governance record')
    for cid, receipts in old_g.get('exit_settlements', {}).items():
        next_receipts = new_g.get('exit_settlements', {}).get(cid)
        if next_receipts is None or any(next_receipts.get(key) != value for key, value in receipts.items()):
            raise ValueError('checkpoint would erase or change an exit receipt')
