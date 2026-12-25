"""Verify a destination-bound claim against a locally approved historical anchor."""
import re

from . import checkpoint_format, pq_attestation
from .pq_policy import Credential, digest, identifier, require, verify
from .protocol import encoded, secure_read, strict_json


def historical_checkpoint(manifest_path, signature, public, pin, anchor, expected, signers, read):
    """Require an independently trusted byte digest as well as the two native source signatures."""
    raw = secure_read(manifest_path, 4 * 1024 * 1024, private=None)
    require(digest(raw) == anchor, 'checkpoint differs from independently trusted historical anchor')
    pq_attestation.verify(raw, 'migration-checkpoint', public, pin, signature)
    manifest = strict_json(raw, 4 * 1024 * 1024)
    return checkpoint_format.verify(manifest, expected, signers, read)


def verify_claim(claim, checkpoint, policy, credential, proof, prove_locked_owner, now=None):
    """Verify native lock/ownership proof and the destination credential's possession."""
    required = {'checkpoint', 'source_chain', 'asset', 'destination', 'beneficiary', 'native_proof'}
    require(type(claim) is dict and set(claim) == required, 'invalid migration claim')
    require(isinstance(credential, Credential) and claim['destination'] == policy.network
            and claim['beneficiary'] == credential.id, 'wrong migration recipient or destination')
    manifest = checkpoint.manifest
    require(claim['checkpoint'] == manifest['snapshot_hash'], 'wrong migration checkpoint')
    source = next((role for role, chain in manifest['chains'].items()
                   if chain['chain_id'] == claim['source_chain']), None)
    require(source is not None, 'source chain absent from checkpoint')
    asset = identifier(claim['asset'])
    require(prove_locked_owner(checkpoint.states[source], claim) is True,
            'native lock and ownership proof rejected')
    verify(policy, credential, 'accept-migration', encoded(claim), proof, expected_scope='migration', now=now)
    # The destination must atomically consume this identifier with issuance.
    # Excluding checkpoint height, beneficiary and destination prevents alternate claims
    # for the same source asset; cross-destination uniqueness still requires a destination-bound lock.
    require(re.fullmatch('[0-9a-f]{64}', claim['source_chain']), 'invalid source chain')
    return digest(b'Ziokt/Migration/Source-Asset/v1\0' + encoded([claim['source_chain'], asset]))


def consume_in_transaction(db, migration_id, claim, issue):
    """Consume and issue in the caller's native SQLite write transaction."""
    require(db.in_transaction, 'native issuance transaction required')
    require(type(migration_id) is str and re.fullmatch('[0-9a-f]{96}', migration_id),
            'invalid verified migration identifier')
    db.execute('SAVEPOINT ziokt_migration')
    try:
        db.execute('CREATE TABLE IF NOT EXISTS ziokt_migration_receipts (id TEXT PRIMARY KEY, claim BLOB NOT NULL)')
        db.execute('INSERT INTO ziokt_migration_receipts VALUES (?, ?)', (migration_id, encoded(claim)))
        result = issue(db, claim)
    except BaseException:
        db.execute('ROLLBACK TO ziokt_migration')
        raise
    finally:
        db.execute('RELEASE ziokt_migration')
    return result


def register(sub):
    from pathlib import Path
    cmd = sub.add_parser('migration-checkpoint', help='verify historical Corium checkpoint proof and local PQ anchor')
    cmd.add_argument('directory', type=Path)
    for option in ('expected', 'signers', 'signature', 'public-key'):
        cmd.add_argument('--' + option, type=Path, required=True)
    cmd.add_argument('--fingerprint', required=True)
    cmd.add_argument('--anchor', required=True, help='independently pinned SHA-384 of original manifest bytes')


def execute(args):
    from .checkpoint_store import read_private
    from .pq_cli import read_json
    from .checkpoint_format import CHUNK, hexid
    root = args.directory
    def read_object(identity):
        return read_private(root / 'objects' / (hexid(identity) + '.chunk'), CHUNK)
    result = historical_checkpoint(
        root / 'manifest.json', args.signature, args.public_key, args.fingerprint, args.anchor,
        read_json(args.expected), read_json(args.signers), read_object)
    return {'verified': result.manifest['snapshot_hash'], 'scope': result.verification_level,
            'chains': {role: {'chain_id': chain['chain_id'], 'height': chain['height']}
                       for role, chain in result.manifest['chains'].items()}}
