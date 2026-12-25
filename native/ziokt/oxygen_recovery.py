"""Oxygen recovery evidence, with an independently pinned local witness quorum."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
from pathlib import Path
import sqlite3

from .oxygen_crypto import verify_rehearsal
from .pq_policy import Credential, Policy, digest, identifier, require
from .protocol import encoded

ZERO = '0' * 96
SCHEMA = 'ziokt.oxygen.recovery-release.v1'
MAX_EVIDENCE = capacity("OXYGEN_RECOVERY_MAX_EVIDENCE", 1024 * 1024)


def manifest(network, scope, sequence, previous, checkpoint):
    for value in (previous, checkpoint):
        require(type(value) is str and len(value) == 96 and all(c in '0123456789abcdef' for c in value),
                'expected SHA-384 digest')
    require(type(sequence) is int and 1 <= sequence < 2**53 and checkpoint != ZERO, 'invalid recovery sequence or digest')
    return {'schema': SCHEMA, 'network': identifier(network), 'scope': identifier(scope),
            'sequence': sequence, 'previous': previous, 'checkpoint': checkpoint}


def manifest_id(value):
    return digest(b'Ziokt/Oxygen/Recovery-Release/v1\0' + encoded(value))


def head(db_path, policy, scope):
    identifier(scope)
    if not db_path.exists():
        return {'sequence': 0, 'manifest': ZERO}
    with _database(db_path) as db:
        return _head(db, policy.network, scope)


def _head(db, network, scope):
    row = db.execute('SELECT sequence, manifest FROM recovery WHERE network=? AND scope=? ORDER BY sequence DESC LIMIT 1',
                     (network, scope)).fetchone()
    return {'sequence': row[0], 'manifest': row[1]} if row else {'sequence': 0, 'manifest': ZERO}


def _database(path):
    from contextlib import closing, contextmanager
    import os
    import stat

    @contextmanager
    def open_database():
        info = path.parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                'witness ledger requires an owner-only state directory')
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                    'witness ledger requires an owner-only regular file')
        finally:
            os.close(fd)
        with closing(sqlite3.connect(path, timeout=10)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE IF NOT EXISTS recovery (network TEXT, scope TEXT, sequence INTEGER, '
                       'manifest TEXT, evidence BLOB, PRIMARY KEY (network,scope,sequence))')
            with db:
                yield db

    return open_database()


def admit(db_path, policy, value, witnesses, quorum, receipts, *, now=None):
    require(type(value) is dict and set(value) == {'schema','network','scope','sequence','previous','checkpoint'},
            'exact recovery release manifest required')
    require(value == manifest(policy.network, value['scope'], value['sequence'], value['previous'], value['checkpoint']),
            'recovery release schema or network mismatch')
    proof_id = manifest_id(value)
    evidence = encoded({'manifest': value, 'receipts': receipts})
    require(len(evidence) <= MAX_EVIDENCE, 'recovery evidence exceeds size budget')
    voters = verify_rehearsal(policy, proof_id, witnesses, quorum, receipts, now=now)
    with _database(db_path) as db:
        db.execute('BEGIN IMMEDIATE')
        previous = _head(db, policy.network, value['scope'])
        duplicate = previous == {'sequence': value['sequence'], 'manifest': proof_id}
        if not duplicate:
            require(value['sequence'] == previous['sequence'] + 1 and value['previous'] == previous['manifest'],
                    'recovery sequence conflict or stale predecessor')
            db.execute('INSERT INTO recovery VALUES (?,?,?,?,?)',
                       (policy.network, value['scope'], value['sequence'], proof_id, evidence))
        db.commit()
    return {'sequence': value['sequence'], 'manifest': proof_id, 'witnesses': voters, 'duplicate': duplicate}


def register(sub):
    cmds = sub.add_parser('recovery-witness', help='local Oxygen recovery evidence ledger').add_subparsers(
        dest='witness_action',required=True)
    for name in ('head','admit','manifest-id'):
        cmd = cmds.add_parser(name)
        cmd.add_argument('--network', required=True)
        if name in ('head','admit'):
            cmd.add_argument('--state', required=True, type=Path)
        if name == 'head':
            cmd.add_argument('--scope', required=True)
        else:
            cmd.add_argument('--manifest', required=True, type=Path)
        if name == 'admit':
            cmd.add_argument('--trust', required=True, type=Path)
            cmd.add_argument('--receipts', required=True, type=Path)


def execute(args):
    from .pq_cli import read_json
    if args.witness_action == 'head':
        return head(args.state, Policy(args.network, 1, 'PQ High'), args.scope)
    value = read_json(args.manifest)
    canonical = manifest(args.network,value['scope'],value['sequence'],value['previous'],value['checkpoint'])
    require(canonical == value, 'unrecognized recovery manifest')
    if args.witness_action == 'manifest-id':
        from .protocol import encoded
        signing = encoded({'schema':'ziokt.oxygen.recovery-rehearsal.exp1','checkpoint':manifest_id(canonical)})
        return {'manifest': manifest_id(canonical), 'signing_payload': signing.decode()}
    trust = read_json(args.trust,private=True)
    require(set(trust) == {'epoch','quorum','witnesses'}, 'exact locally pinned recovery trust required')
    policy = Policy(args.network,trust['epoch'],'PQ High')
    witnesses = {identity:Credential(**credential) for identity,credential in trust['witnesses'].items()}
    return admit(args.state,policy,value,witnesses,trust['quorum'],read_json(args.receipts))
