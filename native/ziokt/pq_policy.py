"""Domain-scoped application credentials and versioned private-object encryption."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
from dataclasses import asdict, dataclass
import hashlib
import os
import re
import sqlite3
import time

from .protocol import encoded, strict_json

SCOPES = frozenset({
    'social-identity', 'ziden', 'mail', 'etp', 'watchat', 'netnews', 'community',
    'nns', 'zdns', 'zsa', 'shadow6', 'zcr', 'policy', 'migration',
})
PROFILES = {
    'PQ Standard': (65, 768, True),
    'PQ High': (87, 1024, True),
    'PQ Emergency': (65, 768, False),
}
IDENTIFIER = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}\Z')
MAX_DATA = capacity("PQ_POLICY_MAX_DATA", 64 * 1024 * 1024)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identifier(value):
    require(type(value) is str and IDENTIFIER.fullmatch(value), 'invalid domain or identifier')
    return value


def digest(value):
    return hashlib.sha384(value).hexdigest()


def keys():
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem
    return ed25519, mldsa, mlkem


def from_hex(value, limit):
    require(type(value) is str and 0 < len(value) <= limit * 2 and len(value) % 2 == 0
            and re.fullmatch('[0-9a-f]+', value), 'invalid cryptographic field')
    return bytes.fromhex(value)


@dataclass(frozen=True)
class Policy:
    network: str
    epoch: int
    profile: str

    def __post_init__(self):
        identifier(self.network)
        require(type(self.epoch) is int and 1 <= self.epoch < 2**53, 'invalid policy epoch')
        require(type(self.profile) is str and self.profile in PROFILES, 'unknown native crypto profile')

    def suite(self):
        return PROFILES[self.profile]


@dataclass(frozen=True)
class Credential:
    network: str
    scope: str
    subject: str
    pq: str
    classical: str | None
    valid_from: int
    expires: int

    def __post_init__(self):
        identifier(self.network)
        identifier(self.subject)
        require(type(self.scope) is str and self.scope in SCOPES, 'unknown credential scope')
        from_hex(self.pq, 2592)
        if self.classical is not None:
            require(len(from_hex(self.classical, 32)) == 32, 'invalid Ed25519 public key')
        require(type(self.valid_from) is int and type(self.expires) is int
                and 0 <= self.valid_from < self.expires < 2**53, 'invalid credential lifetime')

    @property
    def id(self):
        return digest(b'Ziokt/PQ-Credential/v1\0' + encoded(asdict(self)))


def _message(policy, credential, operation, payload):
    identifier(operation)
    require(type(payload) is bytes and len(payload) <= MAX_DATA, 'payload outside size budget')
    require(credential.network == policy.network, 'credential belongs to another network')
    return b'Ziokt/PQ-Authorization/v1\0' + encoded({
        'policy': asdict(policy), 'credential': credential.id, 'scope': credential.scope,
        'operation': operation, 'sha384': digest(payload),
    })


def sign(policy, credential, operation, payload, pq_private, classical_private=None):
    _, mldsa, _ = keys()
    level, _, dual = policy.suite()
    require(isinstance(pq_private, getattr(mldsa, f'MLDSA{level}PrivateKey'))
            and pq_private.public_key().public_bytes_raw().hex() == credential.pq,
            'signing key does not match credential or policy')
    msg = _message(policy, credential, operation, payload)
    proof = {'pq': pq_private.sign(msg).hex()}
    if dual:
        require(classical_private is not None and
                classical_private.public_key().public_bytes_raw().hex() == credential.classical,
                'matching Ed25519 signing key required')
        proof['classical'] = classical_private.sign(msg).hex()
    return proof


def verify(policy, credential, operation, payload, proof, *, expected_scope, now=None):
    """The credential is supplied by the local relying authority."""
    from cryptography.exceptions import InvalidSignature
    ed25519, mldsa, _ = keys()
    now = int(time.time()) if now is None else now
    require(credential.scope == expected_scope and type(now) is int
            and credential.valid_from <= now < credential.expires, 'invalid credential scope or lifetime')
    level, _, dual = policy.suite()
    require(type(proof) is dict and set(proof) == ({'pq', 'classical'} if dual else {'pq'}),
            'proof does not satisfy local signature policy')
    msg = _message(policy, credential, operation, payload)
    try:
        getattr(mldsa, f'MLDSA{level}PublicKey').from_public_bytes(from_hex(credential.pq, 2592)).verify(
            from_hex(proof['pq'], 4627), msg)
        if dual:
            ed25519.Ed25519PublicKey.from_public_bytes(from_hex(credential.classical, 32)).verify(
                from_hex(proof['classical'], 64), msg)
    except InvalidSignature as error:
        raise ValueError('invalid PQ authorization signature') from error
    return credential.id


def create_credential(policy, scope, subject, valid_from, expires):
    ed25519, mldsa, _ = keys()
    level, _, dual = policy.suite()
    pq = getattr(mldsa, f'MLDSA{level}PrivateKey').generate()
    conventional = ed25519.Ed25519PrivateKey.generate() if dual else None
    credential = Credential(policy.network, scope, subject, pq.public_key().public_bytes_raw().hex(),
                            conventional.public_key().public_bytes_raw().hex() if dual else None,
                            valid_from, expires)
    return credential, pq, conventional


class PolicyStore:
    """Locally authorized, monotonic policy and revocation state for one network."""

    def __init__(self, path, root_policy, root_credential):
        require(root_credential.scope == 'policy' and root_policy.network == root_credential.network,
                'pinned policy authority must belong to this network')
        self.path = path
        self.root_policy = root_policy
        self.root = root_credential

    def _connect(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute('CREATE TABLE IF NOT EXISTS pq_policy (network TEXT PRIMARY KEY, '
                       'authority TEXT NOT NULL, epoch INTEGER NOT NULL, document BLOB NOT NULL)')
        except BaseException:
            db.close()
            raise
        return db

    def apply(self, document, proof, *, now=None):
        from contextlib import closing
        require(type(document) is dict and set(document) == {'policy', 'revoked'}, 'invalid policy update')
        require(type(document['policy']) is dict, 'invalid policy document')
        policy = Policy(**document['policy'])
        revoked = document['revoked']
        require(type(revoked) is list and len(revoked) <= 8192
                and all(type(x) is str and re.fullmatch('[0-9a-f]{96}', x) for x in revoked)
                and sorted(set(revoked)) == revoked, 'invalid revocation list')
        require(policy.network == self.root.network, 'policy update belongs to another network')
        raw = encoded(document)
        verify(self.root_policy, self.root, 'update', raw, proof, expected_scope='policy', now=now)
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT authority, epoch, document FROM pq_policy WHERE network=?',
                             (policy.network,)).fetchone()
            if row:
                require(row[0] == self.root.id, 'policy authority changed')
                if row[1] == policy.epoch and row[2] == raw:
                    return policy
                require(row[1] < policy.epoch, 'policy rollback or conflicting epoch')
                require(set(strict_json(row[2], MAX_DATA)['revoked']) <= set(revoked), 'cannot undo revocations')
            else:
                require(policy.epoch >= self.root_policy.epoch, 'policy below pinned epoch')
            db.execute('INSERT OR REPLACE INTO pq_policy VALUES (?, ?, ?, ?)',
                       (policy.network, self.root.id, policy.epoch, raw))
        return policy

    def current(self):
        from contextlib import closing
        with closing(self._connect()) as db:
            row = db.execute('SELECT authority, document FROM pq_policy WHERE network=?',
                             (self.root.network,)).fetchone()
        require(row is not None and row[0] == self.root.id, 'no active policy for the pinned authority')
        data = strict_json(row[1], MAX_DATA)
        return Policy(**data['policy']), frozenset(data['revoked'])

    def authorize(self, credential, operation, payload, proof, *, expected_scope, now=None):
        policy, revoked = self.current()
        require(credential.id not in revoked, 'credential revoked')
        return verify(policy, credential, operation, payload, proof, expected_scope=expected_scope, now=now)


def _object_parameters(policy, scope, object_id, recipient, kem_ciphertext):
    require(type(scope) is str and scope in SCOPES, 'unknown object scope')
    return {
        'schema': 'ziokt.pq-private-object.v1', 'network': policy.network, 'scope': scope,
        'object': identifier(object_id), 'kem': policy.suite()[1], 'recipient': recipient,
        'encapsulation': kem_ciphertext.hex(),
    }


def _object_key(shared, header):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(hashes.SHA384(), 32, b'Ziokt/Private-Object/v1', encoded(header)).derive(shared)


def seal(policy, scope, object_id, public, pin, plaintext):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _, _, mlkem = keys()
    require(type(plaintext) is bytes and len(plaintext) <= MAX_DATA, 'object outside size budget')
    require(isinstance(public, getattr(mlkem, f'MLKEM{policy.suite()[1]}PublicKey'))
            and digest(public.public_bytes_raw()) == pin, 'recipient pin or KEM policy mismatch')
    share, capsule = public.encapsulate()
    header = _object_parameters(policy, scope, object_id, pin, capsule)
    nonce = os.urandom(12)
    ciphertext = AESGCM(_object_key(share, header)).encrypt(nonce, plaintext, encoded(header))
    return {'header': header, 'nonce': nonce.hex(), 'ciphertext': ciphertext.hex()}


def open_object(policy, scope, object_id, private, envelope):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _, _, mlkem = keys()
    require(type(envelope) is dict and set(envelope) == {'header', 'nonce', 'ciphertext'}
            and type(envelope['header']) is dict, 'invalid private object')
    header = envelope['header']
    require(isinstance(private, getattr(mlkem, f'MLKEM{policy.suite()[1]}PrivateKey')), 'KEM policy mismatch')
    capsule = from_hex(header.get('encapsulation'), 1568)
    require(len(capsule) == (1088 if policy.suite()[1] == 768 else 1568), 'invalid encapsulation length')
    expected = _object_parameters(policy, scope, object_id, digest(private.public_key().public_bytes_raw()), capsule)
    require(encoded(header) == encoded(expected), 'private object context mismatch')
    nonce = from_hex(envelope['nonce'], 12)
    ciphertext = from_hex(envelope['ciphertext'], MAX_DATA + 16)
    require(len(nonce) == 12 and len(ciphertext) >= 16, 'invalid AEAD fields')
    try:
        return AESGCM(_object_key(private.decapsulate(capsule), expected)).decrypt(nonce, ciphertext, encoded(expected))
    except InvalidTag as error:
        raise ValueError('private object authentication failed') from error
