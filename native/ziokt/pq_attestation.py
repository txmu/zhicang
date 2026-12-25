"""Optional offline ML-DSA attestation for immutable recovery/checkpoint bytes.
Does not replace native consensus, event signatures, or recovery validation.
"""
import base64
import binascii
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

from .protocol import ProtocolError, encoded, secure_read, strict_json

MAX_ARTIFACT = 65 * 1024 * 1024
MAX_ENVELOPE = 16384
SIZES = {'ML-DSA-65': 3309, 'ML-DSA-87': 4627}
SCHEMA = 'ziokt.pq-checkpoint.v1'
DOMAIN = b'Ziokt/PQ-Checkpoint/v1\x00'
PURPOSES = ('migration-seal', 'migration-checkpoint', 'continuity', 'phoenix', 'exodus', 'liquid-checkpoint', 'content-manifest', 'carbon-net-profile')


def fail(message):
    raise ProtocolError('PQ_ATTESTATION', message)


def openssl(*args):
    # Only the local trusted installation is used; no archive-supplied providers.
    env = {k: v for k, v in os.environ.items() if not k.startswith('OPENSSL_')}
    env['OPENSSL_CONF'] = os.devnull
    try:
        proc = subprocess.run(['openssl', *map(str, args)], env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        fail('local OpenSSL ML-DSA provider unavailable or timed out')
    if proc.returncode:
        fail('OpenSSL operation failed; ML-DSA support and valid keys/signatures required')
    return proc.stdout


def public_info(public, root):
    pem = secure_read(public, 32768, private=None)
    path = root / 'public.pem'
    path.write_bytes(pem)
    der = openssl('pkey', '-pubin', '-in', path, '-outform', 'DER')
    (root / 'public.der').write_bytes(der)
    lines = openssl('asn1parse', '-inform', 'DER', '-in', root / 'public.der').decode().splitlines()
    oids = [line.split(':')[-1].strip().lower().removeprefix('id-').upper() for line in lines if 'OBJECT' in line]
    if len(oids) != 1 or oids[0] not in SIZES:
        fail('expected ML-DSA-65 or ML-DSA-87 public key')
    return path, oids[0], hashlib.sha256(der).hexdigest()


def statement(raw, purpose, alg, fingerprint):
    if purpose not in PURPOSES:
        fail('unknown checkpoint purpose')
    return {'schema': SCHEMA, 'purpose': purpose, 'algorithm': alg,
            'fingerprint': fingerprint, 'sha384': hashlib.sha384(raw).hexdigest(), 'size': len(raw)}


def verify(raw, purpose, public, fingerprint, envelope):
    if not isinstance(fingerprint, str) or not re.fullmatch('[0-9a-f]{64}', fingerprint):
        fail('independently pinned SHA-256 SPKI fingerprint required')
    if not 0 < len(raw) <= MAX_ARTIFACT:
        fail('checkpoint size outside budget')
    with tempfile.TemporaryDirectory(prefix='ziokt-pq-verify-') as temp:
        root = Path(temp)
        key, alg, actual = public_info(public, root)
        if actual != fingerprint:
            fail('pinned public key mismatch')
        expected = statement(raw, purpose, alg, actual)
        doc = strict_json(secure_read(envelope, MAX_ENVELOPE, private=None), limit=MAX_ENVELOPE)
        if not isinstance(doc, dict) or set(doc) != set(expected) | {'signature'} or any(doc[k] != v or type(doc[k]) is not type(v) for k,v in expected.items()):
            fail('checkpoint identity, purpose or digest mismatch')
        try:
            sig = base64.b64decode(doc['signature'], validate=True)
        except (TypeError, ValueError, binascii.Error):
            fail('invalid signature encoding')
        if len(sig) != SIZES[alg]:
            fail('invalid signature length')
        (root / 'message').write_bytes(DOMAIN + encoded(expected))
        (root / 'signature').write_bytes(sig)
        openssl('pkeyutl', '-verify', '-pubin', '-inkey', key, '-rawin', '-in', root / 'message', '-sigfile', root / 'signature')
        return expected


def sign(raw, purpose, private, public, output):
    from .cli import write_binary_exclusive
    if not 0 < len(raw) <= MAX_ARTIFACT:
        fail('checkpoint size outside budget')
    with tempfile.TemporaryDirectory(prefix='ziokt-pq-sign-') as temp:
        root = Path(temp)
        _, alg, fingerprint = public_info(public, root)
        expected = statement(raw, purpose, alg, fingerprint)
        secret = root / 'secret.pem'
        write_binary_exclusive(secret, secure_read(private, 32768))
        (root / 'message').write_bytes(DOMAIN + encoded(expected))
        sig = openssl('pkeyutl', '-sign', '-inkey', secret, '-rawin', '-in', root / 'message')
        document = encoded({**expected, 'signature': base64.b64encode(sig).decode('ascii')}) + b'\n'
        trial = root / 'attestation.json'
        trial.write_bytes(document)
        verify(raw, purpose, public, fingerprint, trial)
        write_binary_exclusive(output, document)
        return expected


def register(subparsers):
    parser = subparsers.add_parser('pq-attest', help='offline ML-DSA checkpoint attestation')
    commands = parser.add_subparsers(dest='pq_action', required=True)
    for name in ('sign', 'verify'):
        cmd = commands.add_parser(name)
        cmd.add_argument('artifact', type=Path)
        cmd.add_argument('--purpose', required=True, choices=PURPOSES)
        cmd.add_argument('--public-key', required=True, type=Path)
        if name == 'sign':
            cmd.add_argument('--private-key', required=True, type=Path)
            cmd.add_argument('--output', required=True, type=Path)
        else:
            cmd.add_argument('--fingerprint', required=True)
            cmd.add_argument('--signature', required=True, type=Path)


def execute(args):
    raw = secure_read(args.artifact, MAX_ARTIFACT, private=None)
    if args.pq_action == 'sign':
        return sign(raw, args.purpose, args.private_key, args.public_key, args.output)
    return verify(raw, args.purpose, args.public_key, args.fingerprint, args.signature)
