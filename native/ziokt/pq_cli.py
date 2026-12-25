"""Local entry points for application credentials and private objects."""
from dataclasses import asdict
from pathlib import Path
import time

from .pq_policy import (Credential, MAX_DATA, PROFILES, SCOPES, Policy, PolicyStore,
                        create_credential, digest, keys, open_object, seal, sign, verify)
from .protocol import encoded, secure_read, strict_json


def read_json(path, maximum=1024 * 1024, private=None):
    return strict_json(secure_read(path, maximum, private=private), maximum, string_limit=maximum)


def write_json(path, data):
    from .cli import write_binary_exclusive
    write_binary_exclusive(path, encoded(data) + b'\n')


def pem(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode('ascii')


def load_private(raw):
    import sys
    hint = (f"PQ private key unavailable in {sys.executable}. "
            "Use the Ziokt security environment (cryptography==50.0.1 with ML-DSA/ML-KEM) "
            "or set ZIOKT_PQ_PATH before starting ziokt_host.py.")
    try:
        import cryptography
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError as exc:
        raise RuntimeError(hint) from exc
    try:
        return load_pem_private_key(raw, password=None)
    except UnsupportedAlgorithm as exc:
        raise RuntimeError(f"{hint} Loaded cryptography {cryptography.__version__}. "
                           "Check the key type if the runtime is current.") from exc


def register(sub):
    parser = sub.add_parser('pq-security', help='scoped credentials, policy and private objects')
    commands = parser.add_subparsers(dest='pq_op', required=True)
    fields = {
        'credential': ('public', 'private'), 'kem-key': ('public', 'private'),
        'sign': ('credential', 'private', 'input', 'output'),
        'verify': ('credential', 'input', 'proof'),
        'seal': ('public', 'input', 'output'), 'open': ('private', 'input', 'output'),
        'policy-apply': ('root', 'state', 'input', 'proof'),
        'policy-status': ('root', 'state'),
        'policy-verify': ('root', 'state', 'credential', 'input', 'proof'),
    }
    for name, paths in fields.items():
        command = commands.add_parser(name)
        for path in paths:
            command.add_argument('--' + path, required=True, type=Path)
        command.add_argument('--network', required=True)
        command.add_argument('--profile', choices=PROFILES, default='PQ Standard')
        command.add_argument('--epoch', type=int, default=1)
        if name in {'credential', 'verify', 'seal', 'open', 'policy-verify'}:
            command.add_argument('--scope', choices=sorted(SCOPES), required=True)
        if name == 'credential':
            command.add_argument('--subject', required=True)
            command.add_argument('--expires', required=True, type=int)
        if name in {'seal', 'open'}:
            command.add_argument('--object-id', required=True)
        if name == 'seal':
            command.add_argument('--pin', required=True)
        if name in {'sign', 'verify', 'policy-verify'}:
            command.add_argument('--operation', required=True)


def execute(args):
    from .cli import write_binary_exclusive
    policy = Policy(args.network, args.epoch, args.profile)
    op = args.pq_op
    if op == 'credential':
        credential, pq, classical = create_credential(policy, args.scope, args.subject, int(time.time()), args.expires)
        write_json(args.private, {'pq': pem(pq), 'classical': pem(classical) if classical else None})
        write_json(args.public, asdict(credential))
        return {'credential_id': credential.id}
    if op == 'kem-key':
        _, _, mlkem = keys()
        private = getattr(mlkem, f'MLKEM{policy.suite()[1]}PrivateKey').generate()
        public = private.public_key().public_bytes_raw()
        write_binary_exclusive(args.private, pem(private).encode('ascii'))
        write_binary_exclusive(args.public, public)
        return {'pin': digest(public)}
    if op in {'sign', 'verify', 'policy-verify'}:
        credential = Credential(**read_json(args.credential))
        raw = secure_read(args.input, MAX_DATA, private=None)
        if op == 'sign':
            private = read_json(args.private, private=True)
            pq = load_private(private['pq'].encode())
            traditional = load_private(private['classical'].encode()) if private['classical'] else None
            write_json(args.output, sign(policy, credential, args.operation, raw, pq, traditional))
            return {'credential_id': credential.id}
        proof = read_json(args.proof)
        if op == 'verify':
            verified = verify(policy, credential, args.operation, raw, proof, expected_scope=args.scope)
        else:
            verified = PolicyStore(args.state, policy, Credential(**read_json(args.root))).authorize(
                credential, args.operation, raw, proof, expected_scope=args.scope)
        return {'verified': verified}
    if op in {'policy-apply', 'policy-status'}:
        store = PolicyStore(args.state, policy, Credential(**read_json(args.root)))
        if op == 'policy-apply':
            return asdict(store.apply(read_json(args.input), read_json(args.proof)))
        current, revoked = store.current()
        return {'policy': asdict(current), 'revoked': sorted(revoked)}
    if op == 'seal':
        _, _, mlkem = keys()
        public_type = getattr(mlkem, f'MLKEM{policy.suite()[1]}PublicKey')
        public = public_type.from_public_bytes(secure_read(args.public, 2048, private=None))
        raw = secure_read(args.input, MAX_DATA, private=None)
        write_json(args.output, seal(policy, args.scope, args.object_id, public, args.pin, raw))
    else:
        private = load_private(secure_read(args.private, 16384, private=True))
        raw = open_object(policy, args.scope, args.object_id, private, read_json(args.input, 2 * MAX_DATA + 8192))
        write_binary_exclusive(args.output, raw)
    return {'output': str(args.output)}
