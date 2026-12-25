"""Experimental two-custodian recovery for private objects."""
import os

from .pq_policy import digest, open_object, require, seal


def split_recovery(policy, object_id, recipients, payload):
    """Encrypt a fresh AEAD key under two organizationally separate custodians."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from .protocol import encoded
    require(type(payload) is bytes and len(payload) <= 64 * 1024 * 1024, 'invalid recovery payload')
    (first, first_pin), (second, second_pin) = recipients
    require(first_pin != second_pin, 'separate custodians required')
    key, share = os.urandom(32), os.urandom(32)
    other = bytes(a ^ b for a, b in zip(key, share))
    nonce = os.urandom(12)
    context = {'schema': 'ziokt.oxygen.split-recovery.exp1', 'network': policy.network,
               'object': object_id, 'recipients': [first_pin, second_pin]}
    ciphertext = AESGCM(key).encrypt(nonce, payload, encoded(context))
    binding = digest(encoded(context) + nonce + ciphertext)
    return {
        'context': context, 'nonce': nonce, 'ciphertext': ciphertext,
        'shares': [seal(policy, 'migration', binding + '.1', first, first_pin, share),
                   seal(policy, 'migration', binding + '.2', second, second_pin, other)],
    }


def reveal_share(policy, object_id, private, envelope, index):
    """Each custodian may decrypt their own share without seeing the other key."""
    from .protocol import encoded
    require(type(index) is int and index in (0, 1), 'invalid recovery share index')
    context = envelope['context']
    require(context['network'] == policy.network and context['object'] == object_id
            and context['schema'] == 'ziokt.oxygen.split-recovery.exp1', 'wrong recovery context')
    require(digest(private.public_key().public_bytes_raw()) == context['recipients'][index],
            'wrong recovery custodian')
    binding = digest(encoded(context) + envelope['nonce'] + envelope['ciphertext'])
    return open_object(policy, 'migration', binding + f'.{index + 1}', private, envelope['shares'][index])


def combine_shares(policy, object_id, envelope, first, second):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from .protocol import encoded
    context = envelope['context']
    require(context['network'] == policy.network and context['object'] == object_id
            and context['schema'] == 'ziokt.oxygen.split-recovery.exp1', 'wrong recovery context')
    require(type(first) is bytes and type(second) is bytes and len(first) == len(second) == 32,
            'two complete shares required')
    key = bytes(a ^ b for a, b in zip(first, second))
    try:
        return AESGCM(key).decrypt(envelope['nonce'], envelope['ciphertext'], encoded(context))
    except InvalidTag as error:
        raise ValueError('recovery shares do not match this private object') from error


def register(sub):
    from pathlib import Path
    commands = sub.add_parser('split-recovery', help='experimental two-custodian recovery').add_subparsers(
        dest='recovery_op', required=True)
    for op, fields in (
        ('split', ('input', 'first-key', 'second-key', 'output')),
        ('reveal', ('input', 'private', 'output')),
        ('combine', ('input', 'first-share', 'second-share', 'output')),
        ('verify', ('input', 'first-share', 'second-share')),
    ):
        cmd = commands.add_parser(op)
        for field in fields:
            cmd.add_argument('--' + field, type=Path, required=True)
        cmd.add_argument('--network', required=True)
        cmd.add_argument('--object-id', required=True)
        if op == 'split':
            cmd.add_argument('--first-pin', required=True)
            cmd.add_argument('--second-pin', required=True)
        elif op == 'reveal':
            cmd.add_argument('--index', type=int, choices=(1, 2), required=True)


def execute(args):
    from .cli import write_binary_exclusive
    from .pq_cli import load_private, read_json, write_json
    from .pq_policy import MAX_DATA, Policy, from_hex, keys
    from .protocol import secure_read
    policy = Policy(args.network, 1, 'PQ High')
    if args.recovery_op == 'split':
        _, _, mlkem = keys()
        recipients = [(mlkem.MLKEM1024PublicKey.from_public_bytes(secure_read(path, 2048, private=None)), pin)
                      for path, pin in ((args.first_key, args.first_pin), (args.second_key, args.second_pin))]
        envelope = split_recovery(policy, args.object_id, recipients, secure_read(args.input, MAX_DATA, private=None))
        envelope['ciphertext'] = envelope['ciphertext'].hex()
        envelope['nonce'] = envelope['nonce'].hex()
        write_json(args.output, envelope)
    else:
        envelope = read_json(args.input, 2 * MAX_DATA + 32768)
        envelope['nonce'] = from_hex(envelope['nonce'], 12)
        envelope['ciphertext'] = from_hex(envelope['ciphertext'], MAX_DATA + 16)
        if args.recovery_op == 'reveal':
            private = load_private(secure_read(args.private, 16384, private=True))
            output = reveal_share(policy, args.object_id, private, envelope, args.index - 1)
        else:
            shares = [secure_read(path, 32) for path in (args.first_share, args.second_share)]
            output = combine_shares(policy, args.object_id, envelope, *shares)
            if args.recovery_op == 'verify':
                return {'verified': True, 'object': args.object_id}
        write_binary_exclusive(args.output, output)
    return {'output': str(args.output), 'experimental': True}


def verify_rehearsal(policy, checkpoint, expected_witnesses, quorum, receipts, *, now=None):
    """Require independent, locally pinned witnesses for an experimental recovery rehearsal."""
    from .pq_policy import verify
    from .protocol import encoded
    require(type(quorum) is int and 2 <= quorum <= len(expected_witnesses) <= 32,
            'bounded independent witness quorum required')
    require(type(receipts) is dict and len(receipts) <= len(expected_witnesses), 'invalid witness receipts')
    pinned = set()
    for identity, credential in expected_witnesses.items():
        require(identity == credential.id and credential.scope == 'migration'
                and credential.network == policy.network and credential.pq not in pinned,
                'witness credentials must use distinct, locally pinned PQ keys')
        pinned.add(credential.pq)
    require(type(checkpoint) is str and len(checkpoint) == 96
            and all(char in '0123456789abcdef' for char in checkpoint), 'expected SHA-384 checkpoint digest')
    raw = encoded({'schema': 'ziokt.oxygen.recovery-rehearsal.exp1', 'checkpoint': checkpoint})
    verified = []
    for identity, proof in receipts.items():
        require(identity in expected_witnesses, 'unrecognized recovery witness')
        verified.append(verify(policy, expected_witnesses[identity], 'rehearse-recovery', raw, proof,
                               expected_scope='migration', now=now))
    require(len(verified) >= quorum, 'insufficient recovery witnesses')
    return sorted(verified)
