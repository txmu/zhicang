#!/usr/bin/env python3
"""Create local title keys, verify receipts and build offline vault journals."""
import argparse
import getpass
import os
import secrets
import stat
import sys
import warnings

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import bridge_assets as B
import settlement_assets as T
import vault_policy as V

JOURNAL = 'corium.title-vault-journal.v1'


def read_bounded(path, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as file:
        before = os.fstat(file.fileno())
        B.require(stat.S_ISREG(before.st_mode) and before.st_size <= limit, 'bounded regular file required')
        if private:
            B.require(before.st_uid == os.getuid() and not before.st_mode & 0o077, 'private key must be owned and private')
        raw = file.read(limit + 1)
        after = os.fstat(file.fileno())
        B.require(len(raw) == before.st_size and (before.st_mtime_ns, before.st_ctime_ns)
                  == (after.st_mtime_ns, after.st_ctime_ns), 'input file changed')
        return raw


def read_json(path, limit=131072):
    return B.DNA.loads(read_bounded(path, limit).decode(), limit)


def password(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        value = getpass.getpass(prompt).encode()
    B.require(value, 'nonempty passphrase required')
    return value


def key_address(key):
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return {'owner': T.owner_id(public), 'public_key': public}


def create_key(path, secret):
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(secret))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
    except BaseException:
        os.unlink(path)
        raise
    return key_address(key)


def load_key(path, secret):
    key = serialization.load_pem_private_key(read_bounded(path, 16384, private=True), secret)
    B.require(isinstance(key, Ed25519PrivateKey), 'encrypted Ed25519 key required')
    return key


def make_pin(status, epoch=0, remote=None):
    B.require(status['schema'] == 'corium.bridge-status.v1', 'bridge status schema')
    if remote is None:
        pin = {field: status[field] for field in ('chain_id', 'network', 'genesis', 'validators')}
        pin.update(epoch=epoch, height=0, block_hash=status['genesis_block'], state_root=B.ZERO)
    else:
        client = next((client for client in status['bridge_clients'] if client['chain_id'] == B.digest(remote)), None)
        B.require(client and not client['paused'], 'active settlement client required')
        pin = {field: client[field] for field in ('chain_id', 'network', 'genesis', 'epoch', 'height', 'block_hash', 'state_root')}
        pin['validators'] = B.DNA.loads(client['validators'])
    pin['schema'] = T.TRUST
    return T.trust_pin(pin)


def vault_open(location, receipt, pin):
    state = T.verify_proof(receipt, pin)['state']
    B.require(location['kind'] == 'vault' and state['location'] == location, 'vault receipt must match local genesis')
    B.require(not V.is_policy(location), 'policy vault uses vault_tools.py')
    return {'schema': JOURNAL, 'receipt': receipt, 'steps': []}


def vault_state(journal, pin):
    B.exact(journal, 'schema receipt steps')
    B.require(journal['schema'] == JOURNAL and type(journal['steps']) is list, 'vault journal schema')
    base = T.verify_proof(journal['receipt'], pin)['state']
    B.require(base['location']['kind'] == 'vault', 'vault journal requires a settled vault receipt')
    return T.apply_steps(base, journal['steps']) if journal['steps'] else base


def vault_append(journal, pin, key, location, owner):
    state = vault_state(journal, pin)
    B.require(state['location'] == journal['receipt']['event']['location'], 'vault journal already leaves its vault')
    B.require(len(journal['steps']) < T.MAX_STEPS, 'vault journal full; settle and refresh the receipt')
    return dict(journal, steps=journal['steps'] + [T.sign_move(key, state, location, owner)])


def vault_export(journal, pin):
    vault_state(journal, pin)
    B.require(journal['steps'], 'vault journal has no authorizations')
    return {'network_id': pin['network'], 'chain_id': pin['chain_id'], 'steps': journal['steps']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    commands = {
        'keygen': ('key',), 'key-address': ('key',),
        'vault-init': ('settlement', 'controller'), 'chain-location': ('chain',),
        'trust-pin': ('status',), 'verify': ('receipt', 'trust'),
        'register-plan': ('trust', 'seal'),
        'claim-offer': ('trust', 'kind', 'native_id', 'nonce'),
        'note-offer': ('trust', 'series', 'index'),
        'note-identity': ('trust', 'series', 'index'),
        'accept-offer': ('trust', 'operation', 'offer', 'key'),
        'redeem-plan': ('receipt', 'trust', 'key', 'receipt_digest'),
        'move-plan': ('receipt', 'trust', 'key', 'location'),
        'vault-open': ('location', 'receipt', 'trust'),
        'vault-append': ('journal', 'trust', 'key', 'location'),
        'vault-export': ('journal', 'trust'),
    }
    for action, fields in commands.items():
        command = sub.add_parser(action)
        for field in fields:
            if field in {'nonce', 'index'}:
                command.add_argument(field, type=int)
            elif field == 'operation':
                command.add_argument(field, choices=tuple(T.OFFER_FIELDS))
            else:
                command.add_argument(field)
        if action in {'move-plan', 'vault-append'}:
            command.add_argument('--owner', help='destination owner commitment; defaults to current signing key')
        if action == 'trust-pin':
            option = command.add_mutually_exclusive_group()
            option.add_argument('--epoch', type=int, default=0)
            option.add_argument('--remote', help='read an established settlement client from the status')
    args = parser.parse_args(argv)
    try:
        pin = T.trust_pin(read_json(args.trust)) if hasattr(args, 'trust') else None
        scope = {'network_id': pin['network'], 'chain_id': pin['chain_id']} if pin else None
        if args.action == 'keygen':
            secret = password('New key passphrase: ')
            B.require(secret == password('Repeat key passphrase: '), 'passphrases differ')
            result = create_key(args.key, secret)
        elif args.action == 'key-address':
            result = key_address(load_key(args.key, password('Key passphrase: ')))
        elif args.action == 'vault-init':
            result = T.vault_location(dict(schema=T.VAULT, settlement=args.settlement,
                                           salt=secrets.token_hex(32), controller=args.controller))
        elif args.action == 'chain-location':
            result = {'kind': 'chain', 'id': B.digest(args.chain)}
        elif args.action == 'trust-pin':
            result = make_pin(read_json(args.status, 8 * 1024 * 1024), args.epoch, args.remote)
        elif args.action == 'verify':
            result = T.verify_proof(read_json(args.receipt), pin)
        elif args.action == 'register-plan':
            seal = read_json(args.seal)
            B.exact(seal, 'checkpoint event path')
            event = B.event_body(seal['event'])
            B.require(event['type'] == 'seal' and event['destination'] == pin['chain_id'],
                      'seal must designate this settlement chain')
            result = dict(scope, packet=seal)
        elif args.action == 'claim-offer':
            result = T.check_offer('bridge_title_claim', dict(scope, asset_kind=args.kind,
                                                            native_id=args.native_id, nonce=args.nonce))
        elif args.action in {'note-offer', 'note-identity'}:
            series = read_json(args.series)
            result = T.check_offer('bridge_note_issue', dict(scope, series=series, index=args.index))
            if args.action == 'note-identity':
                edition = T.note_edition(pin['network'], series, args.index)
                native = B.edition_id(edition)
                asset = B.hashed('asset', {'origin': pin['chain_id'], 'kind': 'zkc', 'native_id': native})
                result = {'series_id': T.series_id(series), 'edition_id': native, 'asset_id': asset, 'edition': edition}
        elif args.action == 'accept-offer':
            offer = T.check_offer(args.operation, read_json(args.offer))
            B.require(all(offer[field] == value for field, value in scope.items()), 'offer belongs to a different settlement')
            key = load_key(args.key, password('Key passphrase: '))
            result = T.sign_acceptance(key, args.operation, offer)
        elif args.action == 'redeem-plan':
            state = T.verify_proof(read_json(args.receipt), pin)['state']
            key = load_key(args.key, password('Key passphrase: '))
            result = dict(scope, authorization=T.sign_redemption(key, state, args.receipt_digest))
        elif args.action == 'vault-open':
            result = vault_open(read_json(args.location), read_json(args.receipt), pin)
        elif args.action == 'vault-export':
            result = vault_export(read_json(args.journal), pin)
        else:
            location = T.validate_location(read_json(args.location), pin['chain_id'])
            key = load_key(args.key, password('Key passphrase: '))
            default_owner = T.vault_controller(location) if V.is_policy(location) else key_address(key)['owner']
            owner = args.owner or default_owner
            if args.action == 'move-plan':
                state = T.verify_proof(read_json(args.receipt), pin)['state']
                result = dict(scope, steps=[T.sign_move(key, state, location, owner)])
            else:
                result = vault_append(read_json(args.journal), pin, key, location, owner)
        print(B.encoded(result).decode())
    except (OSError, ValueError, TypeError, KeyError, EOFError, getpass.GetPassWarning) as error:
        print(f'title tools: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
