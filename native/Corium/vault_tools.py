#!/usr/bin/env python3
"""Create, review, sign and transport policy vault proposals offline."""
import argparse
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import bridge_assets as B
import settlement_assets as T
import title_tools as Keys
import vault_policy as V

REQUEST = 'corium.vault-signing-request.v1'
KIT = 'corium.vault-public-backup.v1'


def scope(pin):
    return {'network_id': pin['network'], 'chain_id': pin['chain_id']}


def subject(pin, receipt):
    title = T.verify_proof(receipt, pin)
    state = title['state']
    B.require(V.is_policy(state['location']), 'policy vault receipt required')
    return title


def public_backup(pin, receipt, successors):
    title = subject(pin, receipt)
    genesis = title['state']['location']['genesis']
    expected = {genesis[role]['target'] for role in ('recovery', 'inheritance') if genesis[role] is not None}
    B.require(type(successors) is list and len(successors) == len(expected), 'complete vault successor descriptions required')
    locations = {}
    for location in successors:
        T.validate_location(location, pin['chain_id'])
        B.require(location['kind'] == 'vault' and location['id'] in expected and location['id'] not in locations,
                  'vault backup successor commitment')
        locations[location['id']] = location
    return {'schema': KIT, 'state_id': title['state_id'], 'receipt': receipt,
            'successors': [locations[identity] for identity in sorted(locations)]}


def make_request(pin, title_receipt, role, action):
    title = subject(pin, title_receipt)
    state = title['state']
    body = {'schema': V.PROPOSAL, 'settlement': state['settlement'], 'asset_id': state['asset_id'],
            'input_state': title['state_id'], 'vault_id': state['location']['id'], 'role': role,
            'salt': secrets.token_hex(32), 'action': action}
    request = {'schema': REQUEST, 'kind': 'prepare', 'title': title_receipt, 'body': body, 'proposal': None}
    review(pin, request)
    return request


def make_cancel(pin, title_receipt, proposal_receipt, role, freeze):
    record = T.verify_vault_proof(proposal_receipt, pin)['state']
    proposal = record['proposal']
    body = {'schema': V.CANCEL, 'settlement': proposal['settlement'], 'asset_id': proposal['asset_id'],
            'input_state': proposal['input_state'], 'proposal_id': V.proposal_id(proposal),
            'role': role, 'freeze_blocks': freeze}
    request = {'schema': REQUEST, 'kind': 'cancel', 'title': title_receipt, 'body': body, 'proposal': proposal_receipt}
    review(pin, request)
    return request


def review(pin, request):
    B.exact(request, 'schema kind title body proposal')
    B.require(request['schema'] == REQUEST and request['kind'] in ('prepare', 'cancel'), 'vault signing request schema')
    title = subject(pin, request['title'])
    state, body = title['state'], request['body']
    if request['kind'] == 'prepare':
        B.require(request['proposal'] is None, 'vault prepare receipt scope')
        result = T.vault_next(state, body)
        group = state['location']['genesis'][body['role']]
        return group, 'vault/prepare', {'body': body, 'next_state_id': T.state_id(result),
                                        'checkpoint_height': title['checkpoint_height'], 'threshold': group['threshold']}
    proof = T.verify_vault_proof(request['proposal'], pin)
    record = proof['state']
    B.require(record['status'] == 'pending', 'vault pending proposal receipt required')
    T.vault_next(state, record['proposal'])
    group = T.vault_cancel_group(state, record, body)
    return group, 'vault/cancel', {'body': body, 'checkpoint_height': proof['checkpoint_height'],
                                   'threshold': group['threshold']}


def checked_vote(pin, request, vote):
    group, domain, _ = review(pin, request)
    V.votes(group, [vote], domain, request['body'], complete=False)
    return vote


def merge(pin, request, approvals):
    group, domain, _ = review(pin, request)
    for vote in approvals:
        B.exact(vote, 'public_key signature')
    approvals = sorted(approvals, key=lambda vote: B.digest(vote['public_key']))
    V.votes(group, approvals, domain, request['body'])
    field = 'proposal' if request['kind'] == 'prepare' else 'cancellation'
    return {**scope(pin), field: request['body'], 'approvals': approvals}


def pkcs11_vote(pin, request, public, module, key_id, token_label=None):
    group, domain, _ = review(pin, request)
    B.require(B.digest(public) in group['keys'], 'vault signer outside this role')
    B.require(type(key_id) is str and re.fullmatch('(?:[a-fA-F0-9]{2}){1,64}', key_id), 'PKCS#11 object ID')
    B.require(token_label is None or (1 <= len(token_label) <= 32 and not token_label.startswith('-')),
              'PKCS#11 token label')
    B.require(Path(module).is_absolute(), 'absolute PKCS#11 module path required')
    module_path = Path(module).resolve(strict=True)
    B.require(module_path.is_file(), 'regular PKCS#11 module required')
    executable = shutil.which('pkcs11-tool')
    B.require(executable, 'OpenSC pkcs11-tool required')
    with tempfile.TemporaryDirectory(prefix='corium-vault-sign.') as directory:
        message, signature = Path(directory) / 'message', Path(directory) / 'signature'
        message.write_bytes(B.signing_bytes(domain, request['body']))
        arguments = [executable, '--module', str(module_path), '--sign', '--mechanism', 'EDDSA',
                     '--id', key_id, '--login', '--input-file', str(message), '--output-file', str(signature)]
        if token_label:
            arguments.extend(['--token-label', token_label])
        subprocess.run(arguments, stdout=subprocess.DEVNULL, check=True, timeout=120)
        raw = Keys.read_bounded(signature, 64)
        B.require(len(raw) == 64, 'raw 64-byte Ed25519 signature required')
    return checked_vote(pin, request, {'public_key': public, 'signature': raw.hex()})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    commands = {
        'init': ('trust', 'policy'), 'identity': ('trust', 'location'),
        'proposal': ('trust', 'title', 'role', 'action'),
        'cancel': ('trust', 'title', 'receipt', 'role', 'freeze_blocks'),
        'review': ('trust', 'request'), 'message': ('trust', 'request'),
        'vote': ('trust', 'request', 'key'),
        'attach': ('trust', 'request', 'public_key', 'signature'),
        'pkcs11-vote': ('trust', 'request', 'public_key', 'module', 'key_id'),
        'merge': ('trust', 'request', 'votes'),
        'execute-plan': ('trust', 'receipt'), 'verify-proposal': ('trust', 'receipt'),
        'backup': ('trust', 'title', 'successors'), 'open-backup': ('trust', 'backup'),
    }
    for name, fields in commands.items():
        command = sub.add_parser(name)
        for field in fields:
            if field == 'votes':
                command.add_argument(field, nargs='+')
            elif field == 'successors':
                command.add_argument(field, nargs='*')
            elif field == 'freeze_blocks':
                command.add_argument(field, type=int)
            else:
                command.add_argument(field)
        if name == 'pkcs11-vote':
            command.add_argument('--token-label')
    args = parser.parse_args(argv)
    read = Keys.read_json
    try:
        pin = T.trust_pin(read(args.trust))
        name = args.command
        if name == 'init':
            roles = read(args.policy)
            B.exact(roles, 'spend recovery inheritance veto')
            result = T.vault_location(dict(roles, schema=V.SCHEMA, settlement=pin['chain_id'], salt=secrets.token_hex(32)))
        elif name == 'identity':
            location = T.validate_location(read(args.location), pin['chain_id'])
            B.require(location['kind'] == 'vault', 'vault location required')
            result = {'vault_id': location['id'], 'owner': T.vault_controller(location)}
        elif name == 'proposal':
            result = make_request(pin, read(args.title), args.role, read(args.action))
        elif name == 'cancel':
            result = make_cancel(pin, read(args.title), read(args.receipt), args.role, args.freeze_blocks)
        elif name in {'execute-plan', 'verify-proposal'}:
            result = T.verify_vault_proof(read(args.receipt), pin)
            if name == 'execute-plan':
                record = result['state']
                B.require(record['status'] == 'pending', 'vault pending proposal receipt required')
                result = dict(scope(pin), proposal_id=V.proposal_id(record['proposal']))
        elif name == 'backup':
            B.require(len(args.successors) <= 2, 'vault backup successor budget')
            result = public_backup(pin, read(args.title), [read(filename) for filename in args.successors])
        elif name == 'open-backup':
            backup = read(args.backup)
            B.exact(backup, 'schema state_id receipt successors')
            B.require(backup == public_backup(pin, backup['receipt'], backup['successors']), 'vault backup integrity')
            result = dict(subject(pin, backup['receipt']), successors=backup['successors'])
        else:
            request = read(args.request)
            _, domain, summary = review(pin, request)
            if name == 'review':
                result = summary
            elif name == 'message':
                sys.stdout.buffer.write(B.signing_bytes(domain, request['body']))
                return 0
            elif name == 'vote':
                key = Keys.load_key(args.key, Keys.password('Key passphrase: '))
                result = checked_vote(pin, request, V.sign(key, domain, request['body']))
            elif name == 'attach':
                raw = Keys.read_bounded(args.signature, 64)
                B.require(len(raw) == 64, 'raw 64-byte Ed25519 signature required')
                result = checked_vote(pin, request, {'public_key': args.public_key, 'signature': raw.hex()})
            elif name == 'pkcs11-vote':
                result = pkcs11_vote(pin, request, args.public_key, args.module, args.key_id, args.token_label)
            else:
                B.require(len(args.votes) <= V.MAX_KEYS, 'vault approval budget')
                result = merge(pin, request, [read(filename, 4096) for filename in args.votes])
        print(B.encoded(result).decode())
    except (OSError, ValueError, TypeError, KeyError, EOFError, subprocess.SubprocessError, Keys.getpass.GetPassWarning) as error:
        print(f'vault tools: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
