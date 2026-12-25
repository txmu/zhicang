"""Generate reviewable bridge plans and merge votes; no signing or submission."""
import argparse, json, sys
from pathlib import Path
import bridge_assets as B

def read(path):
    p = Path(path)
    B.require(p.stat().st_size <= 8 * 1024 * 1024, 'plan input budget')
    return B.DNA.loads(p.read_text(), 8 * 1024 * 1024)

def scope(s):
    return {'network_id': s['network'], 'chain_id': s['chain_id']}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='action', required=True)
    q = sub.add_parser('bootstrap')
    q.add_argument('local')
    q.add_argument('remote')
    q.add_argument('trust_until', type=int)
    q = sub.add_parser('admin')
    q.add_argument('local')
    q.add_argument('remote')
    q.add_argument('nonce', type=int)
    q.add_argument('trust_until', type=int)
    q.add_argument('paused', choices=('true', 'false'))
    q = sub.add_parser('lock')
    q.add_argument('local')
    q.add_argument('remote')
    q.add_argument('kind', choices=('zkn', 'zkc'))
    q.add_argument('native_id')
    q.add_argument('recipient')
    q.add_argument('nonce', type=int)
    for name in ('receive', 'cancel', 'unlock'):
        q = sub.add_parser(name)
        q.add_argument('local')
        q.add_argument('packet')
    for name in ('transfer', 'burn'):
        q = sub.add_parser(name)
        q.add_argument('local')
        q.add_argument('mapping_id')
        q.add_argument('recipient')
        q.add_argument('nonce', type=int)
    q = sub.add_parser('rotation')
    q.add_argument('source')
    q.add_argument('target')
    q.add_argument('--ttl', type=int, default=3600)
    q = sub.add_parser('wrap-rotation')
    q.add_argument('local')
    q.add_argument('rotation')
    q = sub.add_parser('merge')
    q.add_argument('document')
    q.add_argument('field', choices=('approvals', 'checkpoint.signatures', 'old_signatures', 'new_signatures'))
    q.add_argument('votes', nargs='+')
    a = p.parse_args(argv)
    if a.action == 'merge':
        result = read(a.document)
        parent = result
        parts = a.field.split('.')
        for key in parts[:-1]:
            parent = parent[key]
        votes = {v['id']: v for v in parent.get(parts[-1], [])}
        for filename in a.votes:
            v = read(filename)
            B.exact(v, 'id signature')
            B.require(v['id'] not in votes or votes[v['id']] == v, 'different votes from the same signer; choose one')
            votes[v['id']] = v
        parent[parts[-1]] = [votes[k] for k in sorted(votes)]
    elif a.action == 'rotation':
        s, t = (read(a.source), read(a.target))
        c = next((x for x in t['bridge_clients'] if x['chain_id'] == s['chain_id']))
        old = B.DNA.loads(c['validators'])
        tip = s['tip']
        result = {'body': {'schema': 'corium.bridge-rotation.v1', 'chain_id': s['chain_id'], 'network': s['network'], 'genesis': s['genesis'], 'epoch': c['epoch'], 'next_epoch': c['epoch'] + 1, 'previous_set': B.hashed('validators', old), 'validators': s['validators'], 'anchor_height': c['height'], 'anchor_hash': c['block_hash'], 'height': tip['height'], 'block_hash': tip['hash'], 'state_root': s['bridge_state_root'], 'timestamp': tip['timestamp'], 'expires_at': tip['timestamp'] + a.ttl}, 'old_validators': old, 'old_signatures': [], 'new_signatures': []}
        B.rotation_body(result)
    else:
        local = read(a.local)
        result = scope(local)
        if a.action == 'bootstrap':
            remote = read(a.remote)
            result.update(remote_network=remote['network'], remote_genesis=remote['genesis'], validators=remote['validators'], trust_until=a.trust_until, anchor_height=0, anchor_hash=remote['genesis_block'], approvals=[])
        elif a.action == 'admin':
            result.update(remote=a.remote, nonce=a.nonce, trust_until=a.trust_until, paused=a.paused == 'true', approvals=[])
        elif a.action == 'lock':
            result.update(asset_kind=a.kind, native_id=a.native_id, nonce=a.nonce, destination=read(a.remote)['chain_id'], recipient=a.recipient)
        elif a.action in {'receive', 'cancel', 'unlock'}:
            result['packet'] = read(a.packet)
        elif a.action in {'transfer', 'burn'}:
            result.update(mapping_id=a.mapping_id, nonce=a.nonce, recipient=a.recipient)
        elif a.action == 'wrap-rotation':
            result['rotation'] = read(a.rotation)
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, indent=2))
if __name__ == '__main__':
    main()
