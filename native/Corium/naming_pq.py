"""Deterministic Corium NNS authorization pinned by its signed genesis policy."""
import base64
import hashlib
import json
import re
import sqlite3
import sys

NAMES=frozenset({'nns_register','nns_update','nns_transfer','nns_renew','nns_start_auction',
                 'nns_bid','nns_reveal','nns_lease_offer','nns_lease_update','nns_lease_extend','nns_lease_revoke'})
DIGEST=re.compile('[a-f0-9]{64}\\Z')


def require(condition,text):
    if not condition:
        raise ValueError(text)


def canonical(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()


def policy(value):
    require(type(value) is dict and {'height','members'} <= set(value) <= {'height','members','sources'},'invalid genesis naming policy')
    require(type(value['height']) is int and 1<=value['height']<=2147483647,'invalid activation height')
    members=value['members']
    require(type(members) is dict and 1<=len(members)<=256
            and all(type(k) is str and type(v) is str and DIGEST.fullmatch(k) and DIGEST.fullmatch(v)
                    for k,v in members.items()) and len(set(members.values()))==len(members),
            'invalid independent native account to ML-DSA key pins')
    sources = value.get('sources',{})
    require(type(sources) is dict and len(sources) <= 4, 'bounded source naming authorities required')
    for source, rule in sources.items():
        require(type(source) is str and re.fullmatch('[A-Za-z0-9_.:-]{1,128}', source)
                and type(rule) is dict and set(rule) == {'genesis','height','members'}
                and type(rule['genesis']) is str and DIGEST.fullmatch(rule['genesis']),
                'invalid source naming authority')
        policy({'height':rule['height'],'members':rule['members']})
    return value


def receive(db, source, destination, height, packet):
    proof = packet['proof_data']
    tx = json.loads(proof['source_transaction'])
    data = dict(tx['data'])
    if data['message_type'] != 'ZIOKT_NAME_BINDING_V1':
        return
    require(data['target_chain_id'] == destination
            and data['message_payload']['source_chain_id'] == source, 'wrong IBC naming domain')
    row = db.execute("SELECT param_value FROM system_params WHERE param_key='naming_pq_v1'").fetchone()
    config = policy(json.loads(row[0])) if row else None
    grant = config.get('sources',{}).get(source) if config and height >= config['height'] else None
    if grant is None:
        require('naming_pq' not in data, 'source PQ naming authority must be pinned by genesis')
        return
    proof_pq = data.pop('naming_pq',None)
    require(proof['final_header']['height'] >= grant['height'] and type(proof_pq) is dict
            and type(proof_pq.get('sender')) is str, 'source PQ naming authorization required')
    sender = proof_pq['sender']
    authorize(grant['members'].get(sender),source,grant['genesis'],sender,'ibc_dispatch',
              tx['timestamp'],data,proof_pq)


def statement(network,genesis,sender,kind,timestamp,body):
    return b'Corium/Naming/ML-DSA-65/v1\0'+canonical({
        'network':network,'genesis':genesis,'sender':sender,'kind':kind,'timestamp':timestamp,'body':body,
    })


def sign_proof(private, network, genesis, sender, kind, timestamp, body):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    require(isinstance(private, MLDSA65PrivateKey), 'ML-DSA-65 signing key required')
    require(kind in NAMES or kind == 'ibc_dispatch', 'unsupported naming transaction')
    require(type(body) is dict and 'naming_pq' not in body and type(timestamp) is int
            and 0 < timestamp < 2**53 and DIGEST.fullmatch(genesis) and DIGEST.fullmatch(sender),
            'invalid naming signing context')
    return {'public': base64.b64encode(private.public_key().public_bytes_raw()).decode(),
            'signature': base64.b64encode(private.sign(statement(network,genesis,sender,kind,timestamp,body))).decode(),
            'sender': sender, 'timestamp': timestamp}


def sign_cli():
    import argparse
    import os
    import stat
    import time
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    parser = argparse.ArgumentParser(description='Co-sign an exact Corium NNS or IBC naming payload')
    for field in ('private', 'network', 'genesis', 'sender', 'kind'):
        parser.add_argument('--'+field, required=True)
    parser.add_argument('--timestamp', type=int, default=int(time.time()))
    args = parser.parse_args(sys.argv[2:])
    with os.fdopen(os.open(args.private,os.O_RDONLY | os.O_NOFOLLOW),'rb') as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_size <= 16384,
                'private signing key requires a private regular file')
        private = load_pem_private_key(f.read(16385),None)
    body = json.loads(sys.stdin.read(92000))
    proof = sign_proof(private,args.network,args.genesis,args.sender,args.kind,args.timestamp,body)
    print(canonical({**body,'naming_pq':proof}).decode())


def authorize(pinned,network,genesis,sender,kind,timestamp,body,proof):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    from cryptography.exceptions import InvalidSignature
    require(type(proof) is dict and set(proof)=={'public','signature','sender','timestamp'} and proof['sender']==sender
            and type(proof['timestamp']) is int and proof['timestamp']==timestamp,
            'bounded native naming proof required')
    require(type(proof['public']) is str and len(proof['public'])==2604
            and type(proof['signature']) is str and len(proof['signature'])==4412,'invalid naming proof sizes')
    public=base64.b64decode(proof['public'],validate=True)
    sig=base64.b64decode(proof['signature'],validate=True)
    require(len(public)==1952 and len(sig)==3309 and hashlib.sha256(public).hexdigest()==pinned,
            'naming grant or proof encoding rejected')
    try:
        MLDSA65PublicKey.from_public_bytes(public).verify(sig,statement(network,genesis,sender,kind,timestamp,body))
    except InvalidSignature as err:
        raise ValueError('native naming signature rejected') from err


def check(db,network,sender,kind,height,timestamp,data):
    row=db.execute("SELECT param_value FROM system_params WHERE param_key='naming_pq_v1'").fetchone()
    if not row or height < policy(json.loads(row[0]))['height']:
        require('naming_pq' not in data,'naming proof not enabled at this height')
        return data
    value=policy(json.loads(row[0]))
    genesis=db.execute('SELECT hash FROM blocks WHERE height=0').fetchone()[0]
    body=dict(data)
    proof=body.pop('naming_pq',None)
    authorize(value['members'].get(sender),network,genesis,sender,kind,timestamp,body,proof)
    return body


def main():
    # Consensus reads bounded JSON via stdin; private keys stay on the wallet.
    if sys.argv[1]=='sign':
        sign_cli()
        return
    if sys.argv[1]=='policy':
        print(canonical(policy(json.loads(sys.stdin.read(97000)))).decode())
        return
    if sys.argv[1]=='receive':
        _, _, database, source, destination, height = sys.argv
        with sqlite3.connect(database) as db:
            receive(db,source,destination,int(height),json.loads(sys.stdin.read(300000)))
        return
    _, _, database, network, sender, kind, height, timestamp=sys.argv
    raw=sys.stdin.read(100000)
    with sqlite3.connect(database) as db:
        checked=check(db,network,sender,kind,int(height),int(timestamp),json.loads(raw))
    print(canonical(checked).decode())


if __name__=='__main__':
    main()
