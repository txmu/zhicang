"""Verify native Corium seal proofs before preparing claims for ZCR witnesses."""
import hashlib
import re
from . import pq_attestation
from .pq_policy import digest, require
from .protocol import secure_read, strict_json

PURPOSE = 'migration-seal'


def private_destination(value):
    import bridge_assets as bridge
    if type(value) is dict and set(value)=={'commitment','liquidity_key'}:
        for k in ('commitment','liquidity_key'):
            require(type(value[k]) is str and re.fullmatch('[a-f0-9]{128}',value[k]),'invalid anonymous title destination')
        return hashlib.sha256(b'Ziokt/ZCR/AnonymousTitleRecipient/v1\0'+bridge.encoded(value)).hexdigest()
    require(type(value) is dict and set(value) in ({'keys'}, {'keys','liquidity_key'}), 'invalid private destination')
    bridge.exact(value['keys'],'ed pq ed_pin pq_pin')
    for field in ('ed_pin','pq_pin'): bridge.digest(value['keys'][field])
    for field in ('ed','pq'):
        key=value['keys'][field]
        require(type(key) is str and 0<len(key)<=32768 and key.isascii(),'invalid public key')
    if 'liquidity_key' in value:
        require(type(value['liquidity_key']) is str and re.fullmatch('[a-f0-9]{128}',value['liquidity_key']), 'invalid liquidity key')
    return hashlib.sha256(b'Ziokt/ZCR/PrivateTitleRecipient/v1\0'+bridge.encoded(value)).hexdigest()


def recipient_for(destination,account,shielded=None):
    import bridge_assets as bridge
    if shielded is not None:
        require(account is None,'choose private destination or account, not both')
        account=private_destination(shielded)
    else:
        require(type(account) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}',account),'invalid destination account')
    domain=b'Ziokt/ZCR/PrivateMigrationRecipient/v1\0' if shielded is not None else b'Ziokt/ZCR/MigrationRecipient/v1\0'
    return account, hashlib.sha256(domain+bridge.encoded([destination,account])).hexdigest()



def prepare(packet_path, trust, attest_public, attest_pin, signature, anchor,
            destination_network, destination_genesis, account, collateral=None, shielded=None):
    # The reviewed Corium provider must be on the import path.
    from settlement_assets import certify
    import bridge_assets as bridge
    raw = secure_read(packet_path,4*1024*1024,private=None)
    require(digest(raw) == anchor,'source proof differs from independent historical digest')
    pq_attestation.verify(raw,PURPOSE,attest_public,attest_pin,signature)
    packet = strict_json(raw,4*1024*1024)
    bridge.exact(packet,'checkpoint event path')
    event = packet['event']
    is_terminal = isinstance(event,dict) and event.get('location',{}).get('kind')=='migration'
    if is_terminal:
        from settlement_assets import STATE, verify_proof
        require(event['schema']==STATE and event['descriptor']['origin']==event['settlement'],
                'native origin settlement title required')
        source_proof=verify_proof(packet,trust,now=None)
        event={'destination':event['location']['id'],'recipient':event['location']['recipient'],
               'source':event['settlement'],'asset_id':event['asset_id'],'descriptor':event['descriptor'],
               'export_id':source_proof['state_id']}
    else:
        event = bridge.event_body(event)
        require(event['type'] == 'seal','migration requires a permanent Corium seal')
        source_proof = certify(packet,trust,bridge.leaf(event),event['source'],None)
    destination = bridge.chain_id(destination_network,destination_genesis)
    account,recipient=recipient_for(destination,account,shielded)
    require(event['destination'] == destination and event['recipient'] == recipient,
            'seal belongs to a different destination or account')
    desc = event['descriptor']
    claim = {'source':event['source'],'asset':event['asset_id'],'kind':desc['kind'],
            'native_id':desc['native_id'],'descriptor':hashlib.sha256(bridge.encoded(desc)).hexdigest(),
            'seal':event['export_id'],'checkpoint':source_proof['checkpoint_hash'],
            'evidence':hashlib.sha256(raw).hexdigest(),'height':source_proof['checkpoint_height'],
            'destination':destination,'recipient':account}
    if shielded is not None:
        require(desc['kind']=='zkn','private destination accepts unique ZKN only')
        if 'commitment' in shielded:
            claim['anonymous']=shielded
        else:
            claim['shielded']=shielded
    if collateral is not None:
        # The registry must separately attest the complete claim with its pinned keys.
        bridge.exact(collateral,'record terms creditor'+(' registry_case' if 'registry_case' in collateral else ''))
        if 'registry_case' in collateral: require(bridge.digest(collateral['registry_case']) != bridge.ZERO,'empty registry case')
        for field in ('record','terms'):
            require(bridge.digest(collateral[field]) != bridge.ZERO,'empty collateral commitment')
        bridge.exact(collateral['creditor'],'ed pq ed_pin pq_pin')
        for field in ('ed_pin','pq_pin'):
            bridge.digest(collateral['creditor'][field])
        for field in ('ed','pq'):
            require(type(collateral['creditor'][field]) is str and 0<len(collateral['creditor'][field])<=32768,'invalid creditor key')
        claim['collateral']=collateral
    return claim


def register(sub):
    from pathlib import Path
    root = sub.add_parser('migration-seal',help='prepare consensus migration from a finalized permanent Corium seal')
    commands = root.add_subparsers(dest='seal_action',required=True)
    for op in ('recipient','prepare','vault-target','shield-target'):
        command = commands.add_parser(op)
        for name in ('destination-network','destination-genesis'):
            command.add_argument('--'+name,required=True)
        dest=command.add_mutually_exclusive_group(required=True)
        dest.add_argument('--account')
        dest.add_argument('--shielded-destination',type=Path,help='fresh hybrid keys or anonymous title commitment plus Liquidity note key')
        if op in ('vault-target','shield-target'):
            command.add_argument('--settlement',required=True)
        if op == 'shield-target':
            command.add_argument('--token-id',required=True)
        if op == 'prepare':
            for name in ('packet','trust','public-key','signature','output'):
                command.add_argument('--'+name,required=True,type=Path)
            command.add_argument('--fingerprint',required=True)
            command.add_argument('--anchor',required=True)
            command.add_argument('--collateral-record',type=Path,help='external registry record and terms digests, creditor hybrid keys')


def execute(args):
    import bridge_assets as bridge
    from .pq_cli import read_json, write_json
    shielded=read_json(args.shielded_destination) if getattr(args,'shielded_destination',None) is not None else None
    if args.seal_action in ('recipient','vault-target','shield-target'):
        dest = bridge.chain_id(args.destination_network,args.destination_genesis)
        account,recipient=recipient_for(dest,args.account,shielded)
        result={'destination':dest,'recipient':recipient}
        if shielded is not None: result['private_recipient']=account
        if args.seal_action=='vault-target':
            from settlement_assets import migration_owner, validate_location
            settlement=bridge.digest(args.settlement)
            location=validate_location({'kind':'migration','id':dest,'recipient':recipient},settlement)
            result.update(location=location,owner=migration_owner(settlement,location))
        if args.seal_action=='shield-target':
            result['withdrawal_recipient']=bridge.shield_exit_owner(bridge.digest(args.settlement),dest,recipient,
                                                                   bridge.digest(args.token_id))
        return result
    body = prepare(args.packet,read_json(args.trust),args.public_key,args.fingerprint,args.signature,
                   args.anchor,args.destination_network,args.destination_genesis,args.account,
                   read_json(args.collateral_record) if args.collateral_record is not None else None,shielded)
    write_json(args.output,body)
    return {'asset':body['asset'],'checkpoint':body['checkpoint'],'destination':body['destination']}
