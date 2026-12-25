"""Offline, pair-bound provisioning for ETP Noise authenticated peer links."""
from pathlib import Path
import secrets

from .pq_policy import Credential, Policy, digest, from_hex, keys, open_object, require, seal, sign, verify
from .protocol import encoded, secure_read


def context(network, sender, recipient):
    first, second = [from_hex(value,32) for value in (sender,recipient)]
    require(len(first) == len(second) == 32 and any(first) and any(second) and first != second,
            'two distinct Noise identity keys required')
    return {'schema':'ziokt.etp.peer-secret.v1','network':network,'sender':sender,'recipient':recipient}


def prepare(policy, credential, pq, classical, sender, recipient, kem_key, kem_pin):
    require(credential.scope == 'etp', 'ETP credential required')
    binding = context(policy.network,sender,recipient)
    secret = secrets.token_bytes(32)
    wire = {'context':binding,'envelope':seal(policy,'etp',digest(encoded(binding)),kem_key,kem_pin,secret)}
    return secret, {**wire,'proof':sign(policy,credential,'provision-link',encoded(wire),pq,classical)}


def accept(policy, credential, private, sender, recipient, packet, *, now=None):
    require(type(packet) is dict and set(packet)=={'context','envelope','proof'}, 'exact ETP provisioning packet required')
    binding = context(policy.network,sender,recipient)
    require(packet['context']==binding, 'ETP provisioning packet belongs to another peer pair')
    wire = {'context':binding,'envelope':packet['envelope']}
    verify(policy,credential,'provision-link',encoded(wire),packet['proof'],expected_scope='etp',now=now)
    secret = open_object(policy,'etp',digest(encoded(binding)),private,packet['envelope'])
    require(len(secret)==32 and any(secret), 'invalid ETP peer secret')
    return secret


def register(sub):
    commands = sub.add_parser('etp-peer-key',help='offline ETP hybrid link provisioning').add_subparsers(
        dest='etp_key_action',required=True)
    for mode in ('prepare','accept'):
        cmd = commands.add_parser(mode)
        for field in ('network','sender-noise','recipient-noise'):
            cmd.add_argument('--'+field,required=True)
        cmd.add_argument('--epoch',type=int,default=1)
        for field in ('credential','packet','output'):
            cmd.add_argument('--'+field,type=Path,required=True)
        for field in (('private','classical','kem-public') if mode=='prepare' else ('kem-private',)):
            cmd.add_argument('--'+field,type=Path,required=True)
        if mode=='prepare':
            cmd.add_argument('--kem-pin',required=True)


def execute(args):
    from .cli import write_binary_exclusive
    from .pq_cli import load_private, read_json, write_json
    policy = Policy(args.network,args.epoch,'PQ Standard')
    credential = Credential(**read_json(args.credential))
    if args.etp_key_action == 'prepare':
        _, _, mlkem = keys()
        public = mlkem.MLKEM768PublicKey.from_public_bytes(secure_read(args.kem_public,1184,private=None))
        pq, conventional = [load_private(secure_read(path,16384)) for path in (args.private,args.classical)]
        secret, packet = prepare(policy,credential,pq,conventional,args.sender_noise,args.recipient_noise,public,args.kem_pin)
        write_binary_exclusive(args.output,secret.hex().encode())
        try:
            write_json(args.packet,packet)
        except (OSError, ValueError):
            args.output.unlink()
            raise
    else:
        secret=accept(policy,credential,load_private(secure_read(args.kem_private,16384)),
                      args.sender_noise,args.recipient_noise,read_json(args.packet,32768))
        write_binary_exclusive(args.output,secret.hex().encode())
    return {'key_file':str(args.output),'peer_packet':str(args.packet)}
