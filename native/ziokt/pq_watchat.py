"""Native WATChat client records; plaintext stays on the sender/recipient."""
import base64
import re
import time
import uuid

from .pq_policy import Policy, seal, open_object, require
from .protocol import encoded

UUID=re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z')


def statement(network, sender, frame):
    require(type(sender) is str and UUID.fullmatch(sender)
            and type(frame['to']) is str and UUID.fullmatch(frame['to']) and frame['to']!=sender
            and type(frame['id']) is str and UUID.fullmatch(frame['id'])
            and type(frame['ts']) is int and 0<frame['ts']<2**53,'WATChat endpoint or timestamp')
    crypt=frame['ciphertext']
    return b'Ziokt/WATChat/ML-DSA-65/v1\0'+encoded([
        network,frame['id'],sender,frame['to'],frame['ts'],crypt['header']['recipient'],
        crypt['header']['encapsulation'],crypt['nonce'],crypt['ciphertext'],
    ])


def compose(network,sender,recipient,peer_key,pin,private,plaintext):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    require(isinstance(private,MLDSA65PrivateKey) and type(plaintext) is bytes and len(plaintext)<=8192,
            'bounded message and ML-DSA-65 sender key required')
    identifier=str(uuid.uuid4())
    frame={'action':'send','kind':'pq-sealed','id':identifier,'to':recipient,'ts':time.time_ns()//1_000_000,
           'ciphertext':seal(Policy(network,1,'PQ Standard'),'watchat',identifier,peer_key,pin,plaintext)}
    frame['signature']=base64.b64encode(private.sign(statement(network,sender,frame))).decode('ascii')
    return frame


def decrypt(network,sender,message,pinned_sender,private):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    require(isinstance(pinned_sender,MLDSA65PublicKey) and message.get('from')==sender,
            'pinned WATChat publisher required')
    frame={key:message[key] for key in ('id','to','ciphertext','ts')}
    pinned_sender.verify(base64.b64decode(message['signature'],validate=True),statement(network,sender,frame))
    return open_object(Policy(network,1,'PQ Standard'),'watchat',message['id'],private,message['ciphertext'])


def register(sub):
    from pathlib import Path
    commands = sub.add_parser('watchat-pq',help='native WATChat ciphertext records').add_subparsers(
        dest='watchat_action',required=True)
    for action in ('compose','open'):
        cmd = commands.add_parser(action)
        cmd.add_argument('--network',required=True)
        cmd.add_argument('--sender',required=True)
        for field in ('private','peer-public','input','output'):
            cmd.add_argument('--'+field,type=Path,required=True)
        if action == 'compose':
            cmd.add_argument('--recipient',required=True)
            cmd.add_argument('--pin',required=True)


def execute(args):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
    from .cli import write_binary_exclusive
    from .pq_cli import load_private, read_json, write_json
    from .protocol import secure_read
    private = load_private(secure_read(args.private,16384))
    peer = secure_read(args.peer_public,4096,private=None)
    if args.watchat_action == 'compose':
        frame = compose(args.network,args.sender,args.recipient,MLKEM768PublicKey.from_public_bytes(peer),
                        args.pin,private,secure_read(args.input,8192,private=None))
        write_json(args.output,frame)
        return {'id':frame['id'],'output':str(args.output)}
    message = read_json(args.input,32768)
    try:
        plaintext = decrypt(args.network,args.sender,message,load_pem_public_key(peer),private)
    except Exception as error:
        from cryptography.exceptions import InvalidSignature, InvalidTag
        if isinstance(error,(InvalidSignature,InvalidTag,KeyError,TypeError)):
            raise ValueError('WATChat ciphertext or sender proof failed') from error
        raise
    write_binary_exclusive(args.output,plaintext)
    return {'id':message['id'],'output':str(args.output)}
