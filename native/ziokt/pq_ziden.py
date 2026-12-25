"""PQ request proofs for the existing ZIden engine and Cent entry point."""
import base64
import hashlib
import re
import secrets
import time

from .pq_policy import require, sign
from .protocol import encoded, strict_json

PREFIX = 'pq1.'
HEADER_LIMIT = 18000
WINDOW = 120


def statement(network, rp, method, path, body, now, nonce):
    require(type(path) is str and path.startswith('/') and 0 < len(path) <= 2048
            and re.fullmatch(r'[A-Z]{3,12}',method), 'invalid request scope')
    return {'network':network,'rp_id':rp,'method':method,'path':path,
            'sha384':hashlib.sha384(body).hexdigest(),'ts':now,'nonce':nonce}


def header(policy, credential, rp, method, path, body, pq, ed=None, *, now=None):
    now = int(time.time()) if now is None else now
    payload = statement(policy.network, rp, method, path, body, now, secrets.token_hex(16))
    proof = sign(policy, credential,'authenticate',encoded(payload),pq,ed)
    raw = encoded({'credential':credential.id,'request':payload,'proof':proof})
    return PREFIX + base64.urlsafe_b64encode(raw).decode('ascii')


def verify(policy, value, network, rp, method, path, body, now):
    require(type(value) is str and value.startswith(PREFIX) and len(value) <= HEADER_LIMIT,
            'native ZIden request proof required')
    raw = base64.b64decode(value[len(PREFIX):],altchars=b'-_',validate=True)
    env = strict_json(raw, HEADER_LIMIT,string_limit=10000)
    require(type(env) is dict and set(env) == {'credential','request','proof'}
            and type(env['request']) is dict, 'invalid ZIden proof envelope')
    msg = env['request']
    ts, nonce = msg.get('ts'), msg.get('nonce')
    require(type(ts) is int and abs(now-ts) <= WINDOW and type(nonce) is str
            and re.fullmatch('[a-f0-9]{32}',nonce), 'expired or invalid ZIden request challenge')
    require(msg == statement(network,rp,method,path,body,ts,nonce), 'ZIden request binding rejected')
    credential = policy.authorize(env['credential'],'authenticate',encoded(msg),env['proof'],now)
    identity = hashlib.sha256(b'Ziokt/ZIden/PQ/v1\0'+encoded([network,rp,credential])).hexdigest()
    return identity, credential, nonce, ts+WINDOW


def register(sub):
    from pathlib import Path
    cmd=sub.add_parser('ziden-pq-header',help='sign a native per-site request on the client')
    for field in ('network','rp','method','path','profile'):
        cmd.add_argument('--'+field,required=field!='profile',default='PQ Standard' if field=='profile' else None)
    for field in ('credential','key','body','output'):
        cmd.add_argument('--'+field,type=Path,required=field!='body')
    cmd.add_argument('--epoch',required=True,type=int)


def execute(args):
    from .cli import write_binary_exclusive
    from .pq_cli import load_private, read_json
    from .pq_policy import Credential, Policy
    from .protocol import secure_read
    policy=Policy(args.network,args.epoch,args.profile)
    credential=Credential(**read_json(args.credential))
    require(credential.scope=='ziden','ZIden credential required')
    pair=read_json(args.key,private=True)
    pq=load_private(pair['pq'].encode())
    ed=load_private(pair['classical'].encode()) if pair['classical'] else None
    raw=secure_read(args.body,4*1024*1024,private=None) if args.body else b''
    result=header(policy,credential,args.rp,args.method.upper(),args.path,raw,pq,ed)
    write_binary_exclusive(args.output,result.encode('ascii')+b'\n')
    return {'header':'X-ZIden-Proof','output':str(args.output),'expires_after_seconds':WINDOW}
