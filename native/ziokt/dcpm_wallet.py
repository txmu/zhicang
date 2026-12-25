"""Local encrypted DCPM wallet and offline signed intents.

Intents are evidence only. They do not settle credit, Corium or ZCR automatically.
"""
import hashlib,json,os,re,time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

def password(p):
    if not isinstance(p,bytes) or not 12<=len(p)<=1024:raise ValueError("passphrase >=12 bytes")
    return p
def create(path,passphrase):
    path=Path(path);key=Ed25519PrivateKey.generate()
    raw=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(password(passphrase)))
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as out:out.write(raw);out.flush();os.fsync(out.fileno())
    return key.public_key().public_bytes_raw().hex()
def load(path,passphrase):
    import stat
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_size>8192 or info.st_uid!=os.getuid():raise PermissionError("wallet permission")
        key=serialization.load_pem_private_key(f.read(8193),password(passphrase))
        if not isinstance(key,Ed25519PrivateKey):raise ValueError("key type")
        return key
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def validate(body,now):
    if not isinstance(body,dict) or set(body)!={"schema","workspace","sender","recipient","amount","nonce","expires"} or body["schema"]!="dcpm.offline-intent.v1":raise ValueError("intent")
    for k in ("workspace","sender","recipient","nonce"):
        if not isinstance(body[k],str) or not 1<=len(body[k].encode())<=256:raise ValueError("intent id")
    if body["sender"]==body["recipient"] or type(body["amount"]) is not int or not 1<=body["amount"]<=10**12 or type(body["expires"]) is not int or not now<body["expires"]<=now+86400*7:raise ValueError("intent limit")
def sign(path,passphrase,body,now=None):
    now=int(time.time()) if now is None else now;validate(body,now)
    k=load(path,passphrase);return {"body":body,"public_key":k.public_key().public_bytes_raw().hex(),"signature":k.sign(b"ZIOKT-DCPM-INTENT-V1\0"+canonical(body)).hex()}
def verify(envelope,pinned_public_key,now=None):
    now=int(time.time()) if now is None else now
    if not isinstance(envelope,dict) or set(envelope)!={"body","public_key","signature"} or envelope["public_key"]!=pinned_public_key:raise PermissionError("explicit pinned key")
    validate(envelope["body"],now)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_public_key)).verify(bytes.fromhex(envelope["signature"]),b"ZIOKT-DCPM-INTENT-V1\0"+canonical(envelope["body"]))
    return {"intent":hashlib.sha256(canonical(envelope)).hexdigest(),"verified":True,"settled":False,"body":envelope["body"]}
