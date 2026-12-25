"""DCPM v2 ML-DSA-65 identity = SHA256(canonical SPKI). No fallback.
Uses the locally installed OpenSSL 3.5+ provider; never archive-supplied binaries.
"""
import hashlib, os, stat, subprocess, tempfile
from pathlib import Path
from functools import lru_cache
from .dcpm_convergence import canonical, exact, hexid
PREFIX=bytes.fromhex('308207b2300b0609608648016503040312038207a100')
ALGORITHM='ML-DSA-65'

def _run(*args, password=None):
    env={k:v for k,v in os.environ.items() if not k.startswith('OPENSSL_')};env['OPENSSL_CONF']=os.devnull
    r=subprocess.run(['openssl',*map(str,args)],input=None if password is None else password+b'\n',stdin=subprocess.DEVNULL if password is None else None,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=15)
    if r.returncode: raise ValueError('ML-DSA OpenSSL operation failed')
    return r.stdout

def _public(der):
    if len(der)!=1974 or not der.startswith(PREFIX):raise ValueError('expected canonical ML-DSA-65 SPKI')
    return hashlib.sha256(der).hexdigest()

def _message(domain,obj):return b'ziokt.dcpm.mldsa65.v1\0'+hashlib.sha256(canonical([domain,obj])).digest()

@lru_cache(maxsize=1024)
def _verify(der,msg,sig):
    with tempfile.TemporaryDirectory(prefix='dcpm-pq-verify-') as t:
        d=Path(t);(d/'public').write_bytes(der);(d/'message').write_bytes(msg);(d/'signature').write_bytes(sig)
        _run('pkeyutl','-verify','-pubin','-keyform','DER','-inkey',d/'public','-rawin','-in',d/'message','-sigfile',d/'signature')
    return True

def verify(identity,domain,obj,envelope):
    hexid(identity);exact(envelope,('algorithm','public','signature'))
    if envelope['algorithm']!=ALGORITHM:raise ValueError('signature algorithm')
    if not isinstance(envelope['public'],str) or len(envelope['public'])!=3948 or not isinstance(envelope['signature'],str) or len(envelope['signature'])!=6618:raise ValueError('PQ signature shape')
    der=bytes.fromhex(envelope['public']);sig=bytes.fromhex(envelope['signature'])
    if der.hex()!=envelope['public'] or sig.hex()!=envelope['signature'] or _public(der)!=identity:raise ValueError('PQ identity mismatch')
    return _verify(der,_message(domain,obj),sig)

class Key:
    def __init__(self,path,password=b''):
        self.path=Path(path).absolute();s=self.path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_mode&0o077 or s.st_size>32768:raise ValueError('private key must be a private regular file')
        if b'\n' in password or b'\r' in password:raise ValueError('password newline')
        self.password=password
        self.der=_run('pkey','-in',self.path,'-passin','stdin','-pubout','-outform','DER',password=password);self.identity=_public(self.der)
    def sign(self,domain,obj):
        with tempfile.TemporaryDirectory(prefix='dcpm-pq-sign-') as t:
            p=Path(t)/'message';p.write_bytes(_message(domain,obj));sig=_run('pkeyutl','-sign','-inkey',self.path,'-passin','stdin','-rawin','-in',p,password=self.password)
        e={'algorithm':ALGORITHM,'public':self.der.hex(),'signature':sig.hex()};verify(self.identity,domain,obj,e);return e

def generate(path,password):
    if not password or b'\n' in password or b'\r' in password:raise ValueError('nonempty password required')
    p=Path(path);fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:
        data=_run('genpkey','-algorithm',ALGORITHM,'-aes-256-cbc','-pass','stdin',password=password)
        with os.fdopen(fd,'wb') as f:fd=None;f.write(data);f.flush();os.fsync(f.fileno())
        return Key(p,password).identity
    except BaseException:
        if fd is not None:os.close(fd)
        p.unlink(missing_ok=True);raise

if __name__=='__main__':
    import argparse,getpass,json
    p=argparse.ArgumentParser();p.add_argument('private_key');a=p.parse_args();password=getpass.getpass('New ML-DSA password: ').encode()
    if password!=getpass.getpass('Repeat password: ').encode():raise ValueError('password mismatch')
    print(json.dumps({'identity':generate(a.private_key,password),'algorithm':ALGORITHM}))
