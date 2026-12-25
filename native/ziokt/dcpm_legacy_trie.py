"""Explicit legacy Keccak/RLP hexary trie recovery profile.
Does NOT guess the missing historical PatriciaTrie implementation or storage layout.
Only a user-pinned root with every reachable node, code and key preimage verified is importable.
"""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import hashlib,json,os,subprocess
from pathlib import Path
from functools import lru_cache
from .dcpm_state_migration import decode_rlp,historical_account,historical_header,migrate
from .dcpm_convergence import canonical,digest,exact,hexid
MAX_NODES = capacity("DCPM_LEGACY_TRIE_MAX_NODES", 10000)
MAX_BYTES = capacity("DCPM_LEGACY_TRIE_MAX_BYTES", 16*1024*1024)

def keccak(raw):
    env={k:v for k,v in os.environ.items() if not k.startswith('OPENSSL_')};env['OPENSSL_CONF']=os.devnull
    p=subprocess.run(['openssl','dgst','-keccak-256','-binary'],input=raw,capture_output=True,timeout=15,env=env)
    if p.returncode or len(p.stdout)!=32:raise ValueError('Keccak-256 provider unavailable')
    return p.stdout

def encode_rlp(x):
    if isinstance(x,list):data=b''.join(encode_rlp(v) for v in x);base=0xc0
    elif isinstance(x,bytes):
        if len(x)==1 and x[0]<128:return x
        data=x;base=0x80
    else:raise ValueError('RLP type')
    n=len(data)
    if n<56:return bytes([base+n])+data
    w=n.to_bytes((n.bit_length()+7)//8,'big');return bytes([base+55+len(w)])+w+data

def compact(raw):
    if not isinstance(raw,bytes) or not raw:raise ValueError('compact path')
    x=raw.hex();flag=int(x[0],16)
    if flag>3 or (flag%2==0 and x[1]!='0'):raise ValueError('compact path flag')
    return bool(flag&2),x[1 if flag&1 else 2:]

class Reader:
    def __init__(self,get,prefix=b''):
        self.get=get;self.prefix=prefix;self.nodes=0;self.bytes=0
    def read(self,key):
        raw=self.get(key)
        if not isinstance(raw,bytes):raise ValueError('missing legacy data')
        self.bytes+=len(raw)
        if self.bytes>MAX_BYTES:raise ValueError('legacy byte budget')
        return raw
    def leaves(self,root):
        if len(root)!=32:raise ValueError('root')
        if root==keccak(b'\x80'):return {}
        rows={}
        def walk(ref,path,stack,depth,root_node=False):
            self.nodes+=1
            if self.nodes>MAX_NODES or depth>128 or len(path)>128:raise ValueError('trie bounds')
            if isinstance(ref,bytes):
                if len(ref)!=32 or ref in stack:raise ValueError('hashed node/cycle')
                raw=self.read(self.prefix+ref)
                if keccak(raw)!=ref or (not root_node and len(raw)<32):raise ValueError('legacy node hash/encoding mismatch')
                node=decode_rlp(raw);stack=stack|{ref}
            elif isinstance(ref,list):
                if len(encode_rlp(ref))>=32:raise ValueError('oversized embedded node')
                node=ref
            else:raise ValueError('node reference')
            def put(k,v):
                if len(k)%2 or not isinstance(v,bytes) or k in rows:raise ValueError('legacy leaf key/value')
                rows[k]=v
            if not isinstance(node,list):raise ValueError('node structure')
            if len(node)==17:
                for i,child in enumerate(node[:16]):
                    if child!=b'':walk(child,path+format(i,'x'),stack,depth+1)
                if node[16]!=b'':put(path,node[16])
            elif len(node)==2:
                leaf,part=compact(node[0]);p=path+part
                if leaf:put(p,node[1])
                else:
                    if not part:raise ValueError('empty extension')
                    walk(node[1],p,stack,depth+1)
            else:raise ValueError('unknown legacy node codec')
        walk(root,'',set(),0,True);return rows

def recover(get,manifest,expected):
    exact(manifest,('schema','source_id','source_root','node_prefix','account_keys','scale','accounts'),('header_number',))
    if manifest['schema']!='dcpm.legacy-keccak-rlp-mpt.v1' or digest(manifest)!=hexid(expected):raise ValueError('pinned migration manifest')
    source_root=hexid(manifest['source_root']);hexid(manifest['source_id']);prefix=bytes.fromhex(manifest['node_prefix']);mode=manifest['account_keys'];accounts=manifest['accounts']
    if len(prefix)>32 or mode not in ('raw-address','keccak-address') or not isinstance(accounts,list) or not 1<=len(accounts)<=1000 or len(canonical(manifest))>MAX_BYTES:raise ValueError('legacy layout')
    if keccak(b'').hex()!='c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470':raise ValueError('not Keccak-256')
    r=Reader(get,prefix);leaves=r.leaves(bytes.fromhex(source_root));rows=[];seen=set()
    if 'header_number' in manifest:
        h=manifest['header_number']
        if type(h)is not int or not 0<=h<2**32:raise ValueError('header number')
        header=historical_header(r.read(f'block_{h}'.encode()))
        if header['state_root']!=source_root or header['block_number']!=h:raise ValueError('legacy header mismatch')
    for a in accounts:
        exact(a,('legacy_address','address','owner','code_key','storage_keys'))
        address=bytes.fromhex(a['legacy_address']);hexid(a['address'])
        if len(address)!=20:raise ValueError('historical address')
        k=(address if mode=='raw-address' else keccak(address)).hex()
        if k in seen or k not in leaves:raise ValueError('unmapped or duplicate account')
        seen.add(k);old=historical_account(leaves[k]);code=b'';store={}
        if old['code_hash']:
            if not isinstance(a['code_key'],str) or len(a['code_key'])>256:raise ValueError('explicit legacy code key')
            code=r.read(bytes.fromhex(a['code_key']))
            if keccak(code).hex()!=old['code_hash']:raise ValueError('code hash mismatch')
        elif a['code_key'] is not None:raise ValueError('EOA code key')
        storage=a['storage_keys']
        if not isinstance(storage,dict) or len(storage)>4096:raise ValueError('storage key budget')
        sl=r.leaves(bytes.fromhex(old['storage_root'])) if old['storage_root'] else {}
        sk=set()
        for word,preimage in storage.items():
            # Historical source hashes the raw key. Explicit preimages are required and
            # the target StackVM key is the same integer, not an arbitrary remapping.
            raw=bytes.fromhex(preimage);n=int(word)
            if str(n)!=word or not 0<=n<2**256 or not 1<=len(raw)<=32 or int.from_bytes(raw,'big')!=n:raise ValueError('storage preimage mapping')
            key=keccak(raw).hex()
            if key in sk or key not in sl:raise ValueError('unknown/duplicate storage key')
            sk.add(key);v=decode_rlp(sl[key])
            if not isinstance(v,bytes) or len(v)>32 or v[:1]==b'\x00':raise ValueError('storage value')
            store[word]=int.from_bytes(v,'big')
        if sk!=set(sl):raise ValueError('incomplete storage preimages')
        rows.append({'address':a['address'],'owner':a['owner'],'balance':str(old['balance']),'nonce':old['nonce'],'code':code.hex(),'storage':store})
    if seen!=set(leaves):raise ValueError('incomplete historical account mapping')
    snap={'schema':'dcpm.portable-state.v1','source_id':manifest['source_id'],'source_root':source_root,'scale':manifest['scale'],'accounts':rows}
    return snap,{'profile':manifest['schema'],'manifest_sha256':expected,'verified_root':source_root,'node_count':r.nodes,'bytes_read':r.bytes}

def recover_rocks(path,manifest,expected):
    from rocksdict import Rdict,Options,AccessType
    opt=Options(raw_mode=True);db=Rdict(str(path),options=opt,access_type=AccessType.read_only())
    try:return recover(lambda k:db[k],manifest,expected)
    finally:db.close()

def migrate_rocks(runtime,path,manifest,expected):
    if runtime.role!='operator' or not runtime.credits:raise PermissionError('operator credit migration')
    snapshot,proof=recover_rocks(path,manifest,expected)
    return migrate(runtime,snapshot,digest(snapshot),legacy_proof=proof)
