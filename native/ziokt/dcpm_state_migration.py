"""Versioned portable migration; never claims compatibility with missing historical trie codec."""
import hashlib,json,sqlite3
from decimal import Decimal,InvalidOperation,localcontext

def patricia_root(entries):
    """Canonical compressed nibble trie, SHA256 domain-separated nodes, v1 (not Ethereum MPT)."""
    def h(tag,parts):
        return hashlib.sha256(b'dcpm-patricia-v1\0'+tag+b''.join(len(p).to_bytes(4,'big')+p for p in parts)).digest()
    def node(rows):
        if not rows:return h(b'E',[])
        if len(rows)==1:return h(b'L',[rows[0][0].encode(),rows[0][1]])
        prefix=0;first,last=rows[0][0],rows[-1][0]
        while prefix<min(len(first),len(last)) and first[prefix]==last[prefix]:prefix+=1
        if prefix:return h(b'X',[first[:prefix].encode(),node([(k[prefix:],v) for k,v in rows])])
        val=next((v for k,v in rows if not k),None)
        return h(b'B',[b'\0' if val is None else b'\1'+val]+[node([(k[1:],v) for k,v in rows if k and k[0]==n]) for n in '0123456789abcdef'])
    return node(sorted((k.hex(),v) for k,v in entries.items())).hex()

def read_rocks_export(path):
    """Read a portable snapshot stored under a documented key. Requires real rocksdict, no fake backend."""
    from rocksdict import Rdict,Options,AccessType
    opt=Options(raw_mode=True); db=Rdict(str(path),options=opt,access_type=AccessType.read_only())
    try:
        raw=db[b'dcpm:portable-state:v1']
        if len(raw)>16*1024*1024:raise ValueError('snapshot size')
        return json.loads(raw)
    finally:db.close()

def migrate(runtime,snapshot,expected_sha256,*,legacy_proof=None):
    from .dcpm_convergence import canonical,digest,exact,hexid,text,amount,dcpm_stackvm
    if runtime.role!='operator' or not runtime.credits:raise PermissionError('operator credit migration')
    exact(snapshot,('schema','source_id','source_root','scale','accounts'))
    if snapshot['schema']!='dcpm.portable-state.v1' or digest(snapshot)!=hexid(expected_sha256):raise ValueError('pinned snapshot mismatch')
    hexid(snapshot['source_id']);hexid(snapshot['source_root']);scale=snapshot['scale']
    if type(scale)is not int or not 1<=scale<=10**9:raise ValueError('scale')
    accounts=snapshot['accounts']
    if not isinstance(accounts,list) or not 1<=len(accounts)<=1000 or len(canonical(snapshot))>16*1024*1024:raise ValueError('account budget')
    rows=[];seen=set();owners=set();total=0
    for a in accounts:
        exact(a,('address','balance','nonce','owner','code','storage'));address=hexid(a['address']);owner=text(a['owner'],256)
        if address in seen:raise ValueError('duplicate account')
        seen.add(address)
        if not isinstance(a['balance'],str) or len(a['balance'])>64:raise ValueError('decimal string required')
        try:
            with localcontext() as ctx:
                ctx.prec=100
                d=Decimal(a['balance'])*scale
            if not d.is_finite() or d!=d.to_integral_value() or not 0<=d<=10**12:raise ValueError('nonexact amount')
            value=amount(int(d))
        except InvalidOperation as e:raise ValueError('decimal') from e
        nonce=a['nonce'];amount(nonce);storage=a['storage']
        if not isinstance(storage,dict) or len(storage)>4096:raise ValueError('storage')
        norm={}
        for k,v in storage.items():
            if str(int(k))!=k or not 0<=int(k)<=dcpm_stackvm.MASK or type(v)is not int or not 0<=v<=dcpm_stackvm.MASK:raise ValueError('storage word')
            norm[k]=v
        if not isinstance(a['code'],str) or len(a['code'])>32768:raise ValueError('code')
        code=bytes.fromhex(a['code'])
        if code:dcpm_stackvm.decode(code)
        elif norm:raise ValueError('noncontract storage')
        if not code:
            if owner in owners:raise ValueError('duplicate externally owned account mapping')
            owners.add(owner)
        rows.append((address,owner,value,nonce,code,norm));total+=value
    amount(total)
    new_root=patricia_root({bytes.fromhex(a):canonical({'owner':o,'balance':v,'nonce':n,'code_sha256':hashlib.sha256(c).hexdigest(),'storage':s}) for a,o,v,n,c,s in rows})
    w=runtime.workspace
    with runtime.tx() as db:
        for table in ('issued','credits','programs','tasks','receipts','contract_balances','contract_nonces','contract_grants'):
            if db.execute(f'SELECT 1 FROM {table} WHERE w=? LIMIT 1',(w,)).fetchone():raise ValueError('migration requires empty workspace')
        db.execute('CREATE TABLE IF NOT EXISTS migrated_accounts(w TEXT,address TEXT,owner TEXT,nonce INTEGER,PRIMARY KEY(w,address))')
        for a,o,v,n,c,s in rows:
            db.execute('INSERT INTO migrated_accounts VALUES(?,?,?,?)',(w,a,o,n))
            if c:
                db.execute('INSERT INTO programs VALUES(?,?,?,?,?,?,?)',(w,a,o,'migrated-'+a[:12],'stack',c,canonical(s).decode()))
                db.execute('INSERT INTO contract_balances VALUES(?,?,?)',(w,a,v))
            else:
                runtime.adjust(db,o,v)
            db.execute('INSERT INTO contract_nonces VALUES(?,?,?)',(w,a,n))
        db.execute('INSERT INTO issued VALUES(?,?)',(w,total))
        return {**runtime.receipt(db,'state.migrate',{'source_id':snapshot['source_id'],'source_root_claim':snapshot['source_root'],'snapshot_sha256':expected_sha256,'new_root':new_root,'supply':total,**({'legacy_proof':legacy_proof} if legacy_proof else {})}), 'historical_root_verified':legacy_proof is not None,'state_root':new_root,'profile':'dcpm-patricia-v1'}


def decode_rlp(raw):
    """Strict bounded RLP decoder for the recovered historical account field layout."""
    if not isinstance(raw,bytes) or not 1<=len(raw)<=2**20:raise ValueError('RLP size')
    def parse(i,end,depth):
        if i>=end or depth>16:raise ValueError('RLP bounds')
        b=raw[i];i+=1
        if b<0x80:return bytes([b]),i
        is_list=b>=0xc0;short=0xc0 if is_list else 0x80;long=0xf7 if is_list else 0xb7
        if b<=long:n=b-short
        else:
            width=b-long
            if width>4 or i+width>end or raw[i]==0:raise ValueError('RLP length')
            n=int.from_bytes(raw[i:i+width],'big');i+=width
            if n<56:raise ValueError('noncanonical RLP')
        finish=i+n
        if finish>end:raise ValueError('RLP truncation')
        if not is_list:
            if n==1 and raw[i]<0x80:raise ValueError('noncanonical RLP byte')
            return raw[i:finish],finish
        out=[]
        while i<finish:
            x,i=parse(i,finish,depth+1);out.append(x)
            if len(out)>4096:raise ValueError('RLP element budget')
        return out,i
    value,end=parse(0,len(raw),0)
    if end!=len(raw):raise ValueError('trailing RLP')
    return value


def historical_account(raw):
    """Matches get_account_state() in original deploycpm/dcpm_core.py, not missing trie internals."""
    fields=decode_rlp(raw)
    if not isinstance(fields,list) or len(fields) not in (4,5) or any(not isinstance(x,bytes) for x in fields):raise ValueError('historical account fields')
    def n(b):
        if len(b)>32 or b[:1]==b'\0':raise ValueError('historical integer')
        return int.from_bytes(b,'big')
    if len(fields[2]) not in (0,32) or len(fields[3]) not in (0,32):raise ValueError('historical hash')
    return {'nonce':n(fields[0]),'balance':n(fields[1]),'storage_root':fields[2].hex(),'code_hash':fields[3].hex(),'version':n(fields[4]) if len(fields)==5 else 0}


def historical_header(raw):
    if not isinstance(raw,bytes) or len(raw)<140:raise ValueError('historical header')
    return {'parent_hash':raw[:32].hex(),'state_root':raw[32:64].hex(),'transactions_root':raw[64:96].hex(),'receipts_root':raw[96:128].hex(),'block_number':int.from_bytes(raw[128:132],'big'),'timestamp':int.from_bytes(raw[132:136],'big'),'gas_limit':int.from_bytes(raw[136:140],'big')}
