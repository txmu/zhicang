"""ZCR-only Boron API. No wallet/validator private keys, no legacy fallback."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import hashlib, json, os, re, stat, subprocess, tempfile, threading, fcntl
from pathlib import Path
from urllib.parse import parse_qs
from .gui_api import GuiError

BASE = '/api/gateway/liquidity'
LIMIT = 32 * 1024 * 1024
STATE_LIMIT = capacity("BORON_ZCR_HTTP_STATE_LIMIT", 128 * 1024 * 1024)
MAX_QUEUE = capacity("BORON_ZCR_HTTP_MAX_QUEUE", 128)
MAX_QUEUE_BYTES = capacity("BORON_ZCR_HTTP_MAX_QUEUE_BYTES", 64 * 1024 * 1024)
READ = {'status','operations','pending','peer','genesis','block','view-info'}
WRITE = {'transactions','candidate','commit','statement','discard','view-proposal'}
ROUTES = {BASE+'/'+x for x in READ|WRITE}
HEX = re.compile(r'[0-9a-f]{64}\Z')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z')

def unique(pairs):
    d = {}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate JSON field')
        d[k] = v
    return d

def reject(_): raise ValueError('integer JSON required')
def integer(s):
    if len(s)>20: raise ValueError('integer too large')
    n=int(s)
    if not 0<=n<=2**64-1: raise ValueError('integer outside u64')
    return n

def decode(raw, limit=LIMIT):
    if len(raw)>limit: raise ValueError('JSON exceeds budget')
    # Scan nesting before JSON recursion; strings are bounded by the envelope.
    depth=0; quoted=False; escaped=False
    for c in raw:
        if quoted:
            if escaped: escaped=False
            elif c==92: escaped=True
            elif c==34: quoted=False
        elif c==34: quoted=True
        elif c in (91,123):
            depth+=1
            if depth>32: raise ValueError('JSON depth')
        elif c in (93,125): depth-=1
    return json.loads(raw, object_pairs_hook=unique,parse_int=integer,parse_float=reject,parse_constant=reject)

def encode(obj): return json.dumps(obj,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def private_dir(p):
    m=p.lstat().st_mode
    if not stat.S_ISDIR(m) or m&0o077: raise ValueError('private directory required')

def private_file(p):
    m=p.lstat().st_mode
    if not stat.S_ISREG(m) or m&0o077: raise ValueError('private regular file required')

def hash_file(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def token(s):
    if not isinstance(s,str) or not HEX.fullmatch(s): raise ValueError('digest required')
    return s

def body(request):
    lengths=request.headers.get_all('Content-Length',[])
    if len(lengths)!=1 or not re.fullmatch(r'[0-9]{1,9}',lengths[0]) or request.headers.get('Transfer-Encoding') or request.headers.get('Content-Encoding') or request.headers.get_content_type()!='application/json': raise ValueError('invalid envelope')
    n=int(lengths[0]);
    if not 0<n<=LIMIT: raise ValueError('request size')
    request.connection.settimeout(15)
    raw=request.rfile.read(n)
    if len(raw)!=n: raise ValueError('truncated request')
    obj=decode(raw)
    if type(obj) is not dict: raise ValueError('object required')
    return obj

class Backend:
    def __init__(self,config, *, serving=True):
        self.root=Path(config['boron_zcr_profile']).absolute(); self.binary=Path(config['boron_zcr_binary']).absolute()
        self.pin=token(config['boron_zcr_sha256']); self.network=config['network']; self.lock=threading.Lock()
        self.genesis=self.root/'genesis.json'; self.ledger=self.root/'ledger'; self.queue=self.root/'gateway-pending'
        self.check()
        self.queue.mkdir(mode=0o700,exist_ok=True); private_dir(self.queue)
        self._lease=None
        if serving:
            self._lease=os.fdopen(os.open(self.root/'gateway.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'rb+')
            try: fcntl.flock(self._lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError: self._lease.close(); raise
        try:
            version=subprocess.run([str(self.binary),'--version'],capture_output=True,check=True,timeout=5).stdout.decode().strip()
            if version!='ziokt-zcr 0.5.6 (zcr-1)': raise ValueError('wrong ZCR runtime version')
            token(self.call('genesis-id',state=False)); self.state()
            if self.view_info(0).get('consensus')!='boron-weighted-view-v1': raise ValueError('weighted Boron view required')
        except BaseException:
            self.close(); raise
    def close(self):
        if self._lease is not None: self._lease.close(); self._lease=None
    def check(self):
        private_dir(self.root); private_file(self.root/'authority.json'); private_file(self.genesis); private_dir(self.ledger)
        m=decode((self.root/'authority.json').read_bytes(),65536)
        if m.get('authority')!='zcr-v5-experimental' or m.get('network')!=self.network or os.path.lexists(self.root/'corium') or hash_file(self.genesis)!=m.get('genesis_sha256'): raise ValueError('wrong authority or genesis')
        if not stat.S_ISREG(self.binary.lstat().st_mode) or hash_file(self.binary)!=self.pin: raise ValueError('ZCR binary pin mismatch')
    def call(self,op,*args,state=True):
        self.check()
        cmd=[str(self.binary),'ledger',op,str(self.genesis)]
        if state: cmd.append(str(self.ledger))
        with tempfile.TemporaryFile() as out:
            subprocess.run(cmd+list(map(str,args)),stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,timeout=120,check=True)
            if out.tell()>STATE_LIMIT: raise ValueError('native output budget')
            out.seek(0); return out.read().decode('utf-8').strip()
    def state(self):
        s=decode(self.call('status').encode(),STATE_LIMIT)
        if type(s.get('boron')) is not dict: raise ValueError('Boron state required')
        return s
    def file_call(self,op,obj,*args,output=False,state=True):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input.json'; p.write_bytes(encode(obj)); p.chmod(0o600)
            if output:
                dest=Path(d)/'output'; self.call(op,p,*args,dest,state=state); return dest.read_bytes()
            return self.call(op,p,*args,state=state)
    def view_info(self,view):
        return decode(self.call('view','info',str(view)).encode())
    def view_proposal(self,obj):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'proposal.json'; p.write_bytes(encode(obj)); p.chmod(0o600)
            return decode(self.call('view','check-proposal',p).encode())
    def receipt(self,txid):
        res=decode(self.call('receipt',token(txid)).encode())
        if res['phase']=='not-observed' and (self.queue/(txid+'.json')).is_file(): res['phase']='pending-native-consensus'
        return dict(res,transaction_hash=txid)
    def submit(self,tx):
        txid=token(self.file_call('tx-id',tx)); path=self.queue/(txid+'.json')
        previous=self.receipt(txid)
        if previous['phase']=='on-chain': return previous
        if token(self.file_call('check-tx',tx))!=txid: raise ValueError('native transaction ID mismatch')
        if path.exists(): return self.receipt(txid)
        data=encode(tx); entries=list(self.queue.glob('*.json'))
        if len(entries)>=MAX_QUEUE or sum(p.stat().st_size for p in entries)+len(data)>MAX_QUEUE_BYTES: raise ValueError('pending queue full')
        with tempfile.NamedTemporaryFile(dir=self.queue,delete=False) as f:
            tmp=Path(f.name); f.write(data); f.flush(); os.fsync(f.fileno())
        try:
            try: os.link(tmp,path)
            except FileExistsError: pass
        finally: tmp.unlink()
        return self.receipt(txid)
    def pending(self): return sorted(p.stem for p in self.queue.glob('*.json') if HEX.fullmatch(p.stem))
    def query(self,params):
        if not params:
            s=self.state(); e=s['boron']
            return {'enabled':True,'authority':'zcr-v5-experimental','network':self.network,'genesis':self.call('genesis-id',state=False),'height':s['height'],'tip':s['tip'],'migration_count':len(s.get('migrations',{})),'private_title_count':len(s.get('private_titles',{})), 'anonymous_title_count':len(s.get('anonymous_pool',{}).get('admitted',[]))+len(s.get('anonymous_pool',{}).get('imports',[]))-len(s.get('anonymous_pool',{}).get('exports',{})), 'registry_decision_count':len(s.get('registry_decisions',{})),'active_collateral_count':len(s.get('collateral',{})),'note_migration_imported':str(e.get('note_migrations',{}).get('imported',0)),'note_migration_exported':str(e.get('note_migrations',{}).get('exported',0)),'policy':e['policy'],'issued_units':str(e['issued_units']),'validator_epoch':e['validator_epoch'],'validator_weights':{k:str(v) for k,v in e['validator_weights'].items()}}
        if len(params)!=1: raise ValueError('one query required')
        k,v=next(iter(params.items()))
        if k=='token_id': return decode(self.call('boron-backing',token(v)).encode())
        if k=='event_id': return decode(self.call('boron-share-event',token(v)).encode())
        if k=='transaction_id': return self.receipt(token(v))
        s=self.state(); e=s['boron']
        if k=='owner' and ID.fullmatch(v): return {'owner':v,'balance_units':str(e['balances'].get(v,0)),'account':s['accounts'].get(v)}
        if k=='export_id':
            token(v); return {'outgoing':e['bridge']['outgoing'].get(v),'incoming':e['bridge']['incoming'].get(v)}
        if k=='anonymous_title_export': return decode(self.call('anonymous-title-export-event',token(v)).encode())
        if k=='private_title': return {'private_title':s.get('private_titles',{}).get(token(v)), 'collateral':s.get('collateral',{}).get(v)}
        if k=='registry_receipt': return {'decision':s.get('registry_decisions',{}).get(token(v))}
        if k=='authorization_id': return {'authorization':e['public_authorizations'].get(token(v))}
        if k=='note_migration_event': return decode(self.call('note-migration-event',token(v)).encode())
        if k=='anonymous_after':
            if v and not re.fullmatch(r'[a-f0-9]{128}',v): raise ValueError('title cursor')
            keys=sorted(k for k in s.get('anonymous_pool',{}).get('commitments',[]) if k>v)[:257]; page=keys[:256]
            return {'commitments':page,'next':page[-1] if len(keys)>256 else None}
        if k=='anonymous_nullifier':
            if not re.fullmatch(r'[a-f0-9]{128}',v): raise ValueError('title nullifier')
            return {'spent':v in s.get('anonymous_pool',{}).get('nullifiers',[])}
        if k=='note_after':
            if v and not re.fullmatch(r'[a-f0-9]{128}',v): raise ValueError('note cursor')
            keys=sorted(k for k in e['notes']['keys'] if k>v)[:257]; page=keys[:256]
            return {'notes':[{'key':k,'amount':str(e['notes']['keys'][k])} for k in page],'next':page[-1] if len(keys)>256 else None}
        raise ValueError('unknown query')

ACTIONS={'anonymous-title-export':['transfer'],'anonymous-title-import':['event','approvals'],'private-title-pool-admission':['admission','owner_signature','proof'],'anonymous-title-move':['movement'],'private-title-move':['asset','recipient','owner_signature','recipient_signature'],'registry-decision':['decision','authority_signature'],'corium-migration':['claim','approvals'],'collateral-release':['asset','creditor_signature'],'boron-note-export':['inputs','destination','outputs'],'boron-note-import':['event','approvals'],'transfer':['recipient','amount'],'open':['account','keys','amount'],'rotate':['keys'],'transfer-title':['asset','recipient'],'boron-deposit':['outputs'],'boron-spend':['inputs','outputs'],'boron-public-use':['authorization'],'boron-share':['command']}
SHARES={'export':['asset','destination','recipient','deadline'],'import':['certificate'],'move':['export','recipient','sequence'],'sync-owner':['certificate'],'return':['export','sequence'],'restore':['certificate'],'handoff':['export','recipient','sequence','next_chain','deadline'],'relay':['certificate'],'cancel':['certificate'],'reclaim':['certificate'],'dispose':['export','recipient','sequence'],'settle':['certificate']}

def dispatch(request,gateway,parts):
    if not parts.path.startswith(BASE+'/'): return False
    backend=gateway.boron_zcr
    writing=request.command=='POST'
    if writing: request.close_connection=True
    try:
        request.check_gui_origin(); route=parts.path[len(BASE)+1:]
        if route not in READ|WRITE: request.send(404,{'error':'ZCR_ROUTE'}); return True
        if (writing and route not in WRITE) or (not writing and (request.command not in ('GET','HEAD') or route not in READ)): request.send(405,{'error':'ZCR_METHOD'}); return True
        if route not in ('status','pending','block','view-info') and parts.query: raise ValueError('unexpected query')
        params=parse_qs(parts.query,strict_parsing=True,keep_blank_values=True,max_num_fields=1)
        params={k:v[0] for k,v in params.items()}
        if writing or route=='pending':
            if writing and gateway.config.get('boron_liquidity_writes') is not True: request.send(403,{'error':'LIQUIDITY_WRITE_DISABLED'}); return True
            creds=request.headers.get_all('Authorization',[])
            if not request.verify_admin(creds[0] if len(creds)==1 else ''): return True
        if not backend.lock.acquire(blocking=False): request.send(429,{'error':'ZCR_BUSY'}); return True
        try:
            backend.check()
            if route=='status': result=backend.query(params)
            elif route=='operations': result={'authority':'zcr-v5-experimental','schema':'boron.zcr-operations.v5','write_enabled':gateway.config.get('boron_liquidity_writes') is True,'consensus':'boron-weighted-view-v1','actions':ACTIONS,'optional_action_fields':{'corium-migration':['collateral_approval','anonymous_proof']},'share_commands':SHARES,'block_amendments':['next_validators','boron_next_weights','next_communities','issue_titles','boron_policy','boron_peers','boron_public_authorizations','community_votes','title_migration_peers'],'routes':sorted(ROUTES)}
            elif route=='genesis': backend.check(); result=decode(backend.genesis.read_bytes())
            elif route=='peer': result=decode(backend.call('boron-peer').encode())
            elif route=='view-info':
                if params and (set(params)!={'view'} or not re.fullmatch(r'[0-9]{1,7}',params['view']) or int(params['view'])>1000000): raise ValueError('invalid view')
                result=backend.view_info(int(params.get('view','0')))
            elif route=='block':
                if set(params)!={'height'} or not re.fullmatch(r'[1-9][0-9]{0,19}',params['height']) or int(params['height'])>2**64-1: raise ValueError('block height required')
                result=decode(backend.call('block',params['height']).encode())
            elif route=='pending':
                if not params: result={'pending':backend.pending()}
                elif set(params)=={'id'}: result=decode((backend.queue/(token(params['id'])+'.json')).read_bytes())
                else: raise ValueError('pending query')
            else:
                obj=body(request)
                if route=='transactions': result=backend.submit(obj)
                elif route=='candidate': result=decode(backend.file_call('preview',obj).encode())
                elif route=='view-proposal': result=backend.view_proposal(obj)
                elif route=='commit':
                    tip=token(backend.file_call('commit',obj)); result={'phase':'on-chain','tip':tip}
                    # Explicit discard removes pending entries; receipt always prefers finality.
                elif route=='statement':
                    import base64
                    if set(obj)=={'body','index'} and type(obj['index']) is int and 0<=obj['index']<4:
                        statement=backend.file_call('boron-spend-statement',obj['body'],obj['index'],output=True)
                    elif set(obj)=={'body','role'} and obj['role'] in ('spend','receive'):
                        statement=backend.file_call('anonymous-title-move-statement',obj['body'],obj['role'],output=True)
                    elif set(obj)=={'claim','mode'} and obj['mode']=='anonymous-admission':
                        statement=backend.file_call('anonymous-title-admission-statement',obj['claim'],output=True,state=False)
                    elif set(obj)=={'body','role','mode'} and obj['mode']=='anonymous-title-export' and obj['role'] in ('spend','receive'):
                        statement=backend.file_call('anonymous-title-export-statement',obj['body'],obj['role'],output=True)
                    elif set(obj)=={'admission','mode'} and obj['mode']=='private-title-pool':
                        statement=backend.file_call('private-title-pool-statement',obj['admission'],output=True)
                    else: raise ValueError('statement request')
                    result={'statement':base64.b64encode(statement).decode()}
                elif route=='discard':
                    if set(obj)!={'id'}: raise ValueError('discard request')
                    (backend.queue/(token(obj['id'])+'.json')).unlink(missing_ok=True); result={'discarded':obj['id']}
        finally: backend.lock.release()
        request.send(202 if route=='transactions' and result.get('phase')=='pending-native-consensus' else 200,result,pad=False)
    except GuiError as e: request.send(e.status,{'error':'ZCR_ORIGIN'})
    except subprocess.CalledProcessError: request.send(422 if writing else 503,{'error':'ZCR_NATIVE_REJECTED'})
    except (OSError,subprocess.TimeoutExpired): request.send(503,{'error':'ZCR_UNAVAILABLE'})
    except (ValueError,KeyError,TypeError,UnicodeError): request.send(400,{'error':'ZCR_INVALID_REQUEST'})
    return True
