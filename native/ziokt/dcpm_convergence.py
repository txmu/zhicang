"""Native DCPM convergence runtime. SQLite local authority, not Corium/ZCR.
All writes authenticated by the hosting MCP service or trusted local operator.
No automatic issuance, external settlement, package installation or host execution.
"""
import hashlib,json,os,re,sqlite3,time,uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path
from . import dcpm_stackvm,scpu

def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()
def label(v):
    if not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}",v):raise ValueError("identifier")
    return v
def text(v,maxlen=2048):
    if not isinstance(v,str) or not 1<=len(v.encode())<=maxlen or any(ord(c)<32 and c not in "\n\t" for c in v):raise ValueError("text")
    return v
def amount(v):
    if type(v)is not int or not 0<=v<=10**12:raise ValueError("integer amount")
    return v
def hexid(v):
    if not isinstance(v,str) or not re.fullmatch("[a-f0-9]{64}",v):raise ValueError("digest")
    return v
def exact(p,required,optional=()):
    if not isinstance(p,dict) or not set(required)<=set(p)<=set(required)|set(optional):raise ValueError("parameter shape")
def page(rows,offset,limit):
    if type(offset)is not int or not 0<=offset<=100000 or type(limit)is not int or not 1<=limit<=50:raise ValueError("pagination")
    return {"items":rows[offset:offset+limit],"complete":len(rows)<=offset+limit}

class StackAccounts:
    """Owner-scoped contract accounts under the current SQLite transaction."""

    def __init__(self, db, workspace, owner, runtime=None, intents=()):
        self.db, self.workspace, self.owner = db, workspace, owner
        self.active = set()
        self.runtime=runtime
        self.intents=list(intents)
        self.used=set()

    def load(self, address):
        row = self.db.execute(
            "SELECT code, storage FROM programs WHERE w=? AND id=? AND engine='stack' AND (owner=? OR EXISTS(SELECT 1 FROM contract_grants g WHERE g.w=programs.w AND g.id=programs.id AND g.grantee=?))",
            (self.workspace, address, self.owner,self.owner),
        ).fetchone()
        if row is None:
            raise PermissionError("call target must be a StackVM contract owned by the caller")
        return row["code"], {int(k): v for k, v in json.loads(row["storage"]).items()}

    def execute(self, address, code, storage, gas, depth, read_only, data, inputs=(), value=0):
        if address in self.active:
            raise ValueError("reentrant contract call")
        self.active.add(address)
        try:
            result = dcpm_stackvm.run(
                code, storage, inputs, gas, accounts=self, address=address,
                depth=depth, read_only=read_only, call_data=data, call_value=value,
            )
        finally:
            self.active.remove(address)
        state = result.pop("storage")
        if not read_only:
            self.db.execute(
                "UPDATE programs SET storage=? WHERE w=? AND id=?",
                (canonical(state).decode(), self.workspace, address),
            )
        return result

    def contract_owner(self,address):
        row=self.db.execute("SELECT owner FROM programs WHERE w=? AND id=? AND engine='stack'",(self.workspace,address)).fetchone()
        if not row:raise ValueError("contract account")
        return row[0]

    def balance(self, address):
        row=self.db.execute("SELECT b FROM contract_balances WHERE w=? AND id=?",(self.workspace,address)).fetchone()
        return row[0] if row else 0

    def adjust(self,address,delta):
        b=amount(self.balance(address)+delta)
        self.db.execute("INSERT INTO contract_balances VALUES(?,?,?) ON CONFLICT(w,id) DO UPDATE SET b=excluded.b",(self.workspace,address,b))

    def move(self,source,target,value):
        value=amount(value)
        if not value:return
        if not self.runtime or not self.runtime.credits:raise PermissionError("local credits disabled")
        self.adjust(source,-value);self.adjust(target,value)

    def fund(self,address,value):
        value=amount(value)
        if value:
            if not self.runtime or not self.runtime.credits:raise PermissionError("local credits disabled")
            self.runtime.adjust(self.db,self.owner,-value);self.adjust(address,value)

    def payout(self,address,value):
        value=amount(value)
        if value:
            if not self.runtime or not self.runtime.credits:raise PermissionError("local credits disabled")
            self.adjust(address,-value);self.runtime.adjust(self.db,self.contract_owner(address),value)

    def task_op(self,opcode,stack,address):
        if self.contract_owner(address)!=self.owner:raise PermissionError("foreign contract task authority")
        # Every task operation must match a one-time, explicitly authorized host intent.
        action={96:'create',97:'accept',98:'complete',99:'dispute',100:'resolve'}[opcode]
        if opcode==96:
            bounty=stack.pop();spec=stack.pop();match=lambda p:p.get('bounty')==bounty and digest({'title':p.get('title'),'description':p.get('description'),'arbitrator':p.get('arbitrator')})==f'{spec:064x}'
        elif opcode in (98,99,100):
            value=stack.pop();tid=stack.pop();field={98:'result',99:'reason',100:'worker_amount'}[opcode]
            match=lambda p:p.get('id')==f'{tid:032x}' and (p.get(field)==f'{value:064x}' if opcode==98 else digest(p.get(field))==f'{value:064x}' if opcode==99 else p.get(field)==value)
        else:
            tid=stack.pop();match=lambda p:p.get('id')==f'{tid:032x}'
        for i,intent in enumerate(self.intents):
            if i not in self.used and intent['action']==action and match(intent['params']):
                self.used.add(i)
                result=self.runtime.task(action,intent['params'],_db=self.db)
                return int(result['id'],16) if opcode==96 else 1
        raise PermissionError('explicit matching task intent required')

    def allocate(self, creator, init_code):
        dcpm_stackvm.decode(init_code)
        if self.db.execute("SELECT count(*) FROM programs WHERE w=?", (self.workspace,)).fetchone()[0] >= 1000:
            raise ValueError("program quota")
        nonce = self.db.execute(
            """INSERT INTO contract_nonces VALUES(?,?,1)
               ON CONFLICT(w,id) DO UPDATE SET nonce=nonce+1 RETURNING nonce""",
            (self.workspace, creator),
        ).fetchone()[0]
        address = digest(["dcpm-stack-create-v1", self.workspace, creator, nonce])
        self.db.execute(
            "INSERT INTO programs VALUES(?,?,?,?,?,?,?)",
            (self.workspace, address, self.contract_owner(creator), "contract-" + address[:12], "stack", b"", "{}"),
        )
        return address

    def install(self, address, code):
        self.db.execute("UPDATE programs SET code=? WHERE w=? AND id=?",
                        (code, self.workspace, address))


class Runtime:
    def __init__(self,path,workspace,actor,role,credits=False):
        self.path=Path(path);self.workspace=label(workspace)
        if not isinstance(actor,str) or not 1<=len(actor.encode())<=256:raise ValueError("actor")
        self.actor=actor;self.role=role;self.credits=credits is True
        if role not in {"reader","member","arbitrator","operator"}:raise PermissionError("role")
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.path.parent.is_symlink() or self.path.is_symlink():raise ValueError("unsafe path")
        fd=os.open(self.path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            if not __import__('stat').S_ISREG(os.fstat(fd).st_mode):raise ValueError("database file")
            os.fchmod(fd,0o600)
        finally:os.close(fd)
        with self.tx() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS credits(w TEXT,a TEXT,b INTEGER NOT NULL CHECK(b>=0),PRIMARY KEY(w,a));
            CREATE TABLE IF NOT EXISTS issued(w TEXT PRIMARY KEY,n INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS tasks(w TEXT,id TEXT,body TEXT,PRIMARY KEY(w,id));
            CREATE TABLE IF NOT EXISTS programs(w TEXT,id TEXT,owner TEXT,name TEXT,engine TEXT,code BLOB,storage TEXT,PRIMARY KEY(w,id));
            CREATE TABLE IF NOT EXISTS contract_grants(w TEXT,id TEXT,grantee TEXT,PRIMARY KEY(w,id,grantee));
            CREATE TABLE IF NOT EXISTS contract_balances(w TEXT,id TEXT,b INTEGER NOT NULL CHECK(b>=0),PRIMARY KEY(w,id));
            CREATE TABLE IF NOT EXISTS contract_nonces(w TEXT,id TEXT,nonce INTEGER NOT NULL,PRIMARY KEY(w,id));
            CREATE TABLE IF NOT EXISTS results(w TEXT,id TEXT,owner TEXT,program TEXT,body TEXT,PRIMARY KEY(w,id));
            CREATE TABLE IF NOT EXISTS receipts(w TEXT,seq INTEGER,hash TEXT,body TEXT,PRIMARY KEY(w,seq),UNIQUE(w,hash));
            CREATE TABLE IF NOT EXISTS redeemed(w TEXT,sender TEXT,nonce TEXT,digest TEXT,PRIMARY KEY(w,sender,nonce));
            """)
    @contextmanager
    def tx(self):
        db=sqlite3.connect(self.path,timeout=10,isolation_level=None);db.row_factory=sqlite3.Row
        try:
            db.execute("PRAGMA trusted_schema=OFF");db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:db.rollback();raise
        finally:db.close()
    def write(self):
        if self.role=="reader":raise PermissionError("write role required")
    def receipt(self,db,action,body):
        row=db.execute("SELECT seq,hash FROM receipts WHERE w=? ORDER BY seq DESC LIMIT 1",(self.workspace,)).fetchone()
        seq,prev=(row["seq"]+1,row["hash"]) if row else (1,"0"*64)
        if seq>100000:raise ValueError("receipt quota")
        record={"workspace":self.workspace,"actor":self.actor,"action":action,"seq":seq,"previous":prev,"timestamp":int(time.time()),"body":body}
        h=digest(record);db.execute("INSERT INTO receipts VALUES(?,?,?,?)",(self.workspace,seq,h,canonical(record).decode()))
        return {"receipt":h,"sequence":seq,"authority":"local-dcpm","consensus_confirmed":False}
    def balance(self,db,a):
        r=db.execute("SELECT b FROM credits WHERE w=? AND a=?",(self.workspace,a)).fetchone();return r[0] if r else 0
    def adjust(self,db,a,delta):
        b=self.balance(db,a)+delta
        if not 0<=b<=10**12:raise ValueError("insufficient credits or limit")
        db.execute("INSERT INTO credits VALUES(?,?,?) ON CONFLICT(w,a) DO UPDATE SET b=excluded.b",(self.workspace,a,b))
    def seed(self,allocations):
        """Local explicit one-time genesis; intentionally not exposed over MCP."""
        if self.role!="operator" or not self.credits:raise PermissionError("local operator credit genesis")
        if not isinstance(allocations,dict) or not 1<=len(allocations)<=128:raise ValueError("allocations")
        total=sum(amount(v) for v in allocations.values())
        if not 0<total<=10**12:raise ValueError("supply")
        with self.tx() as db:
            if db.execute("SELECT 1 FROM issued WHERE w=?",(self.workspace,)).fetchone():raise ValueError("genesis already applied")
            for a,v in allocations.items():
                if not isinstance(a,str) or not 1<=len(a.encode())<=256:raise ValueError("actor")
                self.adjust(db,a,v)
            db.execute("INSERT INTO issued VALUES(?,?)",(self.workspace,total))
            return self.receipt(db,"credit.genesis",{"allocations":allocations,"supply":total})
    def task(self,action,p,*,_db=None):
        self.write();w=self.workspace
        with (self.tx() if _db is None else nullcontext(_db)) as db:
            if action=="create":
                exact(p,("title","description","bounty"),("arbitrator",))
                bounty=amount(p["bounty"]);arb=p.get("arbitrator")
                if arb is not None and (not isinstance(arb,str) or not 1<=len(arb.encode())<=256 or arb==self.actor):raise ValueError("independent arbitrator")
                if bounty and not self.credits:raise PermissionError("local credits disabled")
                if db.execute("SELECT count(*) FROM tasks WHERE w=?",(w,)).fetchone()[0]>=10000:raise ValueError("task quota")
                t={"id":uuid.uuid4().hex,"title":text(p["title"],160),"description":text(p["description"]),"bounty":bounty,"escrow":bounty,"owner":self.actor,"worker":None,"arbitrator":arb,"state":"created","created":int(time.time()),"revision":1}
                self.adjust(db,self.actor,-bounty)
            else:
                extra={"accept":(),"complete":("result",),"verify":(),"dispute":("reason",),"resolve":("worker_amount",),"cancel":()}[action]
                exact(p,("id",*extra));row=db.execute("SELECT body FROM tasks WHERE w=? AND id=?",(w,p["id"])).fetchone()
                if row is None:raise KeyError("task")
                t=json.loads(row[0]);state=t["state"];owner=t["owner"];worker=t["worker"];escrow=t["escrow"]
                if action=="accept" and state=="created" and self.actor not in {owner,t["arbitrator"]}:t.update(state="assigned",worker=self.actor)
                elif action=="complete" and state=="assigned" and self.actor==worker:t.update(state="completed",result=hexid(p["result"]))
                elif action=="verify" and state=="completed" and self.actor==owner:
                    self.adjust(db,worker,escrow);t.update(state="verified",escrow=0)
                elif action=="cancel" and state=="created" and self.actor==owner:
                    self.adjust(db,owner,escrow);t.update(state="cancelled",escrow=0)
                elif action=="dispute" and state in {"assigned","completed"} and self.actor in {owner,worker} and t["arbitrator"]:
                    t.update(state="disputed",reason=text(p["reason"]))
                elif action=="resolve" and state=="disputed" and self.role=="arbitrator" and self.actor==t["arbitrator"] and self.actor not in {owner,worker}:
                    pay=amount(p["worker_amount"])
                    if pay>escrow:raise ValueError("resolution exceeds escrow")
                    self.adjust(db,worker,pay);self.adjust(db,owner,escrow-pay);t.update(state="resolved",escrow=0,worker_amount=pay)
                else:raise PermissionError("task state or authority")
                t["revision"]+=1
            db.execute("INSERT INTO tasks VALUES(?,?,?) ON CONFLICT(w,id) DO UPDATE SET body=excluded.body",(w,t["id"],canonical(t).decode()))
            return {**t,**self.receipt(db,"task."+action,t)}
    def transfer(self,p):
        self.write();exact(p,("recipient","amount"))
        if not self.credits:raise PermissionError("local credits disabled")
        dest=p["recipient"];value=amount(p["amount"])
        if not isinstance(dest,str) or not 1<=len(dest.encode())<=256 or dest==self.actor or not value:raise ValueError("recipient or amount")
        with self.tx() as db:
            self.adjust(db,self.actor,-value);self.adjust(db,dest,value)
            return self.receipt(db,"credit.transfer",{"recipient":dest,"amount":value})
    def redeem(self,p,pinned_key):
        self.write();exact(p,("envelope",))
        if not self.credits:raise PermissionError("local credits disabled")
        from .dcpm_wallet import verify
        verified=verify(p["envelope"],pinned_key);body=verified["body"]
        if body["workspace"]!=self.workspace or body["recipient"]!=self.actor:raise PermissionError("intent workspace or recipient")
        with self.tx() as db:
            db.execute("INSERT INTO redeemed VALUES(?,?,?,?)",(self.workspace,body["sender"],body["nonce"],verified["intent"]))
            self.adjust(db,body["sender"],-body["amount"]);self.adjust(db,self.actor,body["amount"])
            return {**self.receipt(db,"credit.redeem",{"intent":verified["intent"],"sender":body["sender"],"amount":body["amount"]}),"settled_locally":True}
    def deploy(self,p):
        self.write();exact(p,("name","engine","code"))
        name=text(p["name"],128);engine=p["engine"]
        if engine=="stack":
            if not isinstance(p["code"],str) or len(p["code"])>32768:raise ValueError("code")
            code=bytes.fromhex(p["code"]);dcpm_stackvm.decode(code)
        elif engine=="scpu":
            code=text(p["code"],32768).encode()
            ins=[i for line in p["code"].splitlines() if (i:=scpu.parse_instruction(line)) is not None]
            if not 1<=len(ins)<=4096:raise ValueError("program size")
        else:raise ValueError("engine")
        ident=hashlib.sha256(canonical([self.workspace,self.actor,name,engine])+code).hexdigest()
        with self.tx() as db:
            if db.execute("SELECT count(*) FROM programs WHERE w=?",(self.workspace,)).fetchone()[0]>=1000:raise ValueError("program quota")
            db.execute("INSERT INTO programs VALUES(?,?,?,?,?,?,?)",(self.workspace,ident,self.actor,name,engine,code,"{}"))
            return {"id":ident,"sha256":hashlib.sha256(code).hexdigest(),**self.receipt(db,"program.deploy",{"id":ident,"engine":engine})}
    def grant(self,p):
        self.write();exact(p,('id','grantee','allowed'));a=hexid(p['id']);g=text(p['grantee'],256)
        if type(p['allowed']) is not bool or g==self.actor:raise ValueError('grant')
        with self.tx() as db:
            row=db.execute("SELECT owner FROM programs WHERE w=? AND id=? AND engine='stack'",(self.workspace,a)).fetchone()
            if not row or row[0]!=self.actor:raise PermissionError('contract owner')
            if p['allowed']:db.execute('INSERT OR IGNORE INTO contract_grants VALUES(?,?,?)',(self.workspace,a,g))
            else:db.execute('DELETE FROM contract_grants WHERE w=? AND id=? AND grantee=?',(self.workspace,a,g))
            return self.receipt(db,'contract.grant',p)
    def invoke(self,p):
        self.write();exact(p,("id",),("inputs","budget","value","task_intents"))
        value=amount(p.get("value",0));intents=p.get("task_intents",[])
        if not isinstance(intents,list) or len(intents)>16:raise ValueError("task intents")
        for intent in intents:
            exact(intent,("action","params"))
            if intent["action"] not in {"create","accept","complete","dispute","resolve"} or not isinstance(intent["params"],dict):raise ValueError("task intent")
        with self.tx() as db:
            row=db.execute("SELECT * FROM programs WHERE w=? AND id=?",(self.workspace,hexid(p["id"]))).fetchone()
            if row is None or (row["engine"]!="stack" and row["owner"]!=self.actor):raise PermissionError("program owner required")
            if db.execute("SELECT count(*) FROM results WHERE w=?",(self.workspace,)).fetchone()[0]>=10000:raise ValueError("result quota")
            if row["engine"]=="stack":
                accounts = StackAccounts(db, self.workspace, self.actor, self, intents)
                code, state = accounts.load(row["id"])
                accounts.fund(row["id"],value)
                result = accounts.execute(row["id"], code, state, p.get("budget", 100000),
                                          0, False, (), p.get("inputs", []), value=value)
                if len(accounts.used)!=len(intents):raise ValueError("unused task intent")
            else:
                if p.get("inputs") or value or intents:raise ValueError("SCPU inputs are instructions; no value or task intents")
                result=scpu.run(row["code"].decode(),p.get("budget",10000))
            body=canonical(result)
            if len(body)>131072:raise ValueError("result size")
            ident=digest([row["id"],uuid.uuid4().hex, result])
            db.execute("INSERT INTO results VALUES(?,?,?,?,?)",(self.workspace,ident,self.actor,row["id"],body.decode()))
            return {"id":ident,"result":result,"sha256":hashlib.sha256(body).hexdigest(),**self.receipt(db,"program.invoke",{"id":ident,"program":row["id"]})}
    def read(self,action,p):
        w=self.workspace
        with self.tx() as db:
            if action=="status":
                exact(p,());return {"workspace":w,"role":self.role,"credit_enabled":self.credits,"balance":self.balance(db,self.actor) if self.credits else None,"authority":"local-dcpm","consensus_confirmed":False}
            if action=="account":
                exact(p,("id",));a=hexid(p["id"]);row=db.execute("SELECT owner,engine FROM programs WHERE w=? AND id=?",(w,a)).fetchone()
                if not row or row["engine"]!="stack":raise PermissionError("StackVM account")
                StackAccounts(db,w,self.actor).load(a)
                nonce=db.execute("SELECT nonce FROM contract_nonces WHERE w=? AND id=?",(w,a)).fetchone()
                return {"id":a,"balance":StackAccounts(db,w,self.actor).balance(a),"nonce":nonce[0] if nonce else 0,"authority":"local-dcpm"}
            if action=="receipt":
                exact(p,("id",));row=db.execute("SELECT body FROM receipts WHERE w=? AND hash=?",(w,hexid(p["id"]))).fetchone()
                if row is None:raise KeyError("receipt")
                value=json.loads(row[0])
                if value["actor"]!=self.actor:raise PermissionError("own receipt")
                return value
            if action=="program":
                exact(p,("id",));row=db.execute("SELECT * FROM programs WHERE w=? AND id=? AND owner=?",(w,hexid(p["id"]),self.actor)).fetchone()
                if row is None:raise PermissionError("own program")
                return {"id":row["id"],"name":row["name"],"engine":row["engine"],"code":row["code"].hex() if row["engine"]=="stack" else row["code"].decode(),"sha256":hashlib.sha256(row["code"]).hexdigest()}
            if action=="result":
                exact(p,("id",));row=db.execute("SELECT body FROM results WHERE w=? AND id=? AND owner=?",(w,hexid(p["id"]),self.actor)).fetchone()
                if not row:raise PermissionError("own result")
                return json.loads(row[0])
            exact(p,(),("offset","limit"));offset=p.get("offset",0);limit=p.get("limit",32)
            if type(offset)is not int or not 0<=offset<=100000 or type(limit)is not int or not 1<=limit<=50:raise ValueError("pagination")
            if action=="tasks":
                rows=[json.loads(r[0]) for r in db.execute("SELECT body FROM tasks WHERE w=? ORDER BY id LIMIT ? OFFSET ?",(w,limit+1,offset))]
                rows=[{"id":t["id"],"title":t["title"],"text":t["state"]+" · "+t["description"],"author":t["owner"],"timestamp":t["created"],"version":str(t["revision"])} for t in rows]
            elif action in {"packages","binaries"}:
                rows=[]
                sql="SELECT id,name,engine,code FROM programs WHERE w=? AND owner=?"
                args=[w,self.actor]
                if action=="binaries":
                    sql+=" UNION ALL SELECT id,'result-'||substr(id,1,12),'result',CAST(body AS BLOB) FROM results WHERE w=? AND owner=?";args.extend([w,self.actor])
                for r in db.execute(sql+" ORDER BY id LIMIT ? OFFSET ?",(*args,limit+1,offset)):
                    row={"id":r["id"],"name":r["name"],"sha256":hashlib.sha256(r["code"]).hexdigest(),"size":len(r["code"]),"kind":"package" if action=="packages" else "object"}
                    if action=="packages":row.update(version="1",repo="dcpm-compute",status="local-program-not-installable")
                    else:row.update(locator=("dcpm-result:" if r["engine"]=="result" else "dcpm-program:")+r["id"])
                    rows.append(row)
            else:raise ValueError("action")
            return {"items":rows[:limit],"complete":len(rows)<=limit}
def from_service(service,principal):
    client=service.client(principal["client"])
    if not client or not set(principal["scopes"])<=set(client.get("scopes",[])):raise PermissionError("current account authorization")
    c=service.current().get("dcpm_convergence",{})
    if c.get("enabled") is not True:raise PermissionError("DCPM convergence disabled")
    grant=c.get("accounts",{}).get(principal["client"])
    if not isinstance(grant,dict) or set(grant)!={"workspace","role"}:raise PermissionError("explicit workspace assignment")
    workspace=label(grant["workspace"])
    return Runtime(service.root/"dcpm-convergence"/"state.sqlite",workspace,principal["client"],grant["role"],workspace in c.get("credit_workspaces",[]))
def dispatch(service,principal,method,args):
    rt=from_service(service,principal)
    if method.startswith("task."):
        p=args["params"]
        if method=="task.create" and p.get("arbitrator") is not None:
            a=service.current()["dcpm_convergence"]["accounts"].get(p["arbitrator"])
            if not isinstance(a,dict) or a.get("workspace")!=rt.workspace or a.get("role")!="arbitrator":raise PermissionError("assigned independent arbitrator")
        return rt.task(method[5:],p)
    if method=="redeem":
        p=args["params"];exact(p,("envelope",))
        body=p["envelope"]["body"];sender=body["sender"]
        conf=service.current()["dcpm_convergence"]
        grant=conf["accounts"].get(sender)
        key=conf.get("wallet_public_keys",{}).get(sender)
        if not isinstance(grant,dict) or grant.get("workspace")!=rt.workspace or not isinstance(key,str):raise PermissionError("sender key and workspace")
        return rt.redeem(p,key)
    if method=="transfer":
        p=args["params"];exact(p,("recipient","amount"))
        grant=service.current()["dcpm_convergence"]["accounts"].get(p["recipient"])
        if not isinstance(grant,dict) or grant.get("workspace")!=rt.workspace:raise PermissionError("recipient workspace")
        return rt.transfer(p)
    if method=="grant":
        p=args['params'];exact(p,('id','grantee','allowed'))
        grant=service.current()['dcpm_convergence']['accounts'].get(p['grantee'])
        if p['allowed'] and (not isinstance(grant,dict) or grant.get('workspace')!=rt.workspace or grant.get('role')=='reader'):raise PermissionError('grantee workspace or role')
        return rt.grant(p)
    if method=="deploy":return rt.deploy(args["params"])
    if method=="invoke":
        p=args["params"]
        for intent in p.get("task_intents",[]):
            if intent.get("action")=="create" and intent["params"].get("arbitrator") is not None:
                a=service.current()["dcpm_convergence"]["accounts"].get(intent["params"]["arbitrator"])
                if not isinstance(a,dict) or a.get("workspace")!=rt.workspace or a.get("role")!="arbitrator":raise PermissionError("assigned independent arbitrator")
        return rt.invoke(p)
    if method.startswith("coin."):
        from .dcpm_coin_access import dispatch_coin
        return dispatch_coin(service,rt,method[5:],args)
    return rt.read(method,args.get("params",args))
