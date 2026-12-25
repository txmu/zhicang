"""Repaired PyAsm/SCPU, with isolated word memory and bounded execution.

An optional operator-supplied adapter exposes historical memory call shapes.
Floating point is local computation, never a consensus primitive.
"""
import math, re, json

ALIASES=dict(zip("m u l s a b x d f t + - * / v w q e r c".split(),
                 "MAP UMAP LOD STR ADD SUB MUL DIV LDF STF ADF SUBF MULF DIVF LDV STV ADDV SUBV MULV DIVV".split()))
ARITY={**dict.fromkeys("MAP LDA STA LOD STR LDI MOV LDF STF LDV STV JZ JNZ ADDISR ADDXHR IADDXHR".split(),2),
       **dict.fromkeys("ADD SUB MUL DIV MOD AND OR XOR CMP ADF SUBF MULF DIVF ADDV SUBV MULV DIVV".split(),3),
       **dict.fromkeys("UMAP JMP INT PUSH POP CALL".split(),1),
       **dict.fromkeys("HALT RET ENI DIS TICK NOP IRET".split(),0)}
MASK=(1<<64)-1
def parse_instruction(line):
    if not isinstance(line,str) or len(line)>1024: raise ValueError("instruction length")
    line=re.split(r"[;#]",line,maxsplit=1)[0].strip()
    if not line:return None
    parts=line.split(maxsplit=1); op=ALIASES.get(parts[0],parts[0].upper())
    tail=parts[1] if len(parts)>1 else ""
    tokens=re.findall(r"\[[^\]]*\]|[^\s,]+",tail)
    if op not in ARITY or len(tokens)!=ARITY[op]:raise ValueError("invalid instruction/arity: "+op)
    def integer(s):
        if not re.fullmatch(r"[+-]?(?:0[xX][0-9a-fA-F]+|\d+)",s):raise ValueError("integer operand")
        v=int(s,16) if "x" in s.lower() else int(s,10)
        if not -(1<<63)<=v<=MASK:raise ValueError("word bounds")
        return v
    out=[]
    for i,t in enumerate(tokens):
        if op=="LDV" and i==1:
            v=json.loads(t)
            if not isinstance(v,list) or len(v)!=4 or any(type(x)is not int or not -(1<<63)<=x<=MASK for x in v):raise ValueError("vector")
            out.append(v)
        elif op=="LDF" and i==1:
            if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?",t):raise ValueError("float")
            f=float(t)
            if not math.isfinite(f):raise ValueError("nonfinite")
            out.append(f)
        elif op in {"ADDXHR","IADDXHR"} and i==0:
            if t.upper() not in ImprovedRealisticCPU.EXCEPTIONS:raise ValueError("exception")
            out.append(t.upper())
        else:out.append(integer(t))
    return (op,*out)

class PoolMemoryPort:
    """Adapt an initialized in-process historical memory object.

    The operator supplies the backend and owner. A program can neither choose
    an owner nor load a host module. The backend implements its own access
    checks. Opt into its historical codecs only for trusted stored data.
    """

    def __init__(self, backend, owner, *, classic=False, codecs=False):
        if owner is None:
            raise ValueError("external memory owner is required")
        self.owner = owner
        self.load = backend.read_memory if classic else backend.read
        self.store = backend.write_memory if classic else backend.write
        self.encode = (lambda word: backend.encrypt(backend.compress(word))) if codecs else (lambda value: value)
        self.decode = (lambda data: backend.decompress(backend.decrypt(data))) if codecs else (lambda value: value)

    def read(self, address):
        value = self.decode(self.load(address, self.owner))
        if type(value) is not int or not 0 <= value <= MASK:
            raise ValueError("invalid external memory word")
        return value

    def write(self, address, value):
        self.store(address, self.encode(value), self.owner)


class ImprovedRealisticCPU:
    EXCEPTIONS={"INVALID_OPCODE":0,"INVALID_ADDRESS":1,"DIVIDE_BY_ZERO":2}
    def __init__(self,memory_type="Page",memory_size=1024,page_size=256,num_pages=4,num_general_registers=16,num_float_registers=8,num_vector_registers=8, *, memory_port=None, memory_owner=None):
        if memory_type not in {"Legacy","Page","Seg"}:raise ValueError("memory type")
        if any(type(v)is not int for v in (memory_size,page_size,num_pages,num_general_registers,num_float_registers,num_vector_registers)) or not 1<=memory_size<=65536 or not 1<=page_size<=memory_size or not 1<=num_pages<=256 or num_pages*page_size>memory_size or any(not 1<=v<=64 for v in (num_general_registers,num_float_registers,num_vector_registers)):raise ValueError("machine limits")
        if memory_port is not None and (not isinstance(memory_port, PoolMemoryPort)
                                        or memory_owner is None or memory_port.owner != memory_owner):
            raise ValueError("bound external memory port required")
        self.memory_port = memory_port
        self.memory_size = memory_size
        self.memory = [0] * memory_size if memory_port is None else None
        self.page_size=page_size; self.num_pages=num_pages; self.page_table=list(range(num_pages))
        self.registers=[0]*num_general_registers;self.float_registers=[0.0]*num_float_registers;self.vector_registers=[[0]*4 for _ in range(num_vector_registers)]
        self.pc=0;self.stack=[];self.calls=[];self.interrupt_enabled=False;self.interrupts={};self.exception_handlers={};self.steps=0;self.halted=False
    def map_page(self,v,p):
        if not 0<=v<self.num_pages or not 0<=p<self.memory_size//self.page_size:raise IndexError("page")
        self.page_table[v]=p
    def unmap_page(self,v):
        if not 0<=v<self.num_pages:raise IndexError("page")
        self.page_table[v]=None
    def translate_address(self,a):
        if not 0<=a<self.num_pages*self.page_size:raise IndexError("address")
        p=self.page_table[a//self.page_size]
        if p is None:raise IndexError("page fault")
        return p*self.page_size+a%self.page_size
    def load_memory(self, address, owner=None):
        physical = self.translate_address(address)
        if self.memory_port is None:
            return self.memory[physical]
        if owner is not None and owner != self.memory_port.owner:
            raise PermissionError("external memory owner mismatch")
        return self.memory_port.read(physical)

    def store_memory(self, address, value, owner=None):
        physical = self.translate_address(address)
        if self.memory_port is None:
            self.memory[physical] = value & MASK
        else:
            if owner is not None and owner != self.memory_port.owner:
                raise PermissionError("external memory owner mismatch")
            self.memory_port.write(physical, value & MASK)
    @staticmethod
    def reg(bank,i):
        if not 0<=i<len(bank):raise IndexError("register")
        return bank[i]
    def setreg(self,bank,i,v):
        self.reg(bank,i);bank[i]=v
    def target(self,a):
        if not 0<=a<len(self.program):raise IndexError("jump")
        return a
    def push(self,stack,v):
        if len(stack)>=1024:raise ValueError("stack overflow")
        stack.append(v)
    def step(self,ins):
        op,*a=ins; r=self.registers; f=self.float_registers; v=self.vector_registers
        g=self.reg; put=self.setreg
        if op=="HALT":self.halted=True
        elif op in {"NOP","TICK"}:pass
        elif op=="MAP":self.map_page(*a)
        elif op=="UMAP":self.unmap_page(*a)
        elif op=="LDI":put(r,a[0],a[1]&MASK)
        elif op=="MOV":put(r,a[0],g(r,a[1]))
        elif op=="LDA":put(r,a[0],self.load_memory(a[1]))
        elif op=="STA":self.store_memory(a[1],g(r,a[0]))
        elif op=="LOD":put(r,a[0],self.load_memory(g(r,a[1])))
        elif op=="STR":self.store_memory(g(r,a[1]),g(r,a[0]))
        elif op in {"ADD","SUB","MUL","DIV","MOD","AND","OR","XOR","CMP"}:
            x,y=g(r,a[1]),g(r,a[2])
            fn={"ADD":lambda:x+y,"SUB":lambda:x-y,"MUL":lambda:x*y,"DIV":lambda:x//y,"MOD":lambda:x%y,"AND":lambda:x&y,"OR":lambda:x|y,"XOR":lambda:x^y,"CMP":lambda:int(x==y)}[op]
            put(r,a[0],fn()&MASK)
        elif op=="LDF":put(f,a[0],a[1])
        elif op=="STF":put(f,a[0],g(f,a[1])) # historical two-register copy
        elif op in {"ADF","SUBF","MULF","DIVF"}:
            x,y=g(f,a[1]),g(f,a[2]); val={"ADF":lambda:x+y,"SUBF":lambda:x-y,"MULF":lambda:x*y,"DIVF":lambda:x/y}[op]()
            if not math.isfinite(val):raise ValueError("nonfinite result")
            put(f,a[0],val)
        elif op=="LDV":put(v,a[0],[x&MASK for x in a[1]])
        elif op=="STV":put(v,a[0],list(g(v,a[1])))
        elif op in {"ADDV","SUBV","MULV","DIVV"}:
            fn={"ADDV":lambda x,y:x+y,"SUBV":lambda x,y:x-y,"MULV":lambda x,y:x*y,"DIVV":lambda x,y:x//y}[op]
            put(v,a[0],[fn(x,y)&MASK for x,y in zip(g(v,a[1]),g(v,a[2]))])
        elif op=="JMP":self.pc=self.target(a[0])
        elif op in {"JZ","JNZ"}:
            if bool(g(r,a[0]))==(op=="JNZ"):self.pc=self.target(a[1])
        elif op=="PUSH":self.push(self.stack,g(r,a[0]))
        elif op=="POP":self.reg(r,a[0]);put(r,a[0],self.stack.pop())
        elif op=="CALL":target=self.target(a[0]);self.push(self.calls,("call",self.pc));self.pc=target
        elif op in {"RET","IRET"}:
            kind,target=self.calls[-1]
            if (op=="RET")!=(kind=="call"):raise ValueError("return kind")
            self.calls.pop();self.pc=target
        elif op=="ENI":self.interrupt_enabled=True
        elif op=="DIS":self.interrupt_enabled=False
        elif op=="ADDISR":
            if not 0<=a[0]<=255:raise ValueError("interrupt")
            self.interrupts[a[0]]=self.target(a[1])
        elif op in {"ADDXHR","IADDXHR"}:self.exception_handlers[a[0]]=self.target(a[1])
        elif op=="INT":
            if self.interrupt_enabled:
                target=self.interrupts[a[0]];self.push(self.calls,("interrupt",self.pc));self.pc=target
        else:raise ValueError("opcode")
    def run(self,source,limit=10000):
        if not isinstance(source,str) or len(source.encode())>32768 or type(limit)is not int or not 1<=limit<=100000:raise ValueError("program budget")
        self.program=[i for line in source.splitlines() if (i:=parse_instruction(line)) is not None]
        if not self.program or len(self.program)>4096:raise ValueError("instruction count")
        while not self.halted:
            if not 0<=self.pc<len(self.program):raise ValueError("program fell through")
            if self.steps>=limit:raise ValueError("step budget")
            ins=self.program[self.pc];self.pc+=1;self.steps+=1
            try:self.step(ins)
            except (IndexError,ZeroDivisionError) as exc:
                tag="INVALID_ADDRESS" if isinstance(exc,IndexError) else "DIVIDE_BY_ZERO"
                if tag not in self.exception_handlers:raise
                self.push(self.calls,("exception",self.pc));self.pc=self.exception_handlers[tag]
        return {"registers":self.registers,"float_registers":self.float_registers,"vector_registers":self.vector_registers,"steps":self.steps,"halted":True,"memory_model":"external-poolmemory" if self.memory_port else "isolated-word-array"}
class PAEF:
    """Historical extension dispatcher; no arbitrary host callbacks."""
    def __init__(self,cpu):self.cpu=cpu
    def interpret(self,instr,operands):self.cpu.step((instr,*operands))
def run(source,limit=10000):return ImprovedRealisticCPU().run(source,limit)
