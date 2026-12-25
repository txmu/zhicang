"""Bounded DCPM StackVM with 256-bit words and explicit account callbacks."""
import hashlib
MASK=(1<<256)-1
OPS={0: "STOP",1:"ADD",2:"MUL",3:"SUB",4:"DIV",5:"MOD",16:"PUSH",17:"POP",18:"DUP",19:"SWAP",32:"STORE",33:"LOAD",34:"SSTORE",35:"SLOAD",48:"JUMP",49:"JUMPI",50:"PC",64:"CALL",65:"CALLCODE",66:"RETURN",67:"CREATE",80:"SHA3",81:"ECVERIFY",68:"CALLVALUE",69:"BALANCE",70:"PAYOWNER",96:"TASK_CREATE",97:"TASK_ACCEPT",98:"TASK_COMPLETE",99:"DISPUTE_CREATE",100:"DISPUTE_RESOLVE"}
def decode(code):
    if not isinstance(code,bytes) or not 1<=len(code)<=16384:raise ValueError("bytecode budget")
    ins={};p=0
    while p<len(code):
        start=p;op=code[p];p+=1
        if op not in OPS:raise ValueError("unsupported opcode")
        a=None
        if op in (16,18,19):
            if p>=len(code):raise ValueError("truncated operand")
            a=code[p];p+=1
            if op==16:
                if not 1<=a<=32 or p+a>len(code):raise ValueError("PUSH length")
                size=a; a=int.from_bytes(code[p:p+size],"big");p+=size
        ins[start]=(op,a,p)
    return ins
def run(code, storage=None, inputs=(), gas=100000, *, accounts=None,
        address=None, depth=0, read_only=False, call_data=(), call_value=0):
    if depth > 8:
        raise ValueError("call depth limit")
    if type(gas)is not int or not 1<=gas<=1000000:raise ValueError("gas")
    if not isinstance(inputs,(tuple,list)) or len(inputs)>128 or any(type(x)is not int or not 0<=x<=MASK for x in inputs):raise ValueError("inputs")
    ins=decode(code);s=list(inputs);mem={};store=dict(storage or {})
    if len(store)>4096 or any(type(k)is not int or not 0<=k<=MASK or type(v)is not int or not 0<=v<=MASK for k,v in store.items()):raise ValueError("storage")
    pc=0;initial=gas;ret=[]
    mem.update(enumerate(call_data))

    def charge(cost):
        nonlocal gas
        gas -= cost
        if gas < 0:
            raise ValueError("out of gas")

    def words(offset, size, maximum):
        if size > maximum or offset + size > MASK + 1:
            raise ValueError("memory window")
        return [mem.get(offset + index, 0) for index in range(size)]

    def write_words(offset, values):
        if offset + len(values) > MASK + 1:
            raise ValueError("memory window")
        for index, value in enumerate(values, offset):
            if index not in mem and len(mem) >= 4096:
                raise ValueError("storage quota")
            mem[index] = value

    def push(v):
        if len(s)>=1024:raise ValueError("stack overflow")
        s.append(v&MASK)
    while True:
        if pc not in ins:raise ValueError("invalid PC")
        op,a,nextpc=ins[pc];pc=nextpc
        charge({34: 100, 64: 700, 65: 700, 67: 32000, 81: 3000, 96:10000, 97:5000, 98:5000, 99:5000, 100:5000, 70:700}.get(
            op, 10 if op in (32,33,35,48,49,80) else 1))
        if op==0:break
        if op==16:push(a)
        elif op==17:s.pop()
        elif op==18:
            if not 1<=a<=len(s):raise ValueError("DUP depth")
            push(s[-a])
        elif op==19:
            if not 1<=a<len(s):raise ValueError("SWAP depth")
            s[-1],s[-1-a]=s[-1-a],s[-1]
        elif op in (1,2,3,4,5):
            y,x=s.pop(),s.pop()
            push({1:lambda:x+y,2:lambda:x*y,3:lambda:x-y,4:lambda:x//y,5:lambda:x%y}[op]())
        elif op in (32,34):
            if op == 34 and read_only:
                raise ValueError("storage write in static call")
            k,v=s.pop(),s.pop();target=mem if op==32 else store
            if k not in target and len(target)>=4096:raise ValueError("storage quota")
            target[k]=v
        elif op in (33,35):push((mem if op==33 else store).get(s.pop(),0))
        elif op in (48,49):
            target=s.pop()
            if op==48 or s.pop():
                if target not in ins:raise ValueError("jump into operand")
                pc=target
        elif op==50:push(pc)
        elif op==80:push(int.from_bytes(hashlib.sha3_256(s.pop().to_bytes(32,"big")).digest(),"big"))
        elif op in (64, 65):
            if accounts is None:
                raise ValueError("contract account context required")
            requested, target = s.pop(), s.pop()
            value = s.pop() if op == 64 else 0
            if value and read_only:
                raise ValueError("value in static call")
            in_offset, in_size, out_offset, out_size = (s.pop() for _ in range(4))
            data = words(in_offset, in_size, 128)
            if out_size > 128 or out_offset + out_size > MASK + 1:
                raise ValueError("call output window")
            static = read_only or op == 65
            target_address = f"{target:064x}"
            target_code, target_storage = accounts.load(target_address)
            if target_address == address:
                raise ValueError("reentrant contract call")
            if value:accounts.move(address,target_address,value)
            child = accounts.execute(
                target_address, target_code, target_storage, min(requested, gas),
                depth + 1, static, data, value=value,
            )
            charge(child["gas_used"])
            write_words(out_offset, child["return"][:out_size])
        elif op == 66:
            offset, size = s.pop(), s.pop()
            ret = words(offset, size, 128)
            break
        elif op == 67:
            if accounts is None or read_only:
                raise ValueError("contract creation requires a writable account")
            value, offset, size = s.pop(), s.pop(), s.pop()

            try:
                init_code = bytes(words(offset, size, 4096))
            except ValueError as exc:
                raise ValueError("invalid creation bytecode window") from exc
            child_address = accounts.allocate(address, init_code)
            if value:accounts.move(address,child_address,value)
            child = accounts.execute(child_address, init_code, {}, gas, depth + 1, False, (),value=value)
            charge(child["gas_used"])
            runtime_code = bytes(child["return"])
            decode(runtime_code)
            accounts.install(child_address, runtime_code)
            push(int(child_address, 16))
        elif op==68:push(call_value)
        elif op==69:
            if accounts is None:raise ValueError("account context required")
            push(accounts.balance(address))
        elif op==70:
            if accounts is None or read_only:raise ValueError("writable account required")
            accounts.payout(address,s.pop())
        elif 96<=op<=100:
            if accounts is None or read_only:raise ValueError("writable task context required")
            push(accounts.task_op(op,s,address))
        elif op == 81:
            x, y, r, sig_s, message = (s.pop() for _ in range(5))
            push(int(verify_ecdsa(x, y, r, sig_s, message)))
    return {"stack":s,"storage":store,"return":ret,"gas_used":initial-gas}


def verify_ecdsa(x, y, r, s, message):
    """Historical ECVERIFY verifies ECDSA/SHA-256 over the 32-byte word."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    try:
        key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256K1()).public_key()
        key.verify(encode_dss_signature(r, s), message.to_bytes(32, "big"),
                   ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True
