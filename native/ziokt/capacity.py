"""Local resource policy. No network input changes these settings."""
import os
import sys

def capacity(name, default, *, minimum=1):
    key='ZIOKT_'+name
    raw=os.environ.get(key)
    if raw is None:return default
    if not raw.isascii() or not raw.isdecimal() or not minimum<=int(raw)<sys.maxsize:
        raise ValueError(f'{key} must be an integer in [{minimum}, {sys.maxsize-1}]')
    return int(raw)

RPC_BYTES=capacity('RPC_BYTES',64*1024*1024,minimum=1024)

def pages(maximum=0):
    """Zero means follow the cursor to exhaustion. Detect repeated pages."""
    import hashlib,json
    seen=set()
    def accept(rows):
        fingerprint=hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).digest()
        if fingerprint in seen:return False
        seen.add(fingerprint)
        return True
    while not maximum or len(seen)<maximum:
        yield accept
