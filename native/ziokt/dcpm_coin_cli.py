"""Local validator / wallet CLI. Genesis hash must be pinned independently."""
import argparse,json,getpass
from pathlib import Path
from .dcpm_coin import open_ledger,sign
from .dcpm_convergence import digest
from .dcpm_wallet import load
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

def main():
    p=argparse.ArgumentParser();p.add_argument('--db',required=True);p.add_argument('--genesis',required=True);p.add_argument('--genesis-sha256',required=True);p.add_argument('--wallet');p.add_argument('action',choices=['status','sign','propose','vote','commit','block','packages','round-status','advance','proposal','prevote','precommit']);p.add_argument('params',nargs='?',default='{}');a=p.parse_args()
    g=json.loads(Path(a.genesis).read_text());
    if digest(g)!=a.genesis_sha256:raise ValueError('pinned genesis mismatch')
    ledger=open_ledger(a.db,g);v=json.loads(a.params)
    if a.action=='round-status':r=ledger.round_status()
    elif a.action=='advance':ledger.advance(v['round']);r=ledger.round_status()
    elif a.action=='status':r=ledger.status()
    elif a.action=='packages':r=ledger.packages(**v)
    elif a.action=='propose':r=ledger.propose(v['transactions'],v['proposer'])
    elif a.action=='commit':r=ledger.commit(v)
    elif a.action=='block':r=ledger.block(v['height'])
    else:
        if not a.wallet:p.error('--wallet required')
        if g.get('protocol')=='round-v2':
            from .dcpm_pq import Key
            key=Key(a.wallet,getpass.getpass().encode())
            if a.action=='proposal':r=ledger.make_proposal(key,v.get('transactions',[]),v.get('carry'))
            elif a.action=='prevote':r=ledger.prevote(key,v.get('proposal'))
            elif a.action=='precommit':r=ledger.precommit(key,v.get('block'),v.get('qc'))
            elif a.action=='sign':
                body={'chain':ledger.chain,'sender':key.identity,'nonce':v['nonce'],'action':v['action'],'params':v['params']};r={'body':body,'signature':key.sign('dcpm.coin.tx.v2',body)}
            else:raise ValueError('round-v2 action')
        else:
            key=load(a.wallet,getpass.getpass().encode());pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
            if a.action=='vote':r=ledger.vote(v,key)
            elif a.action=='sign':
                body={'chain':ledger.chain,'sender':pub,'nonce':v['nonce'],'action':v['action'],'params':v['params']};r={'body':body,'signature':sign(key,'dcpm.coin.tx.v1',body)}
            else:raise ValueError('legacy action')
    print(json.dumps(r,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
