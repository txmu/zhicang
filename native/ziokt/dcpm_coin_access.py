"""Explicit operator-pinned coin network and MCP certificate exchange."""
import json
from pathlib import Path
from .dcpm_coin import open_ledger
from .dcpm_convergence import exact,digest,hexid

def open_coin(service,rt):
    cfg=service.current().get('dcpm_convergence',{}).get('coin_networks',{}).get(rt.workspace)
    if not isinstance(cfg,dict):raise PermissionError('coin network disabled')
    exact(cfg,('genesis','genesis_sha256'))
    g=cfg['genesis']
    if digest(g)!=hexid(cfg['genesis_sha256']):raise ValueError('pinned genesis')
    return open_ledger(service.root/'dcpm-coin'/rt.workspace/'ledger.sqlite',g)

def dispatch_coin(service,rt,action,args):
    ledger=open_coin(service,rt);p=args.get('params',args)
    if action=='status':
        exact(p,());s=ledger.status();return {k:v for k,v in s.items() if k!='state'}|{'supply':s['state']['supply'],'stakes':s['state']['stakes']}
    if action=='packages':
        exact(p,(),('offset','limit'));return ledger.packages(p.get('offset',0),p.get('limit',32))
    if action=='account':
        exact(p,('key',));a=hexid(p['key']);s=ledger.status();state=s['state'];return {'key':a,'balance':state['balances'].get(a,0),'stake':state['stakes'].get(a,0),'nonce':state['nonces'].get(a,0),'pending':state['pending'].get(a),'height':s['height'],'authority':s['authority']}
    if action=='block':exact(p,('height',));return ledger.block(p['height'])
    if action=='commit':
        rt.write()
        if rt.role!='operator':raise PermissionError('operator certificate import')
        exact(p,('certificate',));return ledger.commit(p['certificate'])
    raise ValueError('coin method')
