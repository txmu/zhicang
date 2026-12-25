"""Native DarkNews public article bridge. Does not assert delivery or PQ authentication."""
METHODS=frozenset(('etp.darknews.identity','etp.darknews.publish','etp.darknews.list','etp.darknews.replicate'))
def params(method,p):
    fields={'etp.darknews.identity':set(),'etp.darknews.publish':{'group','subject','body'},'etp.darknews.list':{'group','after','limit'},'etp.darknews.replicate':{'peer','id'}}[method]
    if not isinstance(p,dict) or set(p)!=fields:raise ValueError('exact DarkNews fields')
    for k,v in p.items():
        if k=='limit':
            if type(v) is not int or not 1<=v:raise ValueError('DarkNews limit')
        elif not isinstance(v,str) or k not in ('subject','body') and len(v.encode())>{'group':64,'after':64,'peer':128,'id':64}[k]:raise ValueError('DarkNews bound')
    return p

def timeline(native,group,limit=64,after=""):
    r=native.call('etp.darknews.list',{'group':group,'after':after,'limit':limit})
    if not isinstance(r,dict) or r.get('local_only') is not True or not isinstance(r.get('items'),list) or len(r['items'])>limit:raise ValueError('DarkNews native response')
    items=[]
    for a in r['items']:
        if not isinstance(a,dict) or a.get('group')!=group or set(a)!={'id','title','text','author','timestamp','group','signature'}:raise ValueError('DarkNews group boundary')
        items.append({**a,'proof':{'signature':a['signature'],'group':group,'scheme':'Ed25519','native_verified':True,'consensus_confirmed':False}})
    complete=len(items)<limit
    cursor=None if complete else items[-1]['id']
    if cursor is not None and cursor<=after:raise ValueError('DarkNews cursor stalled')
    return {'items':items,'local_only':True,'complete':complete,'next_cursor':cursor}
