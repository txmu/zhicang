"""Inventory and opt-in projections. A catalogue entry is not proof of native account control."""
import hashlib

SYSTEMS={
 'dcpm-tasks':('DCPM local tasks and arbitration summaries','dcpm','explicit workspace membership'),
 'cbb':('Corium CBB (ordinary and emergency bulletins, games)','corium','native CBB signature / local retention (168h default)'),
 'corium-forum':('Corium native forum','corium','native author proof'),
 'corium-groups':('Corium groups and group history','corium','native membership'),
 'corium-wiki':('Corium wiki','corium','native ACL'),
 'corium-broadcast':('Corium one-way broadcast channels','corium','native channel subscription / ownership'),
 'shadowchat':('Shadow6 ShadowChat','shadowchat','Ed25519 / encrypted peer session'),
 'etp-darknews':('ETP DarkNews public articles','etp','native signed articles; explicit group delegation'),
 'etp-forum':('ETP Forum and imported forum articles','etp','native signed posts / grants'),
 'etp-chat':('ETP Chat flavor','etp','native session'),
 'etp-deaddrop':('ETP Universal dead-drop mailbox (STRATEGY_DEADDROP)','etp','native recipient pubkey / sealed dead-drop'),
 'huoban-python':('Python HuoBan','huoban-python','explicit local account delegation'),
 'huoban-rust':('ETP Rust HuoBan','huoban-rust','explicit local account delegation'),
 'ufs-huoban':('UFS HuoBan notifications','ufs-huoban','native Digest account'),
 'ufs-nntp':('UFS standalone NNTP','ufs-nntp','native account'),
 'watchat':('WATChat','watchat','native encrypted conversations'),
 'retroshare':('RetroShare friend network','retroshare','native F2F credential'),
 'community-forum':('Community Forum','community','signed membership'),
 'community-chat':('Community Chat','community','signed membership'),
 'community-wiki':('Community Wiki','community','signed membership'),
 'community-files':('Community file sharing','community','signed membership'),
 'community-governance':('Community and inter-community governance','community','native membership / proposals'),
 'netnews':('Ziokt Netnews / NNTP','netnews','native article and ACL'),
 'library':('Ziokt Library publishing','content-fabric','native content ACL'),
 'private-content':('Content Fabric private sharing','content-fabric','recipient grants'),
 'mail':('Unified Mail: Corium / ETP / Community / Internet','mail','native mailbox account'),
 'telegram':('Telegram bot bridge','telegram','explicit chat allowlist'),
 'rss':('RSS / Atom feeds','rss','unsigned unless separately verified'),
 'cent':('Cent published posts and approved comments','cent','signed, account-bound Cent export'),
 'zsa':('Future ZSA social applications','zsa','application-defined rights'),
}
# Each preset has a fixed read shape. Operator must opt in per account/alias.
PRESETS={
 'dcpm-tasks':('dcpm_convergence_tasks', {'limit':32,'offset':0}, 'items', {'id':'id','title':'title','text':'text','author':'author','timestamp':'timestamp','version':'version'}),
 'cbb':('corium_cbb_messages',{},'items',{'id':'id','text':'text','author':'author','proof':'proof','timestamp':'timestamp','version':'id'}),
 'corium-forum':('gateway_forum_public_list',{'limit':50},'topics',{'id':'id','title':'title','author':'author','timestamp':'timestamp','version':'content_hash'}),
 'community-forum':('community_forum_list',{'limit':50,'offset':0},'items',{'id':'native_id','title':'body.title','text':'body.text','author':'author','proof':'proof','deleted':'deleted'}),
 'community-chat':('community_chat_list',{'limit':50,'offset':0},'items',{'id':'native_id','text':'body.text','author':'author','proof':'proof','deleted':'deleted'}),
 'community-wiki':('community_wiki_list',{'limit':50,'offset':0},'items',{'id':'native_id','title':'body.title','text':'body.text','author':'author','proof':'proof','deleted':'deleted'}),
 'community-files':('community_files_list',{'limit':50,'offset':0},'items',{'id':'native_id','title':'body.name','author':'author','proof':'proof','deleted':'deleted'}),
 'community-governance':('community_governance_list',{'limit':50,'offset':0},'items',{'id':'native_id','title':'body.proposal','text':'body.choice','author':'author','proof':'proof','deleted':'deleted'}),
 'etp-darknews':(None,{},'items',{'id':'id','title':'title','text':'text','author':'author','proof':'proof','timestamp':'timestamp'}),
 'etp-forum':(None,{},'items',{'id':'id','text':'text','author':'author','proof':'proof','timestamp':'timestamp'}),
 'watchat':('watchat_chat_pull',None,'messages',{'id':'event','author':'from','version':'event'}),
 'netnews':('feeds_items',{'source':'netnews','limit':50,'offset':0},'items',{'id':'native_id','title':'title','text':'text','author':'authors','origin':'origin'}),
 'library':('feeds_items',{'source':'library','limit':50,'offset':0},'items',{'id':'native_id','title':'title','text':'text','author':'authors','origin':'origin'}),
 'huoban-python':('huoban_python_list',{},'items',{'id':'id','text':'text','author':'author','timestamp':'timestamp'}),
 'huoban-rust':(None,{},'items',{'id':'id','text':'content','author':'sender','timestamp':'timestamp'}),
 'ufs-huoban':('ufs_huoban_list',{},'items',{'id':'id','text':'text','author':'user','timestamp':'time'}),
 'corium-groups':('hub_corium_groups',None,'items',{'id':'id','text':'text','author':'author','timestamp':'timestamp','version':'version'}),
 'corium-wiki':('hub_corium_wiki',None,'items',{'id':'id','title':'title','text':'text','author':'author','timestamp':'timestamp','version':'version'}),
 'corium-broadcast':('hub_corium_broadcast',None,'items',{'id':'id','text':'text','author':'author','timestamp':'timestamp','version':'version'}),
 'ufs-nntp':('hub_ufs_news',None,'items',{'id':'id','title':'title','text':'text','author':'author'}),
 'private-content':('content_private_inbox',{'active':True},'items',{'id':'id','author':'sender','version':'revision','origin':'node','timestamp':'expires'}),
 'mail':('hub_mail_summaries',None,'items',{'id':'id','title':'title','text':'text','author':'author','timestamp':'timestamp'}),
 'telegram':('hub_telegram_chat',None,'items',{'id':'id','text':'text','author':'author','timestamp':'timestamp'}),
 'rss':('social_feed_read',None,'items',{'id':'id','title':'title','text':'text','author':'author','origin':'origin','version':'version'}),
}

def cbb_items(data,network):
    if not isinstance(data,list):raise ValueError('native CBB list required')
    result=[]
    for row in data:
        author,ts,text=row['author_id'],row['timestamp'],row['message']
        ident=hashlib.sha256(f'CORIUM-CBB-V1\n{network}\n{author}\n{ts}\n{text}'.encode()).hexdigest()
        result.append({'id':ident,'text':text,'author':author,'timestamp':ts,'proof':{'signature':row['signature'],'network':network,'expires_at':row['expires_at'],'native_verified':True,'consensus_confirmed':False}})
    return result

REQUIRED_ARGS = {
    'watchat':{'params'}, 'rss':{'source'}, 'corium-groups':{'group'},
    'corium-wiki':{'group'}, 'corium-broadcast':{'channel'}, 'ufs-nntp':{'group'}, 'mail':{'recipient'}, 'telegram':{'chat_id'},
}
INBOX = {'huoban-python','huoban-rust','ufs-huoban','watchat','community-chat',
         'private-content','mail','telegram','shadowchat','etp-chat','etp-deaddrop','retroshare'}
SNAPSHOT_SCOPES = {
    'dcpm-tasks':'dcpm:read',
    'cbb':'corium:protocol:read', 'corium-forum':'gateway:read',
    'corium-groups':'corium:read', 'corium-wiki':'corium:read', 'corium-broadcast':'corium:read', 'shadowchat':'shadow6:read',
    'etp-darknews':'etp:read', 'etp-forum':'etp:read', 'etp-chat':'etp:read', 'etp-deaddrop':'etp:read', 'huoban-python':'huoban:read',
    'huoban-rust':'etp:read', 'ufs-huoban':'ufs:read', 'ufs-nntp':'ufs:read',
    'watchat':'watchat:read', 'retroshare':'retroshare:read', 'netnews':'netnews:read',
    'library':'library:read', 'private-content':'content:read', 'mail':'mail:read',
    'telegram':'telegram:read', 'rss':'feeds:read',
}
def snapshot_scope(system):
    return 'community:read' if system.startswith('community-') else SNAPSHOT_SCOPES.get(system,'social:read')


def sources(config,owner):
    from .hub_snapshot import ALIAS
    explicit=dict(config.get('sources',{}).get(owner,{}))
    for alias,entry in explicit.items():
        if isinstance(entry,dict):
            explicit[alias]={k:v for k,v in entry.items() if k not in {'preset','snapshot'}}
    selected=config.get('catalog_sources',{}).get(owner,{})
    if not isinstance(selected,dict):raise ValueError('catalog source mapping')
    for alias,s in selected.items():
        if (alias in explicit or not ALIAS.fullmatch(alias) or not isinstance(s,dict)
                or set(s)-{'system','tool','arguments','snapshot'} or s.get('system') not in SYSTEMS):
            raise ValueError('ambiguous catalog source')
        system=s['system']
        kind='inbox' if system in INBOX else 'content'
        if 'snapshot' in s:
            if set(s)!={'system','snapshot'}:raise ValueError('snapshot and native query are separate sources')
            explicit[alias]={'snapshot':s['snapshot'],'kind':kind,'system':system,
                             'fields':{k:k for k in ('id','title','text','author','timestamp','deleted')}}
            continue
        if system not in PRESETS:
            raise ValueError('this system needs a signed adapter snapshot')
        tool,args,path,fields=PRESETS[system];override=s.get('tool',tool)
        if system=='cbb':
            if not isinstance(override,str) or not override.endswith('corium_cbb_messages'):raise ValueError('native CBB tool required')
        elif system=='etp-darknews':
            if not isinstance(override,str) or not override.endswith('_etp_darknews_timeline'):raise ValueError('native ETP DarkNews timeline required')
        elif system=='etp-forum':
            if not isinstance(override,str) or not override.endswith('_etp_forum_timeline'):raise ValueError('native ETP Forum timeline required')
        elif system=='huoban-rust':
            if not isinstance(override,str) or not override.endswith('_etp_huoban_list'):raise ValueError('native HuoBan tool required')
        elif override!=tool:raise ValueError('fixed preset tool')
        if args is None:
            args=s.get('arguments',{})
            required=REQUIRED_ARGS[system]
            if not isinstance(args,dict) or (set(args)!=required and not (system=='mail' and set(args)==required|{'channel'})):
                raise ValueError('explicit native source arguments required')
            if system=='watchat' and (not isinstance(args['params'],dict) or set(args['params'])!={'from','to'}):
                raise ValueError('explicit native conversation required')
        elif 'arguments' in s and s['arguments']!=args:raise ValueError('fixed preset arguments')
        source={'tool':override,'arguments':args,'items':path,'fields':fields,'kind':kind,'system':system,'preset':True}
        if system=='dcpm-tasks':
            source.update(offset='offset',pages=8,limit=32)
        elif system.startswith('community-') or system in {'corium-groups','corium-wiki','corium-broadcast'}:
            source.update(offset='offset',pages=4,limit=40 if system.startswith('corium-') else 50)
        explicit[alias]=source
    return explicit

def inventory(config,owner,service,principal):
    configured=sources(config,owner); rows=[]
    for key,(name,app,auth) in SYSTEMS.items():
        aliases=[a for a,s in configured.items() if isinstance(s,dict) and s.get('system')==key]
        available=[]
        for alias in aliases:
            source=configured[alias]
            tool=service.tools.get(source.get('tool'))
            if (tool and service.permitted(principal,tool)) or ('snapshot' in source and snapshot_scope(key) in principal['scopes']):
                available.append(alias)
        rows.append({'id':key,'name':name,'identity_app':app,'authority':auth,'configured_sources':aliases,'authorized_sources':available,'preset_available':key in PRESETS,'signed_snapshot_available':True,'native_account_verified':False})
    return {'items':rows,'automatic_identity_binding':False,'grants_application_access':False}


def matching_links(item,system,links):
    """Associate verified native author proofs with the account's active links only."""
    proof=item.get('proof'); author=item.get('author'); out=[]
    links=[link for link in links if link.get('state')=='linked']
    if not links:return out
    if not isinstance(proof,dict) or not isinstance(author,str):return out
    if system=='cbb':
        from cryptography.hazmat.primitives import serialization,hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        if proof.get('native_verified') is not True:return out
        for link in links:
            for side in ('left','right'):
                who=link['statement'][side]
                if who['app'] not in {'corium','cbb'} or who['algorithm']!='secp256k1' or who['network']!=proof.get('network'):continue
                try:
                    key=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(),bytes.fromhex(who['public_key']))
                    pem=key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode().rstrip('\n')
                    if hashlib.sha256(pem.encode()).hexdigest()!=author:continue
                    raw=f"CORIUM-CBB-V1\n{who['network']}\n{author}\n{item['timestamp']}\n{item['text']}".encode()
                    if hashlib.sha256(raw).hexdigest()!=item['id']:continue
                    key.verify(bytes.fromhex(proof['signature']),raw,ec.ECDSA(hashes.SHA256()))
                    out.append(link['id']);break
                except Exception:continue
    elif system in {'community-forum','community-chat','community-wiki','community-files','community-governance'}:
        from .security import verify
        try:
            payload=verify(proof,author,'Ziokt/community-event/v1')
            if (payload['domain']!=system.split('-',1)[1]
                    or not item.get('native_bridge')
                    or payload['deleted'] is not item.get('deleted',False)):
                return out
            fields=PRESETS[system][3]
            for field in ('title','text'):
                if field in fields and item.get(field)!=payload['body'].get(fields[field].split('.')[-1]):
                    return out
        except Exception:return out
        for link in links:
            if any(link['statement'][side]=={'app':'community','network':payload['community_id'],'algorithm':'ed25519','public_key':author} for side in ('left','right')):out.append(link['id'])
    elif system=='etp-forum' and item.get('native_bridge') and isinstance(proof.get('network'),str):
        import base64
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            signature=base64.b64decode(proof['signature_base64'],validate=True)
            topic=bytes.fromhex(proof['topic_hash'])
            parent=bytes.fromhex(proof['parent_id']) if proof['parent_id'] is not None else b''
            body=item['text'].encode()
            canonical=(b'ETP/FORUM/POST/v2\0'+topic+item['timestamp'].to_bytes(8,'big',signed=True)
                       +b'\1'+bytes.fromhex(author)+bytes([bool(parent)])+parent+len(body).to_bytes(8,'big')+body)
            Ed25519PublicKey.from_public_bytes(signature[:32]).verify(signature[32:],canonical)
        except Exception:return out
        who={'app':'etp','network':proof['network'],'algorithm':'ed25519','public_key':signature[:32].hex()}
        for link in links:
            if any(link['statement'][side]==who for side in ('left','right')):out.append(link['id'])
    return sorted(set(out))
