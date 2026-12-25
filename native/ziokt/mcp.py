"""Scoped MCP 2026-07-28 / 2025-11-25 bridge over existing native contracts.

No command strings, arbitrary URLs, SQL, or host file paths are accepted as tools.
"""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import base64
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from . import __version__
from .gateway_store import database, encoded
from .mcp_schemas import BRIDGE, ETP
from .gateway import Server, unique, read_token
from .protocol import ProtocolError, secure_read, strict_json

LATEST='2026-07-28'
VERSIONS=(LATEST,'2025-11-25','2025-06-18','2025-03-26')
BRIDGE_READ={'package.verify.references','object.status','object.reference','object.chunk.get','component.status','component.health','ano.laws','ano.calculate','ano.defence','ano.evaluate','vault.get','tri.get','package.verify','sim.reminders.pull','chat.pull'}
BRIDGE_WRITE={'naming.publish','package.release.references','package.build.references','object.begin','object.chunk.put','object.finish','object.abort','object.release','object.gc','file.read','safefs.read','tc16.run','tc16.execute','tc16.compile','vault.put','vault.publish','tri.put','tri.publish','package.build','package.publish','sim.reminders.replace','component.send','component.receive','file.publish','safefs.publish','chat.append','chat.ack'}
READ_NATIVE={'cooperative.state','cooperative.asset.prepare','privacy.status','privacy.review.list','privacy.review.get','zkn.shield.notes','zkn.shield.images','capabilities.get','status.get','objects.list','events.list','content.get','governance.fact','zkt.status','zkt.account','identity.fact','zkn.list','zkn.fact','zkc.list','zkc.fact','property.title','property.series','property.vault','service.binding','compute.challenge','operation.status'}
log=logging.getLogger(__name__)


def schema(properties=None,required=()):
    return {'type':'object','properties':properties or {},'required':sorted(required),'additionalProperties':False}


def _validate_health(result,component,challenge,*,native_etp=False):
    expected={'pinned_native_process_rpc':'passed', 'native_engine_stats':'passed'} if native_etp else None
    now=time.time_ns()//1_000_000
    if (not isinstance(result,dict) or set(result)!={'schema','component','challenge','observed_at_ms','checks'} or
            result['schema']!='ziokt.component-health.v1' or result['component']!=component or
            result['challenge']!=challenge or type(result['observed_at_ms']) is not int or
            abs(now-result['observed_at_ms'])>5000 or not isinstance(result['checks'],dict)):
        raise ProtocolError('INVALID_HEALTH_PROOF','fresh component health challenge required')
    if native_etp and result['checks']!=expected:
        raise ProtocolError('INVALID_HEALTH_PROOF','native ETP stats checks required')
    if not native_etp:
        checks=result['checks']
        if (set(checks)!={'application_bridge','community_database_and_identity','vault_configuration'} or
                checks['application_bridge']!='passed' or checks['community_database_and_identity']!='passed' or
                checks['vault_configuration'] not in {'configured','not_configured'}):
            raise ProtocolError('INVALID_HEALTH_PROOF','scoped application bridge checks required')
    return result
STRING={'type':'string','maxLength':65536}
PARAMS={'type':'object','maxProperties':64}
TELEGRAM_INBOX_MAX_HISTORY = capacity("MCP_TELEGRAM_INBOX_MAX_HISTORY", 2000)


def ensure_telegram_schema(db):
    db.executescript('''
      CREATE TABLE IF NOT EXISTS telegram_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS telegram_inbox (
        update_id INTEGER PRIMARY KEY, chat_id TEXT NOT NULL, user_id TEXT NOT NULL,
        message_id INTEGER NOT NULL, text TEXT NOT NULL, payload BLOB NOT NULL,
        received_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
        received_at_ms INTEGER NOT NULL DEFAULT 0,
        last_accessed_at_ms INTEGER NOT NULL DEFAULT 0,
        finished_at_ms INTEGER,
        reply_duration_ms INTEGER,
        processing_duration_ms INTEGER);
      CREATE TABLE IF NOT EXISTS telegram_confirmations (
        code_hash TEXT PRIMARY KEY, update_id INTEGER NOT NULL, chat_id TEXT NOT NULL,
        user_id TEXT NOT NULL, tool TEXT NOT NULL, arguments BLOB NOT NULL,
        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        state TEXT NOT NULL, result BLOB);
    ''')
    columns={row[1] for row in db.execute('PRAGMA table_info(telegram_inbox)')}
    additions={
        'received_at_ms':'INTEGER NOT NULL DEFAULT 0',
        'last_accessed_at_ms':'INTEGER NOT NULL DEFAULT 0',
        'finished_at_ms':'INTEGER',
        'reply_duration_ms':'INTEGER',
        'processing_duration_ms':'INTEGER',
    }
    for name,definition in additions.items():
        if name not in columns:
            db.execute('ALTER TABLE telegram_inbox ADD COLUMN '+name+' '+definition)
    db.execute('UPDATE telegram_inbox SET received_at_ms=received_at*1000 WHERE received_at_ms=0')
    db.execute('UPDATE telegram_inbox SET last_accessed_at_ms=received_at_ms WHERE last_accessed_at_ms=0')


def prune_telegram_inbox(db, now_ms=None):
    now_ms=now_ms if now_ms is not None else time.time_ns()//1_000_000
    db.execute("DELETE FROM telegram_inbox WHERE status!='pending' AND received_at<?",(now_ms//1000-30*86400,))
    db.execute('''DELETE FROM telegram_inbox
      WHERE status!='pending' AND update_id NOT IN (
        SELECT update_id FROM telegram_inbox WHERE status!='pending'
        ORDER BY last_accessed_at_ms DESC, received_at_ms DESC, update_id DESC
        LIMIT ?)''',(TELEGRAM_INBOX_MAX_HISTORY,))


class McpError(Exception):
    def __init__(self,code,message,status=400,data=None):self.code,self.message,self.status,self.data=code,message,status,data


class Service:
    def __init__(self,config,*,gateway=None):
        self.config=config
        self.live_gateway=gateway
        from .build_info import snapshot
        self.build_info = snapshot()
        from .assurance import snapshot as assurance_snapshot, public_hold
        self.assurance_info=assurance_snapshot(public_hold(config))
        self.root=Path(config['state']);self.root.mkdir(parents=True,mode=0o700,exist_ok=True);self.root.chmod(0o700)
        self.db=self.root/'mcp.db'
        self.lock=threading.RLock()
        with database(self.db) as db:
            db.executescript('CREATE TABLE IF NOT EXISTS codes(hash TEXT PRIMARY KEY,client TEXT,redirect TEXT,challenge TEXT,scopes TEXT,expires INT); CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY,client TEXT,scopes TEXT,expires INT,refresh INT); CREATE TABLE IF NOT EXISTS calls(client TEXT,key TEXT,tool TEXT,digest TEXT,result BLOB,state TEXT,PRIMARY KEY(client,key)); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at INT,client TEXT,tool TEXT,digest TEXT,outcome TEXT); CREATE TABLE IF NOT EXISTS rates(client TEXT PRIMARY KEY,window INT,count INT); CREATE TABLE IF NOT EXISTS cimd(client TEXT PRIMARY KEY,metadata BLOB,expires INT); CREATE TABLE IF NOT EXISTS revoked_clients(client TEXT PRIMARY KEY,at INT);')
        self.db.chmod(0o600)
        if config.get('telegram',{}).get('worker_enabled') is True:
            with database(self.db) as db:
                ensure_telegram_schema(db)
        self.tools={}
        self.dispatch={}
        if config.get('dcpm_convergence',{}).get('enabled') is True:
            for op in ('status','tasks','packages','binaries','program','result','receipt','deploy','invoke','transfer','redeem','grant','account','task.create','task.accept','task.complete','task.verify','task.dispute','task.resolve','task.cancel'):
                write=op in {'deploy','invoke','transfer','redeem','grant'} or op.startswith('task.')
                if op in {'tasks','packages','binaries'}:
                    shape=schema({'offset':{'type':'integer','minimum':0,'maximum':100000},'limit':{'type':'integer','minimum':1,'maximum':50}})
                elif op=='status':shape=schema()
                else:shape=schema({'params':PARAMS},('params',))
                self.add('dcpm_convergence_'+op.replace('.','_'),'Opt-in local DCPM/SCPU '+op+'; not chain consensus or host execution.',shape,write,'dcpm:'+('write' if write else 'read'),('dcpm-convergence',op))
        if config.get('dcpm_convergence',{}).get('enabled') is True and config.get('dcpm_convergence',{}).get('coin_networks'):
            for op in ('status','account','block','packages','commit'):
                write=op=='commit'
                if op=='status':shape=schema()
                elif op=='packages':shape=schema({'offset':{'type':'integer','minimum':0,'maximum':100000},'limit':{'type':'integer','minimum':1,'maximum':50}})
                else:shape=schema({'params':PARAMS},('params',))
                self.add('dcpm_convergence_coin_'+op,'Independent opt-in DCPM Coin certificate ledger: '+op,shape,write,'dcpm:'+('write' if write else 'read'),('dcpm-convergence','coin.'+op))
        self.add('ziokt_privacy_status','Report actual ownership and transport privacy boundaries; never claim shielded ledger ownership without native consensus support.',schema(),False,'ziokt:read',('privacy-status',))
        self.add('ziokt_chain_provenance','Inspect configured chain identity, current block proof, recovery declaration and source/deployment activation boundaries.',schema(),False,'corium:read',('chain-provenance',))
        if config.get('gateway'):self.add('corium_zkt_governance','Submit a member-signed ZKT reputation policy proposal or ballot, or enact an approved timelocked proposal. Does not alter financial tokens or main-chain consensus.',schema({'action':{'type':'string','enum':['propose','vote','enact']},'payload':{'type':'object','maxProperties':8}},('action','payload')),True,'corium:write',('zkt-governance',))
        self.add('ziokt_dna_duplex_protect','Encode payload text or base64 into a dual-strand DNA duplex (corium.dna.duplex.v1) with sense/antisense Watson-Crick complementarity and authenticated root for long-term Library/Netnews preservation.',schema({'payload_text':{'type':'string','maxLength':4096},'payload_base64':{'type':'string','maxLength':8192},'domain':{'type':'string','maxLength':64},'metadata':PARAMS}),False,'ziokt:read',('dna-duplex','protect'))
        self.add('ziokt_dna_duplex_verify','Verify a DNA duplex against an externally authenticated root hash; optionally repairs single-strand corruption when repair=true.',schema({'gene':PARAMS,'authenticated_root':{'type':'string','pattern':'^[a-f0-9]{64}$'},'repair':{'type':'boolean'}},('gene','authenticated_root')),False,'ziokt:read',('dna-duplex','verify'))
        self.add('ziokt_zdns_rna_announce','Persist an owner-authorized RNA frame using the configured key and atomic outgoing sequence. Reports network publication separately.',schema({'domain':{'type':'string','maxLength':255},'target':{'type':'string','maxLength':255},'chain_id':{'type':'string','pattern':'^[a-f0-9]{64}$'},'policy_id':{'type':'string','pattern':'^[a-f0-9]{64}$'},'sequence':{'type':'integer','minimum':1}},('domain','target')),True,'ziokt:names:write',('zdns-rna','announce'))
        self.add('ziokt_zdns_rna_verify','Verify a signed RNA frame against chain identity, sender PEM, policy ID, validity window (120s), and anti-replay sequence.',schema({'frame':PARAMS,'pem':{'type':'string','maxLength':1024},'chain_id':{'type':'string','pattern':'^[a-f0-9]{64}$'},'policy_id':{'type':'string','pattern':'^[a-f0-9]{64}$'},'sender':{'type':'string','pattern':'^[a-f0-9]{64}$'},'previous_sequence':{'type':'integer','minimum':0}},('frame','pem')),True,'ziokt:names:write',('zdns-rna','verify'))
        self.add('ziokt_openci_evidence_commit','Persist an evidence commitment with a configured local witness signature; worker authentication and chain inclusion are reported separately.',schema({'pipeline':{'type':'string','maxLength':128},'task':{'type':'string','maxLength':128},'worker':{'type':'string','maxLength':128},'artifact_digest':{'type':'string','pattern':'^[a-f0-9]{64}$'},'result':PARAMS,'publish':{'type':'boolean'}},('pipeline','task','worker','artifact_digest','result')),True,'ziokt:evidence:write',('openci-evidence','commit'))
        self.add('ziokt_protocol_publication_status','Inspect this client’s durable native publication, peer acknowledgements and current canonical inclusion.',schema({'publication_id':{'type':'string','pattern':'^[a-f0-9]{64}$'}},('publication_id',)),False,'ziokt:read',('protocol-publication','status'))
        self.add('ziokt_openci_evidence_get','Retrieve persisted local evidence and its signed witness; does not imply chain inclusion.',schema({'commitment_hash':{'type':'string','pattern':'^[a-f0-9]{64}$'}},('commitment_hash',)),False,'ziokt:read',('protocol-evidence','get'))
        self.add('ziokt_openci_evidence_verify','Verify an OpenCI evidence commitment and check artifact digest consistency.',schema({'commitment':PARAMS,'expected_hash':{'type':'string','pattern':'^[a-f0-9]{64}$'}},('commitment',)),False,'ziokt:read',('openci-evidence','verify'))
        self.add('corium_governance_archive_query','Read-only query of historical proposals, old authorizations, and rule changes from the separated legacy history chain (H0-H784) without altering active mainnet consensus state.',schema({'proposal_type':{'type':'string','maxLength':64},'limit':{'type':'integer','minimum':1,'maximum':100}}),False,'corium:read',('governance-archive',))
        self.add('shadow6_companion_tunnel_status','Inspect Shadow6 and companion connection topology, multi-hop relay forwarding channels, and disaster recovery tunnel readiness across isolated runtime environments.',schema(),False,'shadow6:read',('companion-tunnel-status',))
        self.add('ziokt_naming_status','Report suffix authorities and configured independent naming realms; DNS never grants service access.',schema(),False,'ziokt:read',('naming-status',))
        self.add('ziokt_app_center_status','Inspect Ziokt core-body 12-component completeness and decentralized App Center catalog.',schema(),False,'ziokt:read',('app-center','status'))
        self.add('ziokt_ziden_status','Inspect native embedded ZIden authentication core status and optional local identity stats.',schema(),False,'ziokt:read',('ziden','status'))
        if config.get('dns_config'):
            self.add('ziokt_name_resolve','Resolve explicitly published public records through the selected node-backed realm. No public DNS fallback.',schema({'name':{'type':'string','maxLength':254},'realm':{'type':'string','maxLength':63}},('name',)),False,'ziokt:read',('name-resolve',))
            self.add('ziokt_name_service','Verify naming ownership and retrieve content references or sealed service descriptors. Does not decrypt or authorize access.',schema({'name':{'type':'string','maxLength':254},'realm':{'type':'string','maxLength':63},'component':{'type':'string','enum':['corium','shadow6','etp','safefs','sim','tri','ufs','dcpm','watchat','zda','ziokt','tc16']}},('name','component')),False,'ziokt:names:read',('name-service',))
        self.add('ziokt_tracker_status','Report optional Tracker deployments. Trackers supplement existing DHT, gossip and direct discovery.',schema(),False,'ziokt:read',('tracker-status',))
        for alias in config.get('trackers',{}):
            if not re.fullmatch('[a-z][a-z0-9_]{0,31}',alias):raise ValueError('bounded tracker alias required')
            for method in ('status','query','register','revoke'):
                write=method in {'register','revoke'}
                fields={} if method=='status' else {'limit':{'type':'integer','minimum':1,'maximum':8}} if method=='query' else {'sequence':{'type':'integer','minimum':0,'maximum':2**53-1}} if method=='revoke' else {'envelope':PARAMS,'publish':{'type':'boolean','const':True},'anonymous':{'type':'boolean'},'relay_authorization':{'type':['object','null']}}
                self.add('tracker_'+alias+'_'+method,'Explicit optional Tracker '+method+'; signed federation scope, lease expiry and member permissions apply.',schema(fields,tuple(fields)),write,'ziokt:discovery:'+('write' if write else 'read'),('tracker',alias,method))
        self.add('ziokt_components','List configured components, exact source build and OpenCI receipt integration boundaries; capability presence is not runtime or settlement proof.',schema(),False,'ziokt:read',('components',))
        if config.get('federation'):
            from .config import load
            from ._runtime import OPERATIONS
            federation=load(config['federation'])
            for provider in federation['providers']:
                project=provider['native_project'];pid=provider['provider_id']
                for method in sorted(READ_NATIVE):
                    if method=='health.challenge':continue
                    if project=='shadow6' and (method.startswith(('zkt.','zkn.','zkc.','cooperative.','property.')) or method in {'content.get','governance.fact','identity.fact','compute.challenge','privacy.status','privacy.review.list','privacy.review.get'}):continue
                    if project=='corium' and method=='service.binding':continue
                    native_params = PARAMS
                    if method in {'privacy.review.list', 'zkn.shield.notes', 'zkn.shield.images'}:
                        native_params = schema({'limit': {'type': 'integer', 'minimum': 1, 'maximum': 64},
                                                'cursor': {'type': 'string', 'pattern': '^(?:[a-f0-9]{64})?$'}})
                    elif method == 'privacy.status':
                        native_params = schema()
                    elif method == 'privacy.review.get':
                        native_params = schema({'request_id': {'type': 'string', 'pattern': '^[a-f0-9]{64}$'}}, ('request_id',))
                    elif method in {'property.title','property.series','property.vault'}:
                        field = {'property.title': 'asset_id', 'property.series': 'series_id',
                                 'property.vault': 'proposal_id'}[method]
                        native_params = schema({field: {'type': 'string', 'pattern': '^[a-f0-9]{64}$'}}, (field,))
                    self.add(pid.replace('-','_')+'_'+method.replace('.','_'),f'{pid}: native {method}. Parameters follow the pinned native contract.',schema({'params':native_params},('params',)),False,project+':read',('native',pid,method))
                self.add(pid.replace('-','_')+'_health','Fresh challenge against the pinned native provider process. Application and peer readiness remain separate.',schema(),False,project+':read',('native-health',pid))
                for action in sorted(OPERATIONS[project]):
                    self.add(pid.replace('-','_')+'_'+action.replace('.','_')+'_plan',f'Create a reviewable {pid} {action} workflow; does not execute it.',schema({'resource':STRING,'arguments':PARAMS,'expected_revision':{'type':['string','null']},'operation_id':{'type':'string','maxLength':64}},('resource','arguments','expected_revision','operation_id')),True,project+':'+action+':plan',('plan',pid,action))
        if config.get('federation'):
            from .mcp_corium import READ,WRITE
            corium_index=0
            for provider in federation['providers']:
                if provider['native_project']!='corium':continue
                prefix='corium_' if corium_index==0 else provider['provider_id'].replace('-','_')+'_corium_'
                corium_index+=1
                for method,wire in {**READ,**WRITE}.items():
                    fields={} if method in {'ping','chain_state','cbb_messages'} else {'payload':STRING if method not in {'block_announce','phoenix_propose','phoenix_notarize','cbb_relay'} else PARAMS}
                    self.add(prefix+method,'Call the original signed Corium '+wire+' verifier.' + (' CBB uses local retention (168 hours by default) and does not imply consensus finality.' if wire.startswith('CBB_') else ''),schema({'cursor':{'type':'array','minItems':2,'maxItems':2,'items':{'type':['integer','string'],'maxLength':64}}},()) if method=='cbb_messages' else schema(fields,tuple(fields)),method in WRITE,'corium:protocol:'+('write' if method in WRITE else 'read'),('corium-protocol',provider['provider_id'],wire))
                self.add(prefix+'cbb_publish','Publish a native node-signed CBB emergency bulletin, using the node retention policy (default 168 hours). Requires administrator write scope.',schema({'message':{'type':'string','minLength':1,'maxLength':65536}},('message',)),True,'corium:cbb:write',('corium-cbb',provider['provider_id']))
                self.add(prefix+'cbb_sync','Synchronize and verify signed native emergency bulletins from approved native peers.',schema(),True,'corium:cbb:write',('corium-cbb-sync',provider['provider_id']))
                for action in ('new','join','move','forfeit'):
                    fields={'invite':{'type':'string','pattern':'^$|^[a-f0-9]{64}$'}} if action=='new' else {'game_id':{'type':'string','maxLength':80,'pattern':'^game-[A-Za-z0-9_-]+$'}}
                    if action=='move':fields['position']={'type':'integer','minimum':1,'maximum':9}
                    self.add(prefix+'cbb_game_'+action,'Native signed CBB tic-tac-toe '+action+'. Game state is verified by the native CBB engine.',schema(fields,tuple(fields)),True,'corium:cbb:write',('corium-cbb-game',provider['provider_id'],action))
                self.add(prefix+'cbb_games','List signed, unexpired native CBB game invitations and moves.',schema({'cursor':{'type':'array','minItems':2,'maxItems':2,'items':{'type':['integer','string'],'maxLength':64}}}),False,'corium:protocol:read',('corium-protocol',provider['provider_id'],'CBB_SYNC_REQUEST'))
                self.add(prefix+'cbb_game_state','Verify and read a native CBB game state.',schema({'game_id':{'type':'string','pattern':'^game-[A-Za-z0-9_-]+$','maxLength':80}},('game_id',)),False,'corium:protocol:read',('corium-cbb-game-state',provider['provider_id']))
        for app in config.get('bridges',{}):
            if not re.fullmatch('[a-z0-9-]{1,64}',app):raise ValueError('invalid bridge name')
            for method in sorted(BRIDGE_READ|BRIDGE_WRITE):
                if app=='ziokt' and method not in {'naming.publish','component.status'}:continue
                if method=='naming.publish' and app not in {'ziokt','shadow6','etp','safefs','sim-manager','sim','tri','ufs','dcpm','watchat','zda','tc16'}:continue
                settings=strict_json(secure_read(config['bridges'][app]))
                if method.startswith('object.') and not settings.get('vault_root'):continue
                if method.startswith('file.') and not settings.get('inbox'):continue
                if method.startswith('ano.') and method!='ano.laws' and app!='zda':continue
                if method.startswith('tc16.') and app!='tc16':continue
                if method.startswith('tri.') and app!='tri':continue
                if method.startswith('sim.') and app!='sim-manager':continue
                if method.startswith('chat.') and app!='watchat':continue
                if method.startswith('package.') and app not in {'ufs','dcpm'}:continue
                self.add(app.replace('-','_')+'_'+method.replace('.','_'),f'{app}: {method} through its authenticated application bridge.',schema({'params':BRIDGE.get(method,PARAMS)},('params',)),method in BRIDGE_WRITE,app+(':write' if method in BRIDGE_WRITE else ':read'),('bridge',app,method))
        if config.get('ufs_protocols_config'):
            self.add('ufs_protocols_status','Read the actual native UFS protocol listeners through authenticated UFS HTTP.',schema(),False,'ufs:read',('ufs-protocols',))
        if config.get('native_package_handoff'):
            self.add('ziokt_package_admission_approve','Owner: whitelist an exact staged, independently signed native package for later install/activate plans. Does not install or run code.',schema({'receipt_digest':STRING,'selector':STRING,'confirm':{'type':'boolean','const':True}},('receipt_digest','selector','confirm')),True,'ziokt:admin',('native-admission',))
            self.add('ziokt_package_signer_list','Owner: inspect the native package publisher allowlist.',schema(),False,'ziokt:admin',('native-signers','list'))
            self.add('ziokt_package_signer_update','Owner: explicitly approve or revoke an Ed25519 native package publisher. Does not install or activate code.',schema({'signer':STRING,'public_key':{'type':'string','pattern':'^[a-f0-9]{64}$'},'decision':{'type':'string','enum':['approve','revoke']},'confirm':{'type':'boolean','const':True}},('signer','decision','confirm')),True,'ziokt:admin',('native-signers','update'))
            for app in ('dcpm','ufs'):
                if app in config.get('bridges',{}):
                    self.add(app+'_package_stage_native','Verify both DCPM and native signatures and stage a v1/v2 reference package. Does not install, activate or run it.',schema({'digest':STRING,'authority':STRING},('digest','authority')),True,app+':write',('native-package-stage',app))
        self.add('ziokt_workflow_status','Read the caller-owned workflow.',schema({'workflow_id':STRING},('workflow_id',)),False,'ziokt:read',('workflow-status',))
        self.add('ziokt_workflow_apply','Execute a caller-owned reviewed plan with exact digest and explicit confirmation.',schema({'workflow_id':STRING,'plan_digest':STRING,'confirm':{'type':'boolean','const':True}},('workflow_id','plan_digest','confirm')),True,'ziokt:apply',('workflow-apply',))
        if config.get('gateway') or self.live_gateway is not None:
            self.add('gateway_status','Native gateway status',schema(),False,'gateway:read',('gateway','status'))
        if config.get('gateway'):
            for method,write,props,required in [
                ('forum_list',False,{'limit':{'type':'integer','minimum':1,'maximum':100}},('limit',)),
                ('forum_public_list',False,{'limit':{'type':'integer','minimum':1,'maximum':100}},('limit',)),
                ('forum_publish',True,{'payload':PARAMS},('payload',)),('manifest',False,{'root':STRING},('root',)),
                ('file_publish',True,{'name':STRING,'data_base64':STRING},('name','data_base64'))]:
                self.add('gateway_'+method,'Native gateway '+method,schema(props,required),write,'gateway:'+('write' if write else 'read'),('gateway',method))
        for alias,settings in config.get('etp',{}).items():
            if settings.get('darknews_accounts'):
                for method,write in [('identity',False),('list',False),('publish',True)]:
                    self.add(alias.replace('-','_')+'_etp_darknews_'+method,'Native public ETP DarkNews '+method,schema({'params':PARAMS},('params',)),write,'etp:'+('write' if write else 'read'),('etp-darknews',alias,method))
                self.add(alias.replace('-','_')+'_etp_darknews_timeline','Delegated public DarkNews group timeline',schema({'limit':{'type':'integer','minimum':1},'after':{'type':'string','maxLength':64}}),False,'etp:read',('etp-darknews-timeline',alias))
        for item in config.get('etp',{}):
            for method,write in [('etp.health',False),('etp.mailbox.status',False),('etp.mailbox.request',True),('etp.stats',False),('etp.receive',True),('etp.onion.send',True),('etp.forum.identity',True),('etp.forum.subscribe',True),('etp.forum.publish',True),('etp.forum.get',False)]:
                self.add(item.replace('-','_')+'_'+method.replace('.','_'),'Pinned native ETP '+method+('; fresh stats challenge, peer readiness separate.' if method=='etp.health' else ''),schema({'params':ETP.get(method,PARAMS)},('params',)),write,'etp:'+('write' if write else 'read'),('etp',item,method))
        for alias,settings in config.get('etp',{}).items():
            if settings.get('social_forum_accounts'):
                self.add(alias.replace('-','_')+'_etp_forum_timeline','Read explicitly delegated native ETP author/topic snapshot.',schema(),False,'etp:read',('etp-forum-timeline',alias))
        from .etp_pool import FIELDS as pool_actions, READ_ONLY as pool_reads, mcp_fields
        for alias, settings in config.get('etp', {}).items():
            if settings.get('pool_accounts'):
                for action in pool_actions:
                    method = 'etp.pool.' + action
                    props = mcp_fields(action)
                    write = method not in pool_reads
                    self.add(alias.replace('-', '_') + '_etp_pool_' + action,
                             'Delegated process-local ETP PoolMemory ' + action + '.',
                             schema(props, tuple(props)), write, 'etp:pool:' + ('write' if write else 'read'),
                             ('etp-pool', alias, method))
        self.huoban_local=None
        if config.get('huoban_python',{}).get('accounts'):
            from .social_huoban import LocalBoard
            self.huoban_local=LocalBoard(config['huoban_python']['accounts'])
        for action,fields,write in [('list',{},False),('profile',{},False),('profile.update',{'avatar':STRING,'bio':STRING},True),('post',{'text':STRING},True),('private',{'target':STRING,'text':STRING},True)]:
            if self.huoban_local is not None:self.add('huoban_python_'+action.replace('.','_'),'Delegated local Python HuoBan '+action,schema(fields,tuple(fields)),write,'huoban:'+('write' if write else 'read'),('huoban-python',action))
            for alias in config.get('etp',{}):
                if config['etp'][alias].get('huoban_accounts'):
                    self.add(alias.replace('-','_')+'_etp_huoban_'+action.replace('.','_'),'Delegated local ETP HuoBan '+action,schema(fields,tuple(fields)),write,'etp:'+('write' if write else 'read'),('huoban-rust',alias,action))
        for alias, settings in config.get('etp', {}).items():
            if settings.get('huoban_accounts'):
                self.add(alias.replace('-', '_') + '_etp_huoban_snapshot',
                         'Read the native PoolMemory snapshot of a public HuoBan post.',
                         schema({'message_id': {'type': 'string', 'pattern': '^[0-9a-f]{32}$'}}, ('message_id',)),
                         False, 'etp:read', ('huoban-rust', alias, 'snapshot'))
        if config.get('ufs_huoban_accounts'):
            self.add('ufs_huoban_list','Read native Digest-authenticated UFS notification board for this delegated account.',schema(),False,'ufs:read',('ufs-huoban',))
        telegram=config.get('telegram',{})
        if telegram.get('enabled') is True:
            if not isinstance(telegram.get('allowed_chat_ids'),list) or not telegram['allowed_chat_ids']:
                raise ValueError('Telegram requires an explicit nonempty chat allowlist')
            from .telegram import TelegramBot
            # Validate the private token file before advertising any Telegram tools.
            TelegramBot(telegram)
            self.add('telegram_bot_status','Read the configured Telegram bot identity and webhook mode.',schema(),False,'telegram:read',('telegram','status'))
            self.add('telegram_get_updates','Read recent Telegram updates only from explicitly allowlisted chats. Optional offset filters update IDs.',schema({'offset':{'type':'integer','minimum':0,'maximum':2**53-1}},()),False,'telegram:read',('telegram','updates'))
            self.add('telegram_send_message','Send plain text to an explicitly allowlisted Telegram chat.',schema({'chat_id':{'type':'string','pattern':'^-?[0-9]{1,20}$','maxLength':21},'text':{'type':'string','minLength':1,'maxLength':4096}},('chat_id','text')),True,'telegram:write',('telegram','send'))
            chat={'chat_id':{'type':'string','pattern':'^-?[0-9]{1,20}$','maxLength':21}}
            message={'message_id':{'type':'integer','minimum':1,'maximum':2**53-1}}
            member={'user_id':{'type':'integer','minimum':1,'maximum':2**53-1}}
            for tool,desc,props,required,write,op in [
                ('telegram_get_chat','Read an allowlisted chat.',chat,('chat_id',),False,'get-chat'),
                ('telegram_get_chat_member','Read one member of an allowlisted chat.',{**chat,**member},('chat_id','user_id'),False,'get-member'),
                ('telegram_edit_message','Edit text in an allowlisted chat.',{**chat,**message,'text':{'type':'string','minLength':1,'maxLength':4096}},('chat_id','message_id','text'),True,'edit'),
                ('telegram_delete_message','Delete a message in an allowlisted chat.',{**chat,**message},('chat_id','message_id'),True,'delete'),
                ('telegram_forward_message','Forward a message between allowlisted chats.',{**chat,'from_chat_id':chat['chat_id'],**message},('chat_id','from_chat_id','message_id'),True,'forward'),
                ('telegram_copy_message','Copy a message between allowlisted chats.',{**chat,'from_chat_id':chat['chat_id'],**message},('chat_id','from_chat_id','message_id'),True,'copy'),
                ('telegram_send_photo','Send a Telegram file_id photo to an allowlisted chat.',{**chat,'file_id':{'type':'string','minLength':1,'maxLength':512},'caption':{'type':'string','maxLength':1024}},('chat_id','file_id'),True,'photo'),
                ('telegram_send_document','Send a Telegram file_id document to an allowlisted chat.',{**chat,'file_id':{'type':'string','minLength':1,'maxLength':512},'caption':{'type':'string','maxLength':1024}},('chat_id','file_id'),True,'document'),
                ('telegram_send_location','Send coordinates to an allowlisted chat.',{**chat,'latitude':{'type':'number','minimum':-90,'maximum':90},'longitude':{'type':'number','minimum':-180,'maximum':180}},('chat_id','latitude','longitude'),True,'location'),
                ('telegram_send_poll','Send a poll to an allowlisted chat.',{**chat,'question':{'type':'string','minLength':1,'maxLength':300},'options':{'type':'array','minItems':2,'maxItems':10,'items':{'type':'string','minLength':1,'maxLength':100}},'is_anonymous':{'type':'boolean'}},('chat_id','question','options'),True,'poll'),
                ('telegram_answer_callback','Answer a callback query read from allowlisted updates.',{'callback_query_id':{'type':'string','minLength':1,'maxLength':256},'text':{'type':'string','maxLength':200}},('callback_query_id',),True,'callback'),
                ('telegram_pin_message','Pin a message in an allowlisted chat.',{**chat,**message},('chat_id','message_id'),True,'pin'),
                ('telegram_unpin_message','Unpin a message in an allowlisted chat.',{**chat,**message},('chat_id','message_id'),True,'unpin'),
                ('telegram_set_chat_title','Set the title of an allowlisted group or channel.',{**chat,'title':{'type':'string','minLength':1,'maxLength':128}},('chat_id','title'),True,'title'),
                ('telegram_set_chat_description','Set the description of an allowlisted group or channel.',{**chat,'description':{'type':'string','maxLength':255}},('chat_id','description'),True,'description')]:
                self.add(tool,desc,schema(props,required),write,'telegram:'+('write' if write else 'read'),('telegram',op))
        self.add('ziokt_audit_read','Administrator: inspect recent tool names, request digests and outcomes without exposing payloads or tokens.',schema({'limit':{'type':'integer','minimum':1,'maximum':100}},('limit',)),False,'ziokt:admin',('admin','audit'))
        for action in ('revoke','restore'):
            self.add('ziokt_client_'+action,'Administrator: '+action+' an OAuth client and its current access tokens.',schema({'client_id':{'type':'string','maxLength':256}},('client_id',)),True,'ziokt:admin',('admin',action))
        if config.get('gateway'):
            self.add('corium_registration_submit','Apply for external_chain or pouw_engine whitelist membership. Only owner approval makes an entry eligible.',schema({'entry':schema({'kind':{'type':'string','enum':['external_chain','pouw_engine']},'target':{'type':'string','pattern':'^[a-z0-9][a-z0-9_-]{0,63}$'},'description':{'type':'string','minLength':1,'maxLength':2048},'weight':{'type':'integer','minimum':1,'maximum':1000000},'genesis_hash':{'type':'string','pattern':'^[a-f0-9]{64}$'},'verifier_hash':{'type':'string','pattern':'^[a-f0-9]{64}$'},'pkg_id':{'type':'string','maxLength':160},'compute_program_hash':{'type':'string','pattern':'^[a-f0-9]{64}$'},'verifier_script_hash':{'type':'string','pattern':'^[a-f0-9]{64}$'}},('kind','target','description','weight'))},('entry',)),True,'corium:registry:submit',('registry','submit'))
            self.add('corium_registration_list','Read approved registrations or your own applications; administrator can inspect all pending applications.',schema({'status':{'type':'string','enum':['approved','pending','rejected','revoked','submitting','all']}},('status',)),False,'corium:registry:read',('registry','list'))
            self.add('corium_registration_decide','Owner only: approve, reject or revoke an immutable application using its exact digest. PoUW approval submits native governance, not instant consensus activation.',schema({'registration_id':{'type':'string','pattern':'^[a-f0-9]{32}$'},'digest':{'type':'string','pattern':'^[a-f0-9]{64}$'},'decision':{'type':'string','enum':['approve','reject','revoke']},'confirm':{'type':'boolean','const':True}},('registration_id','digest','decision','confirm')),True,'ziokt:admin',('registry','decide'))
        if config.get('shadow6_control') or config.get('shadow6_mcp'):
            from .shadow6_control_mcp import attach_shadow6_control
            attach_shadow6_control(self, config.get('shadow6_control') or config.get('shadow6_mcp'))
        if config.get('content_fabric',{}).get('enabled') is True:
            from .content_api import attach
            attach(self,config['content_fabric'])
        self.add('retroshare_status','Inspect configured native RetroShare JSON API connectivity and authenticated peer counts.',schema(),False,'ziokt:read',('retroshare','status'))
        for action in ('friends','online','shares','downloads'):
            self.add('retroshare_'+action,'Read native RetroShare '+action+' through explicit private loopback API credentials.',schema(),False,'retroshare:read',('retroshare',action))
        self.add('retroshare_invite','Export this node public RetroShare friend invite; contains no private key.',schema(),False,'retroshare:read',('retroshare','invite'))
        self.add('retroshare_friend_accept','Explicitly accept a certificate pinned to the expected RetroShare peer.',schema({'invite':{'type':'string','maxLength':16384},'expected_peer':{'type':'string','pattern':'^[a-f0-9]{32}$'},'confirm':{'type':'boolean','const':True}},('invite','expected_peer','confirm')),True,'retroshare:admin',('retroshare','accept'))
        self.add('retroshare_offer','Offer caller-supplied bytes under the existing native F2F friend policy; never shares directories.',schema({'data':{'type':'string','maxLength':87384},'seconds':{'type':'integer','minimum':60,'maximum':86400}},('data',)),True,'retroshare:write',('retroshare','offer'))
        self.add('retroshare_offer_status','Inspect an explicit outgoing offer; native queueing is not peer delivery.',schema({'sha256':{'type':'string','pattern':'^[a-f0-9]{64}$'}},('sha256',)),False,'retroshare:read',('retroshare','offer-status'))
        self.add('retroshare_request','Request a bounded file from an allowlisted native friend with independently pinned SHA256.',schema({'hash':{'type':'string','pattern':'^[a-f0-9]{40}$'},'sha256':{'type':'string','pattern':'^[a-f0-9]{64}$'},'size':{'type':'integer','minimum':1,'maximum':65536},'peer':{'type':'string','pattern':'^[a-f0-9]{32}$'}},('hash','sha256','size','peer')),True,'retroshare:write',('retroshare','request'))
        self.add('retroshare_collect','Return completed bytes only after exact size, SHA256 and native SHA1 verification.',schema({'sha256':{'type':'string','pattern':'^[a-f0-9]{64}$'}},('sha256',)),False,'retroshare:read',('retroshare','collect'))
        self.add('mail_identity','Inspect your persistent mail public key and native sender address.',schema(),False,'mail:read',('mail','identity'))
        self.add('mail_internet_status','Inspect your configured TLS internet mail queue.',schema(),False,'mail:read',('mail','internet-status'))
        for action in ('internet-flush','internet-poll'):
            self.add('mail_'+action.replace('-','_'),'Process a bounded durable TLS mail batch.',schema({'limit':{'type':'integer','minimum':1,'maximum':50}},()),True,'mail:write',('mail',action))
        self.add('mail_resolve','Resolve a ZDNS address to its target network channel and recipient key.',schema({'address':STRING},('address',)),False,'mail:read',('mail','resolve'))
        self.add('mail_send','Send a mail across Corium, ETP, or Community with optional Content Fabric attachments.',schema({'to':STRING,'subject':STRING,'body':STRING,'attachments':{'type':'array','items':{'type':'object'}},'internet_from':STRING,'internet_account':STRING,'in_reply_to':STRING,'references':{'type':'array','maxItems':20,'items':STRING},'request_read_receipt':{'type':'boolean'}},('to','subject','body')),True,'mail:write',('mail','send'))
        self.add('mail_inbox','Retrieve inbox messages for a recipient across Corium, ETP, and Community.',schema({'recipient':STRING,'channel':{'type':'string','enum':['corium','etp','community','internet']}},('recipient',)),False,'mail:read',('mail','inbox'))
        self.add('mail_forward','Forward a signed mail envelope through the authenticated and rate-limited public relay.',schema({'envelope':{'type':'object'}},('envelope',)),True,'mail:write',('mail','forward'))
        self.add('mail_retry','Retry failed mail deliveries from the relay log.',schema({'limit':{'type':'integer','minimum':1,'maximum':50}},()),True,'mail:write',('mail','retry'))
        self.add('mail_receipt','Look up delivery receipt and final status by message ID.',schema({'message_id':STRING},('message_id',)),False,'mail:read',('mail','receipt'))
        self.add('p2p_topology','Query unified P2P topology across Corium DHT, Shadow6 transports, and Content Fabric.',schema({'addresses':{'type':'boolean'},'identities':{'type':'boolean'},'cbb':{'type':'boolean'},'content':{'type':'boolean'}},()),False,'p2p:read',('p2p','topology'))
        self.add('pkg_resolve','Resolve package dependency DAG with SemVer constraint matching and cycle detection.',schema({'packages':{'type':'array','items':{'type':'array','minItems':2,'maxItems':2,'items':STRING}}},('packages',)),False,'package:read',('pkg','resolve'))
        self.add('pkg_install','Install an authorized package into an isolated slot and activate it.',schema({'manifest':{'type':'object'},'files':{'type':'object'},'publisher':STRING},('manifest','files')),True,'package:write',('pkg','install'))
        self.add('pkg_upgrade','Upgrade an installed package to a higher SemVer version with automatic rollback record.',schema({'manifest':{'type':'object'},'files':{'type':'object'},'publisher':STRING},('manifest','files')),True,'package:write',('pkg','upgrade'))
        self.add('pkg_rollback','Rollback a package to its recorded previous version.',schema({'name':STRING},('name',)),True,'package:write',('pkg','rollback'))
        self.add('pkg_uninstall','Uninstall a package after verifying no active packages depend on it.',schema({'name':STRING},('name',)),True,'package:write',('pkg','uninstall'))
        self.add('pkg_repair','Audit package file hashes and automatically repair corrupted files from source.',schema({'name':STRING,'source_files':{'type':'object'}},('name',)),True,'package:write',('pkg','repair'))
        self.add('site_upload','Upload static site files (including index.html) and create manifest.',schema({'files':{'type':'object'},'title':STRING,'version':STRING},('files',)),True,'site:write',('site','upload'))
        self.add('site_preview','Create a short-lived sandboxed preview session (strict CSP with NO allow-same-origin).',schema({'manifest_digest':STRING},('manifest_digest',)),False,'site:read',('site','preview'))
        self.add('site_publish','Publish a website version to a domain name with automatic version history.',schema({'domain':STRING,'manifest_digest':STRING,'version':STRING},('domain','manifest_digest')),True,'site:write',('site','publish'))
        self.add('site_rollback','Rollback a domain website to previous or specific historical version.',schema({'domain':STRING,'target_version':STRING},('domain',)),True,'site:write',('site','rollback'))
        self.add('site_history','View publication and rollback history for a website domain.',schema({'domain':STRING},('domain',)),False,'site:read',('site','history'))
        self.add('site_status','Check live website status, active manifest digest, and rollback availability.',schema({'domain':STRING},('domain',)),False,'site:read',('site','status'))
        from .site_hub import SITE_TYPES, STATES
        self.add('site_query','Inventory account publications and delegated site manifests.',
                 schema({'query':{'type':'string','maxLength':160},'state':{'type':'string','enum':list(STATES)},
                         'kind':{'type':'string','enum':list(SITE_TYPES)},'limit':{'type':'integer','minimum':1,'maximum':100},
                         'offset':{'type':'integer','minimum':0,'maximum':100000}},()),
                 False,'site:read',('site','query'))
        self.add('mail_read_receipt','Explicitly send or block an external MDN; automatic receipts are never sent.',schema({'account':STRING,'inbox_id':STRING,'decision':{'type':'string','enum':['send','block']}},('account','inbox_id','decision')),True,'mail:write',('mail','read-receipt'))
        self.add('mail_receipt_policy','Get or set this account reading receipt policy.',schema({'account':STRING,'policy':{'type':'string','enum':['deny','manual']}},('account',)),True,'mail:write',('mail','receipt-policy'))
        self.add('mail_attachment_import','Scan a quarantined external attachment into the configured private Content Fabric account.',schema({'account':STRING,'attachment_id':STRING},('account','attachment_id')),True,'mail:write',('mail','attachment-import'))
        page_fields={'limit':{'type':'integer','minimum':1,'maximum':40},
                     'offset':{'type':'integer','minimum':0,'maximum':4096}}
        if config.get('bin_hub',{}).get('enabled') is True:
            from .bin_hub import SYSTEMS as BINARY_SYSTEMS
            self.add('bin_catalog','Discover binary systems and explicit account source bindings.',schema(),False,'bin:read',('bin-hub','catalog'))
            self.add('bin_query','Inventory delegated binary metadata and report observed counts and coverage.',
                     schema({'system':{'type':'string','enum':list(BINARY_SYSTEMS)},'query':{'type':'string','maxLength':256},
                             'limit':{'type':'integer','minimum':1,'maximum':100},
                             'offset':{'type':'integer','minimum':0}}),False,'bin:read',('bin-hub','query'))
            for tool,system,scope in (
                ('bin_ufs_native','ufs','ufs:read'),('bin_ufs_public_native','ufs-public','ufs:read'),('bin_corium_p2p_native','corium-p2p','corium:read'),('bin_dht_native','dht','corium:read'),
                ('bin_chain_legacy_native','corium-legacy','corium:read'),
                ('bin_chain_main_native','corium-main','corium:read'),
                ('bin_chain_dna_native','corium-dna','corium:read'),
                ('bin_dcpm_native','dcpm','dcpm:read'),('bin_ufs_objects_native','ufs-objects','ufs:read'),
                ('bin_safefs_native','safefs','safefs:read')):
                self.add(tool,'Read a page of the assigned native binary index.',schema(page_fields,tuple(page_fields)),
                         False,scope,('bin-native',system))
            self.add('bin_ufs_nntp_native','Read native UFS NNTP attachment metadata for an assigned group.',
                     schema({'group':STRING,'low':{'type':'integer','minimum':1}},('group','low')),
                     False,'ufs:read',('bin-native','ufs-nntp'))
            self.add('bin_retroshare_native','Read assigned RetroShare share roots and download references.',
                     schema(),False,'retroshare:read',('bin-native','retroshare'))
            self.add('bin_etp_exports_native','Read metadata of delegated native ETP FileShare exports.',
                     schema({'node':STRING},('node',)),False,'etp:read',('bin-native','etp-fileshare'))
        if config.get('package_hub',{}).get('enabled') is True:
            from .package_hub import SYSTEMS as PACKAGE_SYSTEMS, ECOSYSTEMS as PACKAGE_ECOSYSTEMS, KINDS as PACKAGE_KINDS
            self.add('package_catalog','Discover package ecosystems (Corium, Shadow6, DCPM, Ziokt) and account source bindings.',schema(),False,'package:read',('package-hub','catalog'))
            self.add('package_query','Inventory delegated package metadata across Corium, Shadow6, DCPM and Ziokt ecosystems.',
                     schema({'system':{'type':'string','enum':list(PACKAGE_SYSTEMS)},
                             'ecosystem':{'type':'string','enum':list(PACKAGE_ECOSYSTEMS)},
                             'kind':{'type':'string','enum':list(PACKAGE_KINDS)},
                             'query':{'type':'string','maxLength':256},
                             'limit':{'type':'integer','minimum':1,'maximum':100},
                             'offset':{'type':'integer','minimum':0}}),False,'package:read',('package-hub','query'))
            for tool,system,scope in (
                ('pkg_corium_packages_native','corium-packages','corium:read'),
                ('pkg_corium_mods_native','corium-mods','corium:read'),
                ('pkg_corium_dapps_native','corium-dapps','corium:read'),
                ('pkg_corium_templates_native','corium-app-templates','corium:read'),
                ('pkg_corium_agents_native','corium-agents','corium:read'),
                ('pkg_corium_strata_native','corium-strata','corium:read'),
                ('pkg_shadow6_local_native','shadow6-packages','shadow6:read'),
                ('pkg_shadow6_repo_native','shadow6-repo','shadow6:read'),
                ('pkg_dcpm_native','dcpm','dcpm:read'),
                ('pkg_app_center_native','app-center','ziokt:read'),
                ('pkg_openci_artifacts_native','openci-artifacts','ziokt:read'),
                ('pkg_ziokt_releases_native','ziokt-releases','ziokt:read'),
            ):
                self.add(tool,'Read a page of the assigned native package index.',schema(page_fields,tuple(page_fields)),
                         False,scope,('package-native',system))
        if config.get('social_federation',{}).get('enabled') is True:
            group={'group':{'type':'string','minLength':1,'maxLength':128}}
            for native,system in (('hub_corium_groups','corium-groups'),('hub_corium_wiki','corium-wiki')):
                self.add(native,'Read assigned Corium group metadata under current native membership.',
                         schema({**group,'offset':page_fields['offset']},('group','offset')),False,'corium:read',('hub-social-native',system))
            self.add('hub_corium_broadcast','Read assigned Corium one-way broadcast channel messages under current subscription.',
                     schema({'channel':{'type':'string','minLength':1,'maxLength':128},'offset':page_fields['offset']},('channel','offset')),
                     False,'corium:read',('hub-social-native','corium-broadcast'))
            self.add('hub_ufs_news','Read the assigned UFS NNTP group through native Digest authentication.',
                     schema(group,('group',)),False,'ufs:read',('hub-social-native','ufs-nntp'))
            self.add('hub_mail_summaries','Project summaries from the assigned Unified Mail inbox.',
                     self.tools['mail_inbox']['inputSchema'],False,'mail:read',('hub-social-native','mail'))
            self.add('hub_telegram_chat','Read recent updates for one explicitly assigned Telegram chat.',
                     schema({'chat_id':{'type':'string','pattern':'^-?[0-9]{1,20}$'}},('chat_id',)),False,'telegram:read',('hub-social-native','telegram'))
        if config.get('social_federation',{}).get('enabled') is True:
            network=config['social_federation'].get('network')
            if not isinstance(network,str) or not re.fullmatch('[A-Za-z0-9_-]{1,64}',network):raise ValueError('explicit social federation network required')
            self.add('social_catalog','List discovered social systems and explicit account source bindings; not native identity verification.',schema(),False,'social:read',('social-catalog',))
            self.add('social_query','Refresh and search explicitly delegated native inbox/content summaries.',schema({'kind':{'type':'string','enum':['all','inbox','content']},'query':STRING,'limit':{'type':'integer','minimum':1,'maximum':100},'offset':{'type':'integer','minimum':0},'unread':{'type':'boolean'}},()),False,'social:read',('social-hub','query'))
            self.add('social_subscribe','Enable or disable one configured native source.',schema({'source':STRING,'enabled':{'type':'boolean'}},('source','enabled')),True,'social:write',('social-hub','subscribe'))
            self.add('social_acknowledge','Mark only the observed item revision as read.',schema({'source':STRING,'id':STRING,'version':STRING},('source','id','version')),True,'social:write',('social-hub','acknowledge'))
            self.add('social_feed_read','Read one explicitly configured RSS/Atom source; unsigned feeds remain unsigned.',schema({'source':STRING},('source',)),False,'feeds:read',('social-feed','read'))
            self.add('social_contacts','List active bilateral key mappings; never merges application permissions.',schema(),False,'social:read',('social-identity','contacts'))
            self.add('social_identity_apply','Verify and persist bilateral identity proofs; never grants native access.',schema({'envelope':{'type':'object'}},('envelope',)),True,'social:write',('social-identity','apply'))
            self.add('social_identity_list','List this account identity links, including expired and revoked links.',schema(),False,'social:read',('social-identity','list'))
            self.add('social_identity_export','Export this account public signed proof chain.',schema({'id':{'type':'string','pattern':'^[a-f0-9]{64}$'}},('id',)),False,'social:read',('social-identity','export'))
        if 'social_query' in self.tools:
            delegated={'social:read'}
            from .social_catalog import sources as catalog_sources, snapshot_scope
            social=config['social_federation']
            for owner in set(social.get('sources',{}))|set(social.get('catalog_sources',{})):
                for source in catalog_sources(social,owner).values():
                    if 'snapshot' in source:delegated.add(snapshot_scope(source['system']))
                    native=self.tools.get(source.get('tool'))
                    if native and not native['annotations']['destructiveHint'] and (not native['name'].startswith('social_') or native['name']=='social_feed_read'):
                        for scheme in native['securitySchemes']:delegated.update(scheme.get('scopes',[]))
            self.tools['social_query']['securitySchemes'][0]['scopes']=sorted(delegated)
        if 'bin_query' in self.tools:
            from .bin_hub import sources as bin_sources, SYSTEMS as binary_systems
            binary=config['bin_hub']
            scopes={binary_systems[row['system']][1] for owner in binary.get('sources',{})
                    for row in bin_sources(binary,owner).values()}
            self.tools['bin_query']['securitySchemes'][0]['scopes']=sorted({'bin:read'}|scopes)
        if 'package_query' in self.tools:
            from .package_hub import sources as pkg_sources, SYSTEMS as pkg_systems
            pkg_cfg=config['package_hub']
            scopes={pkg_systems[row['system']][2] for owner in pkg_cfg.get('sources',{})
                    for row in pkg_sources(pkg_cfg,owner).values()}
            self.tools['package_query']['securitySchemes'][0]['scopes']=sorted({'package:read'}|scopes)
        if config.get('liquid_reads', {}).get('enabled') is True:
            source = {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'}
            key = {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'}
            self.add('liquid_catalog', 'List Liquid namespaces explicitly assigned to this account.',
                     schema(), False, 'liquid:read', ('liquid-read', 'catalog'))
            self.add('liquid_document', 'Read a page of signed heads from an assigned Liquid namespace.',
                     schema({'source': source, 'key': key, 'after': {'type': 'string', 'pattern': '^[a-f0-9]{64}$'}},
                            ('source', 'key')), False, 'liquid:read', ('liquid-read', 'document'))
            self.add('liquid_history', 'Read a page of signed history from an assigned Liquid namespace.',
                     schema({'source': source, 'key': key, 'before': {'type': 'integer', 'minimum': 1, 'maximum': 2**53 - 1}},
                            ('source', 'key')), False, 'liquid:read', ('liquid-read', 'history'))
        if config.get('liquid_containers', {}).get('enabled') is True:
            source = {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'}
            key = {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'}
            self.add('cont_catalog', 'List this account’s configured Liquid containers.',
                     schema(), False, 'cont:read', ('cont-read', 'catalog'))
            self.add('cont_read', 'Read up to two records with signed heads from a delegated container.',
                     schema({'source': source, 'keys': {'type': 'array', 'items': key, 'minItems': 1, 'maxItems': 2},
                             'snapshot': {'type': 'object'}}, ('source', 'keys')),
                     False, 'cont:read', ('cont-read', 'read'))
            self.add('cont_resolve', 'Read the value of a single live signed record in a delegated container.',
                     schema({'source': source, 'key': key, 'snapshot': {'type': 'object'}}, ('source', 'key')),
                     False, 'cont:read', ('cont-read', 'resolve'))
            self.add('cont_scan', 'Page through a delegated Liquid container.',
                     schema({'source': source, 'prefix': key, 'after': key, 'snapshot': {'type': 'object'},
                             'limit': {'type': 'integer', 'minimum': 1, 'maximum': 32}}, ('source',)),
                     False, 'cont:read', ('cont-read', 'scan'))
        self.scopes=sorted({scope for tool in self.tools.values() for scheme in tool['securitySchemes']
                            for scope in scheme.get('scopes',[])})
        self.mail_services={}
        from .mail import UnifiedMail
        for client,settings in config.get('mail',{}).get('clients',{}).items():
            if not settings.get('internet'):continue
            identity=hashlib.sha256(client.encode()).hexdigest()
            mail=UnifiedMail.configured({'state':str(self.root/'mail'),'node_id':'mcp-mail','internet':settings['internet'],'internet_state':str(self.root/'mail/internet'/identity)})
            self.mail_services[identity]=mail
            mail.internet_channel.authorization=lambda scope,client=client: bool(self.client(client) and scope in self.client(client).get('scopes',[]) and (scope!='mail:write' or self.current().get('writes_enabled') is True))
            if hasattr(mail.internet_channel,'start'):mail.internet_channel.start()
        self.publication_stop=threading.Event();self.publication_thread=None
        self.etp={}
        self.etp_thread=None
        self.content_etp=None;self.content_etp_config=None

    def start_protocol_publisher(self):
        if self.current().get('protocol_state',{}).get('publish') is not True:return
        from .protocol_state import ProtocolState
        from .protocol_publisher import Publisher
        def run():
            while not self.publication_stop.is_set():
                try:
                    current=self.current()
                    if current.get('writes_enabled') is True and current.get('protocol_state',{}).get('publish') is True:
                        state=ProtocolState(self.root/'protocol',current['protocol_state'])
                        def authorized(owner,kind):
                            client=self.client(owner)
                            scope='ziokt:names:write' if kind=='zdns' else 'ziokt:evidence:write'
                            return client is not None and scope in client.get('scopes',[])
                        state.flush(Publisher(state.root,current),authorized)
                except Exception:log.warning('Native protocol publication unconfirmed; durable outbox retained')
                self.publication_stop.wait(10)
        self.publication_thread=threading.Thread(target=run,name='native-protocol-publication',daemon=True)
        self.publication_thread.start()

    def start_native_etp(self):
        """Keep explicitly enabled native listeners alive without an HTTP visitor."""
        if self.current().get('etp_autostart') is not True or self.etp_thread is not None:return
        def run():
            while not self.publication_stop.is_set():
                try:settings=list(self.current().get('etp',{}).items())[:16]
                except Exception:settings=[];log.warning('Native ETP configuration could not be loaded')
                for name,value in settings:
                    if self.publication_stop.is_set():return
                    try:self.etp_backend(value).call('etp.stats',{})
                    except Exception:log.warning('Configured native ETP listener unavailable: %s',name)
                self.publication_stop.wait(5)
        self.etp_thread=threading.Thread(target=run,name='native-etp-listeners',daemon=True)
        self.etp_thread.start()

    def attach_shadow6_control(self,config=None,adapter=None):
        from .shadow6_control_mcp import attach_shadow6_control
        return attach_shadow6_control(self,config=config,adapter=adapter)

    def close(self):
        for mail in getattr(self,'mail_services',{}).values():
            if hasattr(mail.internet_channel,'close'):mail.internet_channel.close()
        self.publication_stop.set()
        if self.publication_thread:self.publication_thread.join(timeout=30)
        if self.etp_thread:self.etp_thread.join(timeout=12)
        with self.lock:
            if self.content_etp is not None:self.content_etp.close();self.content_etp=None
            for gateway in self.etp.values():gateway.close()
            self.etp.clear()
        if getattr(self,'shadow6_control',None):
            self.shadow6_control.close()

    def etp_backend(self,settings):
        from .etp import EtpGateway
        settings={field:settings[field] for field in ('binary','digest','config')}
        key='shared-'+hashlib.sha256(encoded(settings)).hexdigest()
        with self.lock:
            if key not in self.etp:
                if len(self.etp)>=16:raise ProtocolError('ETP_BACKEND_QUOTA','Deactivate old native bindings before adding another backend')
                self.etp[key]=EtpGateway(settings['binary'],settings['digest'],settings['config'])
            return self.etp[key]

    def native_content_etp(self,settings):
        config=settings.get('native_etp') if settings.get('enabled') is True else None
        raw=encoded(config)
        with self.lock:
            if raw!=self.content_etp_config:
                if self.content_etp is not None:self.content_etp.close()
                previous=json.loads(self.content_etp_config) if self.content_etp_config is not None else None
                if previous is not None:
                    key='shared-'+hashlib.sha256(encoded(previous['gateway'])).hexdigest()
                    old=self.etp.pop(key,None)
                    if old is not None:old.close()
                self.content_etp=None;self.content_etp_config=raw
                if config is not None:
                    from .content_etp_application import EtpApplications
                    def live_file_policy(account):
                        live=self.current().get('content_fabric',{})
                        if live.get('enabled') is not True:return None
                        current=live.get('native_etp')
                        if not isinstance(current,dict):return None
                        return current.get('accounts',{}).get(account,{}).get('fileshare')
                    self.content_etp=EtpApplications(config,transport=lambda method,params:self.etp_backend(config['gateway']).call(method,params),file_policy=live_file_policy)
            return self.content_etp

    def add(self,name,description,input_schema,write,scope,route):
        if name in self.tools:raise ValueError('tool name collision')
        if write:
            input_schema={**input_schema,'properties':{**input_schema['properties'],'idempotency_key':{'type':'string','minLength':16,'maxLength':128,'pattern':'^[A-Za-z0-9_-]{16,128}$','description':'Unique operation key; reuse the same value only when retrying identical arguments.'}},'required':input_schema['required']}
            description+=' Idempotency is automatic; optionally supply idempotency_key to retry across transport requests.'
        schemes=[{'type':'oauth2','scopes':[scope]}]
        self.tools[name]={'securitySchemes':schemes,'_meta':{'securitySchemes':schemes},'name':name,'description':description,'inputSchema':input_schema,'annotations':{'readOnlyHint':not write,'destructiveHint':write,'idempotentHint':False,'openWorldHint':True},'scope':scope}
        self.dispatch[name]=route
        if hasattr(self,'scopes') and scope not in self.scopes:
            self.scopes=sorted(set(self.scopes)|{scope})

    def token_digest(self,token):
        return hashlib.sha256((self.config['issuer']+'/mcp\n'+token).encode()).hexdigest()

    def current(self):
        return strict_json(secure_read(self.config['config_path'])) if self.config.get('config_path') else self.config

    def client(self,client_id):
        current=self.current()
        if client_id in current.get('revoked_clients',[]):return None
        with database(self.db) as db:
            if db.execute('SELECT 1 FROM revoked_clients WHERE client=?',(client_id,)).fetchone():return None
        if client_id in current['clients']:return current['clients'][client_id]
        if not current.get('cimd_enabled') or not isinstance(client_id,str) or not re.fullmatch(r'https://chatgpt\.com/oauth/(?:[A-Za-z0-9_-]{1,128}/)?client\.json',client_id):return None
        with database(self.db) as db:row=db.execute('SELECT metadata,expires FROM cimd WHERE client=?',(client_id,)).fetchone()
        if row and row[1]>time.time():metadata=json.loads(row[0])
        else:
            import urllib.request
            from .gateway_store import NoRedirect
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
            with opener.open(client_id,timeout=10) as response:raw=response.read(16385)
            if len(raw)>16384:raise ValueError('CIMD metadata budget')
            metadata=json.loads(raw,object_pairs_hook=unique)
            if metadata.get('client_id')!=client_id:raise ValueError('CIMD identifier mismatch')
            redirects=metadata.get('redirect_uris',[])
            if not isinstance(redirects,list) or not 1<=len(redirects)<=8 or any(not isinstance(uri,str) or not re.fullmatch(r'https://chatgpt\.com/(?:connector_platform_oauth_redirect|connector/oauth/[A-Za-z0-9_-]{1,128})',uri) for uri in redirects):raise ValueError('CIMD redirect rejected')
            methods=metadata.get('token_endpoint_auth_methods_supported',[metadata.get('token_endpoint_auth_method')])
            if 'none' not in methods:raise ValueError('public PKCE client method unavailable')
            with database(self.db) as db:db.execute('INSERT OR REPLACE INTO cimd VALUES (?,?,?)',(client_id,encoded(metadata),int(time.time())+3600))
        return {'redirect_uris':metadata['redirect_uris'],'scopes':current.get('cimd_scopes',self.scopes)}

    def auth(self,header):
        if not isinstance(header,str) or not header.startswith('Bearer ') or len(header)>256:raise McpError(-32001,'authentication required',401)
        digest=self.token_digest(header[7:]);now=int(time.time())
        with database(self.db) as db:
            row=db.execute('SELECT client,scopes,expires FROM tokens WHERE hash=? AND refresh=0',(digest,)).fetchone()
            if not row or row[2]<=now:raise McpError(-32001,'invalid or expired access token',401)
            client=self.client(row[0])
            if not client:raise McpError(-32001,'client revoked',401)
            scopes=set(json.loads(row[1]))&set(client['scopes'])
            old=db.execute('SELECT window,count FROM rates WHERE client=?',(row[0],)).fetchone()
            window=now//60
            count=old[1]+1 if old and old[0]==window else 1
            if count>120:raise McpError(-32001,'rate limit',429)
            db.execute('INSERT OR REPLACE INTO rates VALUES (?,?,?)',(row[0],window,count))
        return {'client':row[0],'scopes':scopes,'expires':row[2],'token_id':digest}

    def issue(self,client,scopes):
        access,refresh=secrets.token_urlsafe(48),secrets.token_urlsafe(48);now=int(time.time())
        with database(self.db) as db:
            db.execute('DELETE FROM tokens WHERE expires<?',(now,));db.execute('DELETE FROM codes WHERE expires<?',(now,))
            for token,ttl,is_refresh in [(access,900,0),(refresh,86400,1)]:
                db.execute('INSERT INTO tokens VALUES (?,?,?,?,?)',(self.token_digest(token),client,json.dumps(sorted(scopes)),now+ttl,is_refresh))
        return {'access_token':access,'token_type':'Bearer','expires_in':900,'refresh_token':refresh,'scope':' '.join(sorted(scopes))}

    def validate(self,args,spec):
        if not isinstance(args,dict) or set(args)-set(spec['properties']) or not set(spec['required'])<=set(args):raise ValueError('exact tool arguments required')
        for key,value in args.items():
            field=spec['properties'][key];kind=field['type'];kinds=kind if isinstance(kind,list) else [kind]
            actual='null' if value is None else 'boolean' if type(value) is bool else 'integer' if type(value) is int else 'string' if isinstance(value,str) else 'object' if isinstance(value,dict) else 'array'
            if type(value) is float:actual='number'
            if actual not in kinds:raise ValueError('invalid '+key)
            if actual=='object':
                if not field.get('minProperties',0)<=len(value)<=field.get('maxProperties',4096):raise ValueError('object budget exceeded')
                if 'properties' in field:self.validate(value,field)
                elif isinstance(field.get('additionalProperties'),dict):
                    for entry in value.values():self.validate({'entry':entry},{'properties':{'entry':field['additionalProperties']},'required':['entry']})
            if actual=='array' and not field.get('minItems',0)<=len(value)<=field.get('maxItems',128):raise ValueError('array budget exceeded')
            if actual=='array' and 'items' in field:
                for item in value:self.validate({'item':item},{'properties':{'item':field['items']},'required':['item']})
            if 'enum' in field and value not in field['enum']:raise ValueError('invalid enum')
            if actual=='string' and 'pattern' in field and not re.fullmatch(field['pattern'],value):raise ValueError('invalid identifier')
            if 'const' in field and value!=field['const']:raise ValueError('invalid confirmation')
            if actual=='string' and len(value)>field.get('maxLength',65536):raise ValueError('argument too large')
            if actual=='string' and len(value)<field.get('minLength',0):raise ValueError('argument too short')
            if actual=='integer' and not field.get('minimum',-2**53+1)<=value<=field.get('maximum',2**53-1):raise ValueError('integer out of bounds')
            if actual=='number' and not field.get('minimum',-1e308)<=value<=field.get('maximum',1e308):raise ValueError('number out of bounds')

    def permitted(self,principal,tool):
        return tool['scope'] in principal['scopes'] and (not tool['annotations']['destructiveHint'] or self.config.get('writes_enabled') is True)

    def call(self,principal,name,args,key=None):
        if principal.get('expires',2**63)<=time.time():raise McpError(-32001,'token expired',401)
        tool=self.tools.get(name)
        if tool is None:raise McpError(-32602,'unknown tool')
        if not self.permitted(principal,tool):raise McpError(-32001,'insufficient scope',403,{'scope':tool['scope']})
        if isinstance(args,dict):
            args=dict(args)
            if tool['annotations']['destructiveHint'] and key:args.setdefault('idempotency_key',key)
        self.validate(args,tool['inputSchema'])
        if tool['annotations']['destructiveHint']:key=args.pop('idempotency_key',key)
        if tool['annotations']['destructiveHint']:self.guard(principal)
        write=tool['annotations']['destructiveHint'];digest=hashlib.sha256(encoded({'name':name,'arguments':args})).hexdigest()
        if write and (not isinstance(key,str) or not re.fullmatch('[A-Za-z0-9_-]{16,128}',key)):raise ValueError('write requires _meta.ziokt/idempotencyKey (16..128 safe characters)')
        with self.lock:
            if write:
                with database(self.db) as db:
                    old=db.execute('SELECT tool,digest,result,state FROM calls WHERE client=? AND key=?',(principal['client'],key)).fetchone()
                    if old:
                        if old[:2]!=(name,digest):raise ValueError('idempotency conflict')
                        if old[3]!='complete':raise ValueError('operation outcome requires reconciliation; never blindly replay')
                        return json.loads(old[2])
                    db.execute('INSERT INTO calls VALUES (?,?,?,?,NULL,?)',(principal['client'],key,name,digest,'pending'))
            try:
                if principal.get('expires',2**63)<=time.time():raise McpError(-32001,'access token expired',401)
                result=self.execute(principal,name,args)
                if len(encoded(result))>capacity('MCP_RESULT_BYTES',RPC_BYTES):raise ValueError('result budget exceeded; use pagination or content references')
                output={'resultType':'complete','content':[{'type':'text','text':encoded(result).decode()}],'structuredContent':result if isinstance(result,dict) else {'items':result},'isError':False}
            except Exception as exc:
                # Secrets and application payloads never appear in error/audit text.
                output={'resultType':'complete','content':[{'type':'text','text':str(getattr(exc,'code','EXECUTION_REJECTED'))+': operation rejected; inspect native state before retry'}],'isError':True}
            with database(self.db) as db:
                db.execute('INSERT INTO audit(at,client,tool,digest,outcome) VALUES (?,?,?,?,?)',(int(time.time()),principal['client'],name,digest,'error' if output['isError'] else 'complete'))
                if write:db.execute('UPDATE calls SET result=?,state=? WHERE client=? AND key=?',(encoded(output),'complete',principal['client'],key))
            return output

    def execute(self,principal,name,args):
        route=self.dispatch[name];kind=route[0]
        if kind=='dcpm-convergence':
            from .dcpm_convergence import dispatch
            return dispatch(self,principal,route[1],args)
        if kind == 'cont-read':
            from .liquid_routes import liquid_call
            from .config import absolute
            config = self.current().get('liquid_containers', {})
            if config.get('enabled') is not True:
                raise PermissionError('Liquid Cont tools are disabled')
            assigned = config.get('clients', {}).get(principal['client'], {})
            if not isinstance(assigned, dict) or len(assigned) > 32:
                raise ValueError('bounded Liquid Cont assignment required')
            if route[1] == 'catalog':
                return {'sources': sorted(assigned)}
            path = assigned.get(args['source'])
            if path is None:
                raise PermissionError('explicit Liquid Cont assignment required')
            return liquid_call('cont', absolute(path), route[1], {key: value for key, value in args.items() if key != 'source'})
        if kind == 'liquid-read':
            from .lithium_integration import mcp_read
            config = self.current().get('liquid_reads', {})
            if config.get('enabled') is not True:
                raise PermissionError('Liquid MCP access is disabled')
            return mcp_read(config, principal['client'], route[1], args)
        if kind in {'bin-hub','bin-native'}:
            from . import bin_hub, hub_native
            current=self.current();config=current.get('bin_hub',{})
            if config.get('enabled') is not True:
                raise PermissionError('Bin Hub disabled')
            if kind=='bin-hub':
                operation=bin_hub.catalog if route[1]=='catalog' else bin_hub.collect
                return operation(self,principal,config,**args)
            grants=config.get('native_accounts',{}).get(principal['client'],{})
            system=route[1];grant=grants.get(system)
            if system in {'ufs','ufs-public'}:
                return hub_native.delegated_ufs(grant,'bin-inventory',root='public' if system=='ufs-public' else 'account',**args)
            if system=='ufs-nntp':
                if not isinstance(grant,dict) or args['group'] not in grant.get('groups',[]):
                    raise PermissionError('explicit native news group required')
                return hub_native.delegated_ufs(grant['account'],'social-news',attachments=1,**args)
            if system=='corium-p2p':
                return hub_native.corium_p2p(grant,**args)
            if system=='retroshare':
                if grant is not True:
                    raise PermissionError('explicit RetroShare native index assignment required')
                from .retroshare import RetroShare
                return hub_native.retroshare_rows(RetroShare(current.get('retroshare')))
            if system=='dht':
                return hub_native.dht(grant,**args)
            if system in {'corium-legacy','corium-main','corium-dna'}:
                return hub_native.legacy(grant,**args)
            if system in {'ufs-objects','safefs','dcpm'}:
                if grant is not True:
                    raise PermissionError('explicit native vault assignment required')
                app={'ufs-objects':'ufs','safefs':'safefs','dcpm':'dcpm'}[system]
                return hub_native.companion_objects(current['bridges'][app],system,**args)
            if not isinstance(grant,list) or args['node'] not in grant:
                raise PermissionError('explicit native FileShare node required')
            native=self.etp_backend(current['etp'][args['node']])
            exports=native.call('etp.fileshare.list',{})['exports']
            items=[]
            for row in exports:
                manifest=native.call('etp.fileshare.manifest',{'hash':row['hash']})
                items.append({'id':row['name'],'kind':'object','locator':row['hash'],
                              'name':manifest['name'],'size':manifest['size'],'mime':manifest['mime']})
            return {'items':items,'complete':True}
        if kind=='package-hub':
            from . import package_hub
            cfg=self.current().get('package_hub',{})
            if cfg.get('enabled') is not True:
                raise PermissionError('Package Hub disabled')
            if route[1]=='catalog':
                return package_hub.catalog(self,principal,cfg)
            return package_hub.query(self,principal,cfg,**args)
        if kind=='package-native':
            from . import hub_native
            current=self.current();cfg=current.get('package_hub',{})
            if cfg.get('enabled') is not True:
                raise PermissionError('Package Hub disabled')
            system=route[1]
            grant=cfg.get('native_accounts',{}).get(principal['client'],{}).get(system)
            if grant is None:
                raise PermissionError('explicit native package index assignment required')
            if system=='corium-packages':
                return hub_native.corium_packages_meta(grant,**args)
            if system=='corium-mods':
                return hub_native.corium_local_dir_packages(grant,'mod',**args)
            if system=='corium-dapps':
                return hub_native.corium_local_dir_packages(grant,'dapp',**args)
            if system=='corium-app-templates':
                return hub_native.corium_templates(grant,**args)
            if system=='corium-agents':
                return hub_native.corium_agents(grant,**args)
            if system=='corium-strata':
                return hub_native.corium_strata_inventory(grant,**args)
            if system=='shadow6-packages':
                return hub_native.shadow6_local_packages(grant,**args)
            if system=='shadow6-repo':
                return hub_native.shadow6_repo_index(grant,**args)
            if system=='dcpm':
                if grant is not True:
                    raise PermissionError('explicit native DCPM vault assignment required')
                return hub_native.companion_objects(current['bridges']['dcpm'],'dcpm',**args)
            if system=='app-center':
                return hub_native.app_center_packages(grant,**args)
            if system=='openci-artifacts':
                return hub_native.openci_releases(grant,**args)
            if system=='ziokt-releases':
                return hub_native.ziokt_releases_manifest(grant,**args)
            raise ValueError('unknown native package system')
        if kind=='hub-social-native':
            from . import hub_native
            current=self.current();config=current.get('social_federation',{})
            if config.get('enabled') is not True:
                raise PermissionError('Social Hub disabled')
            grants=config.get('native_accounts',{}).get(principal['client'],{})
            system=route[1]
            if system in {'corium-groups','corium-wiki'}:
                gateway=strict_json(secure_read(current['gateway']))
                return hub_native.corium_social(gateway,grants.get('corium',{}),system,**args)
            if system=='corium-broadcast':
                gateway=strict_json(secure_read(current['gateway']))
                return hub_native.corium_broadcast(gateway,grants.get('corium-broadcast',[]),**args)
            if system=='ufs-nntp':
                grant=grants.get('ufs-nntp',{})
                if args['group'] not in grant.get('groups',[]):
                    raise PermissionError('explicit native news group required')
                return hub_native.delegated_ufs(grant['account'],'social-news',**args)
            if system=='mail':
                result=self.call(principal,'mail_inbox',args)
                if result['isError']:
                    raise PermissionError('assigned mailbox required')
                items=[]
                for channel,ident,raw,row in hub_native.mail_items(result['structuredContent']):
                    items.append({'id':channel+':'+ident,'title':str(raw.get('subject',''))[:512],
                                  'author':str(raw.get('sender') or raw.get('from') or '')[:320],
                                  'text':str(raw.get('body') or '')[:2048],
                                  'timestamp':row.get('timestamp',row.get('received_at'))})
                return {'items':items,'complete':False}
            chat=args['chat_id']
            if (chat not in {str(value) for value in grants.get('telegram',[])}
                    or chat not in {str(value) for value in current.get('telegram',{}).get('allowed_chat_ids',[])}):
                raise PermissionError('explicit Telegram chat assignment required')
            result=self.call(principal,'telegram_get_updates',{})
            if result['isError']:
                raise PermissionError('assigned Telegram updates unavailable')
            return hub_native.telegram_items(result['structuredContent']['updates'],chat)
        if kind=='social-catalog':
            from .social_catalog import inventory
            cfg=self.current().get('social_federation',{})
            if cfg.get('enabled') is not True:raise PermissionError('social federation disabled')
            return inventory(cfg,principal['client'],self,principal)
        if kind=='etp-forum-timeline':
            settings=self.current()['etp'][route[1]]; grant=settings.get('social_forum_accounts',{}).get(principal['client'])
            if not isinstance(grant,dict) or set(grant)!={'topic','author_id'}:raise PermissionError('explicit ETP Forum delegation required')
            native=self.etp_backend(settings); page=native.call('etp.forum.scan',{**grant,'snapshot':'','after':'','limit':8})
            if page['state']!='page':raise ValueError('native snapshot changed')
            rows=[]
            identity_network=settings.get('identity_network')
            if identity_network is not None and (not isinstance(identity_network,str) or not re.fullmatch('[A-Za-z0-9_-]{1,64}',identity_network)):
                raise ValueError('invalid ETP identity network')
            for ident in page['ids']:
                post=native.call('etp.forum.get',{'id':ident})['post']
                if post is None or post['topic_hash']!=page['topic_hash'] or post['author_id']!=page['author_id']:raise ValueError('native snapshot changed')
                text=b''.join(base64.b64decode(chunk,validate=True) for chunk in post['content_base64']).decode()
                rows.append({'id':ident,'text':text,'author':post['author_id'],'timestamp':post['timestamp'],'proof':{'signature_base64':post['signature_base64'],'network':identity_network,'topic_hash':post['topic_hash'],'parent_id':post['parent_id']}})
            return {'items':rows,'snapshot':page['snapshot'],'complete':page['complete']}
        if kind == 'etp-pool':
            settings = self.current().get('etp', {}).get(route[1], {})
            accounts = settings.get('pool_accounts', {})
            actor = accounts.get(principal['client'])
            if not isinstance(actor, str):
                raise PermissionError('explicit PoolMemory actor delegation required')
            if 'target' in args:
                target = accounts.get(args['target'])
                if not isinstance(target, str):
                    raise PermissionError('PoolMemory recipient must be an explicitly delegated MCP client')
                args = {**args, 'target': target}
            return self.etp_backend(settings).call(route[2], {**args, 'actor': actor})
        if kind=='huoban-python':
            return self.huoban_local.call(self.current().get('huoban_python',{}).get('accounts',{}),principal['client'],route[1],args)
        if kind=='huoban-rust':
            settings=self.current()['etp'][route[1]]; actor=settings.get('huoban_accounts',{}).get(principal['client'])
            if not isinstance(actor,str):raise PermissionError('explicit ETP HuoBan actor delegation required')
            return self.etp_backend(settings).call('etp.huoban.'+route[2],{'actor':actor,**args})
        if kind=='ufs-huoban':
            from .ufs_protocols import status
            entry=self.current().get('ufs_huoban_accounts',{}).get(principal['client'])
            if not isinstance(entry,dict) or set(entry)!={'config','account'}:raise PermissionError('explicit UFS account required')
            return status(entry['config'],messages=True,account=entry['account'])
        if kind=='social-feed':
            from .social_feeds import read
            config=self.current().get('social_federation',{})
            if config.get('enabled') is not True:raise PermissionError('social federation disabled')
            return read(config,principal['client'],args['source'])
        if kind=='social-hub':
            from .social_hub import SocialHub
            config=self.current().get('social_federation',{})
            if config.get('enabled') is not True:raise PermissionError('social federation disabled')
            hub=SocialHub(self.root/'social-hub.sqlite',self,principal,config)
            try:
                if route[1]=='query':return hub.query(**args)
                if route[1]=='subscribe':return hub.subscribe(**args)
                return hub.acknowledge(**args)
            finally:hub.close()
        if kind=='social-identity':
            from .social_identity import configured
            config=self.current().get('social_federation',{})
            if config.get('enabled') is not True:raise PermissionError('social federation disabled')
            links=configured(self.root,config)
            try:
                if route[1]=='apply':return links.apply(principal['client'],args['envelope'])
                if route[1]=='contacts':return {'items':[item for item in links.list(principal['client'])['items'] if item['state']=='linked']}
                if route[1]=='export':return links.export(principal['client'],args['id'])
                return links.list(principal['client'])
            finally:links.close()
        if kind=='retroshare':
            from .retroshare import RetroShare
            native=RetroShare(self.current().get('retroshare'))
            action=route[1]
            if action=='status':return native.status()
            if action=='invite':return native.invite()
            if action=='accept':return native.accept_invite(args['invite'],args['expected_peer'],args['confirm'])
            if action in {'offer','offer-status','request','collect'}:
                from .retroshare_transport import FileCarrier
                carrier=FileCarrier(native)
                if action=='offer':
                    try:data=base64.b64decode(args['data'],validate=True)
                    except (ValueError,TypeError) as exc:raise ProtocolError('INVALID_REQUEST','canonical base64 RetroShare payload required') from exc
                    return carrier.offer(data,args.get('seconds',3600))
                if action=='offer-status':return carrier.offer_status(args['sha256'])
                if action=='request':return carrier.request(args['hash'],args['sha256'],args['size'],args['peer'])
                return carrier.collect(args['sha256'])
            return native.inspect(action)
        if kind=='content-fabric':
            from .content_fabric import Fabric
            from .content_api import invoke,required_scopes
            settings=self.current()['content_fabric']
            native_etp=self.native_content_etp(settings)
            if settings.get('enabled') is not True:raise PermissionError('content applications disabled')
            if not required_scopes(route[1])<=set(principal['scopes']):raise PermissionError('content operation scopes')
            owner=settings.get('accounts',{}).get(principal['client'])
            if not owner:raise PermissionError('explicit content account mapping required')
            fabric=Fabric.from_config(settings)
            fabric.remote_peers=settings.get('peers',{})
            fabric.ipfs_gateways=settings.get('ipfs_gateways',{})
            fabric.community_config=settings.get('community',{})
            fabric.retroshare_config=settings.get('retroshare')
            fabric.native_etp=native_etp
            try:return invoke(fabric,owner,route[1],args)
            finally:fabric.close()
        if kind=='zkt-governance':
            from .gateway import Gateway
            payload=encoded(args['payload'])
            if len(payload)>65536:raise ProtocolError('INVALID_PARAMS','bounded signed governance payload required')
            gateway=Gateway(strict_json(secure_read(self.current()['gateway'])))
            try:return strict_json(gateway.native_text('zkt-governance',args['action'],payload.decode()).encode(),65536)
            finally:gateway.close()
        if kind=='chain-provenance':
            from .chain_provenance import snapshot
            return snapshot(strict_json(secure_read(self.config['gateway'])))
        if kind=='dna-duplex':
            from .dna_protocol import dna_protect_payload, dna_verify_payload
            if route[1]=='protect':
                return dna_protect_payload(args.get('payload_text'), args.get('payload_base64'), args.get('domain', 'library'), args.get('metadata'))
            return dna_verify_payload(args['gene'], args['authenticated_root'], repair=args.get('repair', False))
        if kind in {'zdns-rna','openci-evidence','protocol-evidence','protocol-publication'}:
            from .protocol_state import ProtocolState
            from .dna_protocol import openci_verify_evidence
            state=ProtocolState(self.root/'protocol',self.current().get('protocol_state'))
            if kind=='protocol-evidence':return state.evidence(principal['client'],args['commitment_hash'])
            if kind=='protocol-publication':
                result=state.publication(principal['client'],args['publication_id'])
                if result.get('native_transaction'):
                    from .protocol_publisher import Publisher
                    result.update(Publisher(state.root,self.current()).inclusion(result['native_transaction']))
                return result
            if kind=='zdns-rna':
                return state.announce(owner=principal['client'],**args) if route[1]=='announce' else state.verify(**args)
            if route[1]=='commit':
                return state.commit(principal['client'],args['pipeline'],args['task'],args['worker'],args['artifact_digest'],args['result'],publish=args.get('publish',False))
            return openci_verify_evidence(args['commitment'],args.get('expected_hash'))
        if kind=='governance-archive':
            from .dna_protocol import query_governance_archive
            return query_governance_archive(self.current().get('governance_archive'), args.get('proposal_type'), args.get('limit', 20))
        if kind=='companion-tunnel-status':
            from .dna_protocol import shadow6_companion_tunnel_status
            return shadow6_companion_tunnel_status(self.config.get('bridges'),self.current().get('shadow6_exchange'))
        if kind=='tracker-status':
            return {'schema':'ziokt.tracker-capability.v1','configured':sorted(self.config.get('trackers',{})),
                    'optional':True,'replaces_dht':False,'registration_opt_in':True,'maximum_lease_seconds':600,
                    'anonymous_real_ip_registration_allowed':False,'discovery_confers_membership':False}
        if kind=='tracker':
            from .peer_directory import load_directory
            from .tracker import TrackerClient
            from .remote import load_remote,tls_context
            material=self.config['trackers'][route[1]]
            if not isinstance(material,dict) or set(material)!={'discovery_config','tls_config'}:raise ValueError('fixed tracker and discovery configurations required')
            directory,discovery=load_directory(material['discovery_config'])
            endpoint=load_remote(material['tls_config'])
            context=tls_context(endpoint['certificate'],endpoint['private_key'],endpoint['ca'])
            client=TrackerClient(directory,secure_read(discovery['signing_key'],32),endpoint,context)
            return client.call('tracker.'+route[2],args)
        if route==('ziden','status'):
            from .ziden import ZIdenEngine
            z_db=self.current().get('ziden_db')
            z_rp=self.current().get('ziden_rp_id','localhost')
            z_net=self.current().get('ziden_network','Ziokt-TNS')
            stats=None
            if z_db and Path(z_db).exists():
                eng=ZIdenEngine(str(z_db),rp_id=z_rp,network=z_net)
                stats=eng.stats()
            return {'embedded':True,'proof_schema':'ziden.proof.v1','assertion_schema':'ziden.assertion.v1','network':z_net,'rp_id':z_rp,'stats':stats}
        if route==('app-center','status'):
            from .app_center import AppCenter, inspect_core_components
            repo_root=Path(__file__).resolve().parents[2]
            configured=self.current().get('configured_core_components')
            core=inspect_core_components(repo_root,configured)
            gw_cfg=strict_json(secure_read(self.current()['gateway'])) if self.current().get('gateway') else None
            apps=[];installed=[]
            if gw_cfg and self.current().get('app_center_db'):
                ac=AppCenter(self.current()['app_center_db'],gw_cfg['objects'],gw_cfg['network'],repo_root)
                try:
                    apps=ac.list_apps()
                    installed=ac.list_installed()
                finally:ac.close()
            from .builtin_zsa import catalog
            return {'core_body':core,'apps':apps,'installed':installed,'bundled':catalog()}
        if kind in {'naming-status','name-resolve','name-service'}:
            from .naming import SUFFIXES
            from .dns_server import load as load_dns
            networks=None
            if self.config.get('dns_config'):
                _,networks=load_dns(self.config['dns_config'])
            if kind=='naming-status':
                return {'suffix_authorities':SUFFIXES,'realms':{} if networks is None else {key:{'network_id':view.network_id,'sources':sorted(view.sources)} for key,view in networks.realms.items()},'public_dns_fallback':False,'dns_confers_authorization':False,'nns_default_publication':False,'ech_tls_termination_verified':False}
            if networks is None:raise ValueError('DNS node configuration unavailable')
            return networks.resolve(args['name'],realm=args.get('realm'),component=args.get('component'),public=kind=='name-resolve')
        if kind=='components':return {'components':sorted(self.config.get('bridges',{})),'native_providers':sorted({r[1] for r in self.dispatch.values() if r[0]=='native'}),'etp_nodes':sorted(self.config.get('etp',{})),'protocols':VERSIONS,'tools':len(self.tools),'writes_enabled':self.current().get('writes_enabled',False),'assurance':self.assurance_info,'source_features':{'openci':{'worker_receipt_schema':'openci.worker-receipt.v1', 'signature_domain':'OpenCI/worker-receipt/v1', 'result_bindings':['pipeline','task','attempt','source','task_digest','lease_digest','worker','result'], 'native_delivery':'signed-dcpm-provenance', 'hardware_attestation':False, 'native_consensus_settlement':'testnet_implementation_acceptance_pending', 'native_claim_plan':'openci.native-contribution-plan.v1', 'native_work_consensus':'testnet_implementation_acceptance_pending', 'mainnet_consensus_changed':False}}}
        if kind=='registry':
            from .registry import Registry
            from .gateway import Gateway
            gateway=Gateway(strict_json(secure_read(self.current()['gateway'])))
            registry=Registry(gateway.config.get('registry_db',self.root/'registry.db'),gateway.config['network'])
            if route[1]=='submit':return registry.submit(principal['client'],args['entry'])
            if route[1]=='list':return registry.list(args['status'],None if 'ziokt:admin' in principal['scopes'] or args['status']=='approved' else principal['client'])
            return registry.decide(principal['client'],args['registration_id'],args['digest'],args['decision'],gateway.native_text)
        if kind=='mail':
            from .mail import UnifiedMail
            from .package_storage import safe_path
            # Each principal has independent persistent mailbox and identity state.
            identity=hashlib.sha256(principal['client'].encode()).hexdigest()
            client_config=self.config.get('mail',{}).get('clients',{}).get(principal['client'],{})
            mail_config={'state':str(self.root/'mail'),'node_id':'mcp-mail'}
            if client_config.get('internet'):
                mail_config['internet']=client_config['internet']
                mail_config['internet_state']=str(self.root/'mail/internet'/identity)
            with self.lock:
                if not hasattr(self,'mail_services'):self.mail_services={}
                if identity not in self.mail_services:self.mail_services[identity]=UnifiedMail.configured(mail_config)
                unified=self.mail_services[identity]
            op=route[1]
            if op=='resolve':return unified.resolve(args['address'])
            if op in {'attachment-import','read-receipt'} and 'mail:read' not in principal.get('scopes',[]):raise ProtocolError('POLICY_DENIED','reading this assigned mailbox requires mail:read')
            if op=='attachment-import':
                channel=unified.internet_channel
                if not channel:raise ProtocolError('MAIL_UNAVAILABLE','no internet account')
                if hasattr(channel,'import_attachment'):return channel.import_attachment(args['account'],args['attachment_id'])
                if args['account']!=channel.config['account']:raise ProtocolError('POLICY_DENIED','unknown account')
                from .mail_receive import import_attachment
                return import_attachment(channel,args['attachment_id'])
            key_dir=self.root/'mail/identities';key_dir.mkdir(mode=0o700,exist_ok=True)
            key_path=safe_path(key_dir,identity+'.key')
            with self.lock:
                if not key_path.exists():
                    from .cli import write_binary_exclusive
                    write_binary_exclusive(key_path,secrets.token_bytes(32))
                key=secure_read(key_path,32)
            from .security import sign as mail_sign
            public=mail_sign({},key,'Ziokt/mail-identity/v1')['public_key']
            if op in {'read-receipt','receipt-policy'}:
                channel=unified.internet_channel
                if not channel:raise ProtocolError('MAIL_UNAVAILABLE','no internet account')
                account=channel.accounts.get(args['account']) if hasattr(channel,'accounts') else channel if channel.config['account']==args['account'] else None
                if account is None:raise ProtocolError('POLICY_DENIED','account is not assigned')
                from .mail_receipts import preference,respond
                return preference(account,args.get('policy')) if op=='receipt-policy' else respond(account,public,public+'@node.ziokt',args['inbox_id'],args['decision'])
            if op=='identity':return {'public_key':public,'address':public+'@node.ziokt','internet_configured':bool(unified.internet_channel),'internet_bindings':unified.internet_channel.status() if unified.internet_channel else None}
            if op.startswith('internet-'):
                if not unified.internet_channel:raise ProtocolError('MAIL_UNAVAILABLE','no internet account assigned to this client')
                if op=='internet-status':return unified.internet_channel.status()
                return (unified.internet_channel.flush if op=='internet-flush' else unified.internet_channel.poll)(args.get('limit',10))
            if op=='send':
                return unified.send(
                    sender_private_key=key,
                    from_address=public+'@node.ziokt',
                    to_address=args['to'],
                    subject=args['subject'],
                    body=args['body'],
                    attachments=args.get('attachments'),internet_from=args.get('internet_from'),internet_account=args.get('internet_account'),in_reply_to=args.get('in_reply_to'),references=args.get('references'),request_read_receipt=args.get('request_read_receipt',False)
                )
            if op=='inbox':
                if args['recipient'] not in client_config.get('recipients',[public]):raise ProtocolError('POLICY_DENIED','mailbox is not assigned to this client')
                return unified.inbox(args['recipient'],channel=args.get('channel'))
            if op=='forward':return unified.relay.forward(args['envelope'])
            if op=='retry':return unified.retry_failed(limit=args.get('limit',10))
            if op=='receipt':return unified.delivery_receipt(args['message_id'])
        if kind=='p2p':
            from .p2p_explorer import P2PExplorer
            p2p_cfg=self.config.get('p2p_explorer',{'public':True,'sources':[]})
            p2p=P2PExplorer(p2p_cfg)
            qs='&'.join(f"{k}={1 if args.get(k) else 0}" for k in ('addresses','identities','cbb','content'))
            return p2p.query(f"/api/p2p/topology?{qs}")
        if kind=='pkg':
            from .package_lifecycle import PackageManager, resolve_dependencies
            pkg_root=self.root/'packages'
            mgr=PackageManager(pkg_root,allowlist=self.config.get('package_allowlist'))
            op=route[1]
            if op=='resolve':
                pairs=[(p[0],p[1]) for p in args['packages']]
                return {'resolved':resolve_dependencies(pairs,self.config.get('package_registry',{}))}
            if op=='install':
                files={k:(v.encode() if isinstance(v,str) else v) for k,v in args['files'].items()}
                return mgr.install(args['manifest'],files,publisher=args.get('publisher'))
            if op=='upgrade':
                files={k:(v.encode() if isinstance(v,str) else v) for k,v in args['files'].items()}
                return mgr.upgrade(args['manifest'],files,publisher=args.get('publisher'))
            if op=='rollback':
                return mgr.rollback(args['name'])
            if op=='uninstall':
                return mgr.uninstall(args['name'])
            if op=='repair':
                clean={k:(v.encode() if isinstance(v,str) else v) for k,v in args.get('source_files',{}).items()} if args.get('source_files') else None
                return mgr.auto_repair(args['name'],clean_source_files=clean)
        if route==('site','query'):
            from .site_hub import account_inventory
            return account_inventory(self, principal, **args)
        if kind=='site':
            from .site_publishing import SitePublisher
            site_root=self.root/'sites'
            publisher=SitePublisher(site_root)
            op=route[1]
            owner=principal.get('client','operator')
            if op=='upload':
                files={k:(v.encode() if isinstance(v,str) else v) for k,v in args['files'].items()}
                return publisher.upload(files,owner=owner,title=args.get('title','Static Site'),version=args.get('version','1.0.0'))
            if op=='preview':
                return publisher.create_preview(args['manifest_digest'],owner=owner)
            if op=='publish':
                return publisher.publish(args['domain'],args['manifest_digest'],owner=owner,version=args.get('version'))
            if op=='rollback':
                return publisher.rollback(args['domain'],owner=owner,target_version=args.get('target_version'))
            if op=='history':
                return {'history':publisher.history(args['domain'])}
            if op=='status':
                return publisher.status(args['domain'])
        if kind=='admin':
            with database(self.db) as db:
                if route[1]=='audit':
                    rows=db.execute('SELECT at,client,tool,digest,outcome FROM audit ORDER BY id DESC LIMIT ?',(args['limit'],)).fetchall()
                    return {'audit':[dict(zip(('at','client','tool','request_digest','outcome'),row)) for row in rows]}
                if route[1]=='revoke':
                    db.execute('INSERT OR REPLACE INTO revoked_clients VALUES (?,?)',(args['client_id'],int(time.time())))
                    db.execute('DELETE FROM tokens WHERE client=?',(args['client_id'],))
                    db.execute('DELETE FROM codes WHERE client=?',(args['client_id'],))
                else:db.execute('DELETE FROM revoked_clients WHERE client=?',(args['client_id'],))
            return {'client':args['client_id'],'state':'revoked' if route[1]=='revoke' else 'restored'}
        if kind in {'native','native-health','plan','workflow-status','workflow-apply'}:
            from .config import load
            from .client import NativeClient
            from .workflow import WorkflowJournal as Journal
            federation=load(self.config['federation']);providers={p['provider_id']:p for p in federation['providers']}
            if kind=='native':return NativeClient(federation['federation_id'],providers[route[1]]).call(route[2],args['params'])
            if kind=='native-health':return NativeClient(federation['federation_id'],providers[route[1]]).health()
            # Caller ownership is encoded in the workflow ID; no cross-client plan access.
            prefix=hashlib.sha256(principal['client'].encode()).hexdigest()[:12]+'-'
            with Journal(self.root/'workflows.db') as journal:
                if kind=='plan':
                    workflow=prefix+args['operation_id'][:48]
                    manifest={'schema':'ziokt.workflow.v1','workflow_id':workflow,'steps':[{'step_id':'apply','provider_id':route[1],'action':route[2],'resource':args['resource'],'arguments':args['arguments'],'expected_revision':args['expected_revision'],'depends_on':[]}]}
                    return journal.plan(manifest,federation)
                if not args['workflow_id'].startswith(prefix):raise ValueError('workflow belongs to another client')
                if kind=='workflow-status':return journal.status(args['workflow_id'])
                row=journal.db.execute('SELECT manifest FROM workflows WHERE id=?',(args['workflow_id'],)).fetchone()
                if not row:raise ValueError('unknown workflow')
                manifest=json.loads(row[0])['manifest']
                for step in manifest['steps']:
                    project=providers[step['provider_id']]['native_project']
                    if project+':'+step['action']+':plan' not in principal['scopes']:raise ValueError('native write scope revoked')
                return journal.apply(args['workflow_id'],federation,args['plan_digest'],confirmed=args['confirm'],guard=lambda: self.guard(principal))
        if kind in {'corium-protocol','corium-cbb'}:
            from .config import load
            from .mcp_corium import CoriumProtocol
            federation=load(self.config['federation'])
            provider=next(p for p in federation['providers'] if p['provider_id']==route[1])
            if not federation['enabled']:raise ValueError('federation disabled')
            protocol=CoriumProtocol(provider)
            if kind=='corium-cbb':
                protocol.native_text('cbb-post',args['message'])
                from .cbb_policy import cbb_retention
                hours,seconds=cbb_retention(protocol.root/'etc/corix/networks'/protocol.network)
                return {'published':True,'native_identity':protocol.identity,'retention_hours':hours,'expires_after_seconds':seconds,'consensus_confirmed':False}
            payload=args.get('payload','')
            if isinstance(payload,dict):payload=json.dumps(payload)
            result=protocol.call(route[2],json.dumps({'cursor':args['cursor']} if 'cursor' in args else {}) if route[2]=='CBB_SYNC_REQUEST' else payload)
            if route[2]=='CBB_SYNC_REQUEST':
                page=result['data'];result.update(data=page['items'],next_cursor=page['next_cursor'],complete=page['complete'],retention_hours=page['retention_hours'])
            if name.endswith('corium_cbb_games'):result['data']=[row for row in result['data'] if row.get('message','').startswith('GAME:TICTACTOE|')]
            if route[2]=='CBB_SYNC_REQUEST':
                from .social_catalog import cbb_items
                result['items']=cbb_items(result['data'],protocol.network)
            return result
        if kind in {'corium-cbb-sync','corium-cbb-game','corium-cbb-game-state'}:
            from .config import load
            from .mcp_corium import CoriumProtocol
            federation=load(self.config['federation'])
            if not federation['enabled']:raise ValueError('federation disabled')
            protocol=CoriumProtocol(next(p for p in federation['providers'] if p['provider_id']==route[1]))
            if kind=='corium-cbb-sync':protocol.native_text('cbb-sync');return {'synchronized':True}
            if kind=='corium-cbb-game-state':
                text=protocol.native_text('cbb-state',args['game_id'])
                values=text.strip().split('|')
                if len(values)!=5:raise ValueError('invalid native game state')
                return dict(zip(('player_x','player_o','board','turn','state'),values))
            action=route[2]
            values=[args.get('game_id','')]
            if action=='move':values.append(str(args['position']))
            if action=='new':values=['--invite',args['invite']] if args['invite'] else []
            text=protocol.native_text('cbb-game',action,*values)
            return {'action':action,'native_result':text,'consensus_confirmed':False}
        if kind=='privacy-status':
            return {'transport_encryption':True,'fresh_receiver_keys':True,'sealed_receipts':True,
                    'authenticated_receiver_can_identify_caller':True,'ledger_ownership_transitions_observable':True,
                    'shielded_ownership_supported':False,'shielded_testnet_implementation':True,'shielded_proof_version':'zkn-rct-experimental-v1','independently_audited':False,
                    'review_request_consensus_implemented':True,'universal_decryption_key':False,'review_approval_decrypts_data':False,'holder_disclosure_consent_required':True,
                    'anonymous_against_global_observer':False,
                    'required_for_shielded_ownership':['independent cryptographic audit of experimental ring protocol','versioned whole-network consensus rollout','production wallet recovery and operational audit','production migration and consensus acceptance tests']}
        if kind=='native-admission':
            from .package_handoff import approve_native_admission
            return approve_native_admission(self.current().get('native_package_handoff'),args['receipt_digest'],args['selector'])
        if kind=='native-signers':
            from .package_handoff import update_native_signer
            settings=self.current().get('native_package_handoff')
            if route[1]=='list':return update_native_signer(settings)
            return update_native_signer(settings,args['signer'],args.get('public_key'),args['decision'])
        if kind=='native-package-stage':
            from .companion_bridge import CompanionBridge
            from .package_handoff import stage_bridge_package
            bridge=CompanionBridge(self.config['bridges'][route[1]])
            try:return stage_bridge_package(self.current().get('native_package_handoff'),bridge,args['digest'],args['authority'])
            finally:bridge.close()
        if kind=='bridge':
            from .companion_bridge import CompanionBridge
            bridge=CompanionBridge(self.config.get('exchanges',{}).get(route[1],self.config['bridges'][route[1]]) if route[2] in {'component.send','component.receive'} else self.config['bridges'][route[1]])
            try:return bridge.call(route[2],args['params'])
            finally:bridge.close()
        if kind=='gateway':
            method=route[1]
            if method=='status':
                from .assurance import public_hold, snapshot as assurance_snapshot
                gateway_config = (self.live_gateway.config if self.live_gateway is not None
                                  else strict_json(secure_read(self.config['gateway'])))
                return {'network':gateway_config['network'],'authenticated_writes':self.current().get('writes_enabled') is True,
                        'consensus':assurance_snapshot(public_hold(gateway_config))['consensus']}
            from .gateway import Gateway
            gateway=Gateway(strict_json(secure_read(self.current()['gateway'])))
            try:
                if method=='forum_publish':return {'id':gateway.submit(args['payload'],'mcp:'+principal['client'])}
                if method in {'forum_list','forum_public_list'}:
                    with database(gateway.config['forum_db']) as db:
                        sql='SELECT id,title,author,timestamp,content_hash FROM topics'+(' WHERE associated_group_id IS NULL' if method=='forum_public_list' else '')+' ORDER BY timestamp DESC LIMIT ?'
                        rows=db.execute(sql,(args['limit'],)).fetchall()
                    return {'topics':[dict(zip(('id','title','author','timestamp','content_hash'),r)) for r in rows]}
                if method=='manifest':return gateway.store.manifest(args['root'])
                if method=='file_publish':
                    import io
                    data=base64.b64decode(args['data_base64'],validate=True)
                    if len(data)>32768:raise ValueError('use local publish-file CLI for larger payloads')
                    return {'root':gateway.store.publish(io.BytesIO(data),args['name'])}
            finally:gateway.close()
        if kind in {'etp-darknews','etp-darknews-timeline'}:
            settings=self.current()['etp'][route[1]]
            grant=settings.get('darknews_accounts',{}).get(principal['client'])
            if not isinstance(grant,dict) or set(grant)!={'group','write'} or not isinstance(grant['group'],str) or type(grant['write']) is not bool:raise PermissionError('explicit DarkNews delegation required')
            native=self.etp_backend(settings)
            if kind=='etp-darknews-timeline':
                from .etp_darknews import timeline
                return timeline(native,grant['group'],args.get('limit',64),args.get('after',''))
            action=route[2]; p=args['params']
            if action in {'publish','replicate'} and not grant['write']:raise PermissionError('DarkNews write grant required')
            if action in {'list','publish'} and p.get('group')!=grant['group']:raise PermissionError('DarkNews group mismatch')
            # Replication is an operator-only native operation: group delegation cannot export arbitrary IDs.
            if action=='replicate':raise PermissionError('replicate via local native gateway only')
            return native.call('etp.darknews.'+action,p)
        if kind=='etp':
            settings=self.current()['etp'][route[1]]
            return self.etp_backend(settings).call(route[2],args['params'])
        if kind=='ufs-protocols':
            from .ufs_protocols import status
            return status(self.current()['ufs_protocols_config'])
        if kind=='telegram':
            from .telegram import TelegramBot
            bot=TelegramBot(self.current()['telegram'])
            if route[1]=='status':return bot.status()
            if route[1]=='updates':
                if self.current().get('telegram',{}).get('worker_enabled') is True:
                    with database(self.db) as db:
                        offset=args.get('offset',0)
                        now_ms=time.time_ns()//1_000_000
                        rows=db.execute('''SELECT update_id,payload,status,received_at_ms,finished_at_ms,reply_duration_ms,processing_duration_ms
                          FROM telegram_inbox WHERE update_id>=? ORDER BY update_id LIMIT 100''',(offset,)).fetchall()
                        db.executemany('UPDATE telegram_inbox SET last_accessed_at_ms=? WHERE update_id=?',((now_ms,row[0]) for row in rows))
                    return {'updates':[json.loads(row[1]) for row in rows],'count':len(rows),'source':'durable worker inbox',
                            'reply_metrics':[{'update_id':row[0],'status':row[2],'received_at_ms':row[3],
                              'finished_at_ms':row[4],'reply_duration_ms':row[5],
                              'processing_duration_ms':row[6]} for row in rows]}
                return bot.updates(args.get('offset'))
            if route[1]=='send':return bot.send(args['chat_id'],args['text'])
            if route[1]=='get-chat':return bot.chat(args['chat_id'])
            if route[1]=='get-member':return bot.member(args['chat_id'],args['user_id'])
            if route[1]=='edit':return bot.call('editMessageText',{'chat_id':bot.chat_id(args['chat_id']),'message_id':args['message_id'],'text':args['text']})
            if route[1]=='delete':return bot.call('deleteMessage',{'chat_id':bot.chat_id(args['chat_id']),'message_id':args['message_id']})
            if route[1] in {'forward','copy'}:
                values={'chat_id':bot.chat_id(args['chat_id']),'from_chat_id':bot.chat_id(args['from_chat_id']),'message_id':args['message_id']}
                return bot.call('forwardMessage' if route[1]=='forward' else 'copyMessage',values)
            if route[1] in {'photo','document'}:
                values={'chat_id':bot.chat_id(args['chat_id']), 'photo' if route[1]=='photo' else 'document':args['file_id']}
                if args.get('caption'):values['caption']=args['caption']
                return bot.call('sendPhoto' if route[1]=='photo' else 'sendDocument',values)
            if route[1]=='location':return bot.call('sendLocation',{**{key:args[key] for key in ('latitude','longitude')},'chat_id':bot.chat_id(args['chat_id'])})
            if route[1]=='poll':
                values={key:args[key] for key in ('question','options')};values.update({'chat_id':bot.chat_id(args['chat_id']),'is_anonymous':args.get('is_anonymous',True)})
                return bot.call('sendPoll',values)
            if route[1]=='callback':return bot.call('answerCallbackQuery',{key:args[key] for key in ('callback_query_id','text') if key in args})
            if route[1] in {'pin','unpin'}:
                values={'chat_id':bot.chat_id(args['chat_id'])}
                if route[1]=='pin':values['message_id']=args['message_id']
                return bot.call('pinChatMessage' if route[1]=='pin' else 'unpinChatMessage',values)
            if route[1] in {'title','description'}:
                values={'chat_id':bot.chat_id(args['chat_id']),'title' if route[1]=='title' else 'description':args[route[1]]}
                return bot.call('setChatTitle' if route[1]=='title' else 'setChatDescription',values)
        if kind=='shadow6-control':
            tool_name=route[1]
            adapter=getattr(self,'shadow6_control',None)
            if adapter is None:raise McpError(-32603,'shadow6-control adapter not configured')
            result=adapter.call_tool(tool_name,args)
            if result.get('isError'):
                content=result.get('content',[{}])
                msg=content[0].get('text','operation rejected') if content else 'operation rejected'
                raise McpError(-32603,msg)
            if 'structuredContent' in result:return result['structuredContent']
            if 'content' in result and result['content']:
                try:return json.loads(result['content'][0].get('text','{}'))
                except Exception:return {'text':result['content'][0].get('text','')}
            return {}
        raise ValueError('unsupported component')

    def guard(self,principal):
        if time.time()>=principal.get('expires',2**63):raise ValueError('access token expired')
        current=strict_json(secure_read(self.config['config_path'])) if self.config.get('config_path') else self.config
        if not current.get('writes_enabled') or not self.client(principal['client']):raise ValueError('grant revoked')
        if not principal['scopes']<=set(self.client(principal['client'])['scopes']):raise ValueError('scopes revoked')

    def rpc(self,request,principal,headers=None):
        result=self._rpc(request,principal,headers)
        version=headers.get('MCP-Protocol-Version') if headers is not None else request.get('params',{}).get('_meta',{}).get('io.modelcontextprotocol/protocolVersion',LATEST)
        if isinstance(result,dict) and version==LATEST:result.setdefault('resultType','complete')
        return result

    def _rpc(self,request,principal,headers=None):
        if not isinstance(request,dict) or request.get('jsonrpc')!='2.0' or set(request)-{'jsonrpc','id','method','params'}:raise McpError(-32600,'invalid JSON-RPC request')
        if 'id' in request and (type(request['id']) not in (str,int) or isinstance(request['id'],str) and len(request['id'])>256):raise McpError(-32600,'invalid request id')
        method=request.get('method');params=request.get('params',{})
        if not isinstance(method,str) or not isinstance(params,dict):raise McpError(-32600,'invalid method/params')
        meta=params.get('_meta',{})
        if not isinstance(meta,dict):raise McpError(-32602,'invalid metadata')
        version=(headers.get('MCP-Protocol-Version') or (params.get('protocolVersion','2025-03-26') if method=='initialize' else '2025-03-26')) if headers is not None else meta.get('io.modelcontextprotocol/protocolVersion',params.get('protocolVersion',LATEST))
        if version not in VERSIONS:raise McpError(-32022,'Unsupported protocol version',data={'supported':list(VERSIONS),'requested':version})
        if headers is not None and version==LATEST:
            expected={'MCP-Protocol-Version':meta.get('io.modelcontextprotocol/protocolVersion'),'Mcp-Method':method}
            if method in {'tools/call','resources/read','prompts/get'}:expected['Mcp-Name']=params.get('name',params.get('uri'))
            for field,value in expected.items():
                actual=headers.get(field)
                if isinstance(actual,str) and actual.startswith('=?base64?') and actual.endswith('?='):
                    try:actual=base64.b64decode(actual[9:-2],validate=True).decode()
                    except Exception:raise McpError(-32020,'Malformed mirrored header')
                if actual is None or actual!=value:raise McpError(-32020,'Header mismatch')
            if not isinstance(meta.get('io.modelcontextprotocol/clientCapabilities'),dict):raise McpError(-32602,'clientCapabilities metadata required')
        if principal.get('expires',2**63)<=time.time():raise McpError(-32001,'token expired',401)
        if method=='initialize':
            if version==LATEST:raise McpError(-32601,'initialize is retired in 2026-07-28',404)
            return {'protocolVersion':version,'capabilities':{'tools':{},'resources':{}},'serverInfo':{'name':'ziokt-native','version':'2.0.0'}}
        if method=='notifications/initialized' and version!=LATEST:return None
        if method=='server/discover':
            from .build_info import registry_digest
            return {'supportedVersions':list(VERSIONS),'capabilities':{'tools':{},'resources':{}},'instructions':'Scoped native tools. Writes deduplicate automatically; review native plan digests before apply. Administrator-approved tools retain native identity and consensus checks.',
                    'serverInfo':{'name':'ziokt-native','version':'2.0.0','assurance':self.assurance_info},'tool_count':len(self.tools),'registry_sha256':registry_digest(self.tools.values())}
        if method=='ping':return {}
        if method=='tools/list':
            if principal.get('public'):
                tools=[{k:v for k,v in tool.items() if k!='scope'} for tool in self.tools.values()]
            else:
                client=self.client(principal['client'])
                if not client:raise McpError(-32001,'client revoked',401)
                tools=[{k:v for k,v in tool.items() if k!='scope'} for tool in self.tools.values() if self.permitted({'scopes':set(client['scopes'])},tool)]
            return {'tools':tools}
        if method=='tools/call':
            try:
                args=params.get('arguments',{})
                key=meta.get('ziokt/idempotencyKey')
                if not key and isinstance(args,dict):key=args.get('idempotency_key')
                if not key:
                    key=hashlib.sha256(encoded({'client':principal['client'],'token':principal.get('token_id','stdio'),'request':request.get('id'),'tool':params.get('name'),'arguments':args})).hexdigest()
                result=self.call(principal,params.get('name'),args,key)
            except ValueError:result={'resultType':'complete','content':[{'type':'text','text':'Invalid tool arguments or idempotency key'}],'isError':True}
            if version!=LATEST:result.pop('resultType',None)
            return result
        if method=='resources/list':
            return {'resources':[{'uri':'ziokt://components','name':'Configured native components','mimeType':'application/json'},{'uri':'ziokt://tools','name':'Scoped function catalog','mimeType':'application/json'}]}
        if method=='resources/read':
            if params.get('uri')=='ziokt://tools':
                if 'ziokt:read' not in principal['scopes']:raise McpError(-32602,'resource unavailable')
                tools=[{k:v for k,v in tool.items() if k!='scope'} for tool in self.tools.values() if self.permitted({'scopes':set(self.client(principal['client'])['scopes'])},tool)]
                return {'contents':[{'uri':'ziokt://tools','mimeType':'application/json','text':encoded({'tools':tools}).decode()}]}
            if params.get('uri')!='ziokt://components' or 'ziokt:read' not in principal['scopes']:raise McpError(-32602,'resource unavailable')
            return {'contents':[{'uri':'ziokt://components','mimeType':'application/json','text':encoded(self.execute(principal,'ziokt_components',{})).decode()}]}
        raise McpError(-32601,'method not found',404)


def http_handler(service):
    from http.server import BaseHTTPRequestHandler
    import html
    class Handler(BaseHTTPRequestHandler):
        server_version = 'ziokt'
        sys_version = ''
        def version_string(self): return 'ziokt'
        protocol_version='HTTP/1.1'
        def setup(self):super().setup();self.connection.settimeout(15)
        def log_message(self,*args):pass
        def reply(self,status,value,extra=None,mime='application/json'):
            raw=value if isinstance(value,bytes) else encoded(value)
            self.send_response(status)
            if self.headers.get('Origin') in service.config.get('origins',[]):
                self.send_header('Access-Control-Allow-Origin',self.headers['Origin']);self.send_header('Vary','Origin')
                self.send_header('Access-Control-Expose-Headers','WWW-Authenticate')
            self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(raw)))
            self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer')
            for key,val in (extra or {}).items():self.send_header(key,val)
            self.end_headers();self.wfile.write(raw)
        def error(self,error,request_id=None):
            body={'jsonrpc':'2.0','id':request_id,'error':{'code':error.code,'message':error.message}}
            if error.data is not None:body['error']['data']=error.data
            extra={}
            if error.status in (401,403):
                challenge='Bearer resource_metadata="'+service.config['issuer']+'/.well-known/oauth-protected-resource", scope="'+(error.data or {}).get('scope','ziokt:read')+'"'
                if error.status==403:challenge+=', error="insufficient_scope"'
                extra['WWW-Authenticate']=challenge
            self.reply(error.status,body,extra)
        def validate_origin(self):
            origin=self.headers.get('Origin')
            if origin is not None and origin not in service.config.get('origins',[]):raise McpError(-32001,'origin rejected',403)
            host=self.headers.get('Host','')
            bind_host=self.server.server_address[0];bind_host='['+bind_host+']' if ':' in bind_host else bind_host
            allowed=service.config.get('hosts',[urlsplit(service.config['issuer']).netloc,bind_host+':'+str(self.server.server_port)])
            if host not in allowed:raise McpError(-32001,'host rejected',403)
        def body(self):
            lengths=self.headers.get_all('Content-Length',[])
            if len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=RPC_BYTES or self.headers.get('Transfer-Encoding'):
                self.close_connection=True;raise McpError(-32600,'invalid framing',413)
            data=self.rfile.read(int(lengths[0]))
            if len(data)!=int(lengths[0]):raise McpError(-32600,'truncated body')
            return data
        def do_GET(self):
            try:
                self.validate_origin();path=urlsplit(self.path).path;issuer=service.config['issuer']
                if path in {'/.well-known/oauth-protected-resource','/.well-known/oauth-protected-resource/mcp'}:
                    browser=service.client('ziokt-browser')
                    browser_scopes=sorted(set(browser.get('scopes',[]))&set(service.scopes)) if browser else []
                    return self.reply(200,{'resource':issuer+'/mcp','authorization_servers':[issuer],'scopes_supported':service.scopes,'browser_scopes_supported':browser_scopes,'bearer_methods_supported':['header']})
                if path=='/.well-known/oauth-authorization-server':return self.reply(200,{'issuer':issuer,'authorization_endpoint':issuer+'/oauth/authorize','token_endpoint':issuer+'/oauth/token','revocation_endpoint':issuer+'/oauth/revoke','response_types_supported':['code'],'grant_types_supported':['authorization_code','refresh_token'],'token_endpoint_auth_methods_supported':['none'],'code_challenge_methods_supported':['S256'],'scopes_supported':service.scopes,'authorization_response_iss_parameter_supported':True,'client_id_metadata_document_supported':service.config.get('cimd_enabled',False)})
                if path=='/oauth/authorize':
                    q=parse_qs(urlsplit(self.path).query,strict_parsing=True)
                    if any(len(v)!=1 for v in q.values()):raise ValueError('duplicate OAuth field')
                    params={k:v[0] for k,v in q.items()};self.check_authorization(params)
                    # Explicit operator consent grants only the registered client's scopes.
                    auth_fields={'client_id','redirect_uri','response_type','code_challenge','code_challenge_method','scope','state','resource'}
                    fields=''.join('<input type="hidden" name="'+html.escape(k,quote=True)+'" value="'+html.escape(v,quote=True)+'">' for k,v in params.items() if k in auth_fields)
                    page='<html lang="en"><meta name="referrer" content="same-origin"><meta name="viewport" content="width=device-width"><title>Ziokt authorization</title><h1>Authorize '+html.escape(params['client_id'])+'</h1><p>Requested scopes: '+html.escape(params['scope'])+'</p><form method="post" action="/oauth/authorize">'+fields+'<label>Node administrator token <input type="password" name="admin_token" required autocomplete="off"></label><button type="submit">Approve scopes</button></form></html>'
                    # Chromium applies form-action to the 303 callback as well as the POST.
                    callback=quote(params['redirect_uri'].split('?',1)[0],safe=':/.-_~%[]')
                    return self.reply(200,page.encode(),{'Content-Security-Policy':"default-src 'none'; form-action 'self' "+callback+"; frame-ancestors 'none'; base-uri 'none'"},'text/html; charset=utf-8')
                if path=='/mcp':return self.reply(405,{'error':'POST required'},{'Allow':'POST'})
                return self.reply(404,{'error':'not found'})
            except McpError as exc:
                log.warning('MCP HTTP GET rejected path=%s code=%s',path if 'path' in locals() else 'unparsed',exc.code)
                self.error(exc)
            except (ValueError,KeyError) as exc:
                log.warning('MCP HTTP GET invalid_request path=%s error_type=%s query_field_count=%d',path if 'path' in locals() else 'unparsed',type(exc).__name__,len(parse_qs(urlsplit(self.path).query)))
                self.reply(400,{'error':'invalid_request'})
        def check_authorization(self,params):
            required={'client_id','redirect_uri','response_type','code_challenge','code_challenge_method','scope','state','resource'}
            # OAuth clients may send extension parameters; ignore unknown fields per RFC 6749.
            if not required<=set(params):raise ValueError('required authorization parameter missing')
            if 'id_token_hint' in params and len(params['id_token_hint'])>16384:raise ValueError('id_token_hint exceeds limit')
            if params['response_type']!='code' or params['code_challenge_method']!='S256' or not re.fullmatch('[A-Za-z0-9_-]{43}',params['code_challenge']):raise ValueError('PKCE S256 required')
            client=service.client(params['client_id'])
            if not client or params['redirect_uri'] not in client['redirect_uris'] or not params['state'] or len(params['state'])>512:raise ValueError('unregistered client')
            if params['resource']!=service.config['issuer']+'/mcp':raise ValueError('wrong resource audience')
            scopes=set(params['scope'].split())
            if not scopes or not scopes<=set(client['scopes']):raise ValueError('scope not granted')
            return scopes
        def do_POST(self):
            request_id=None
            path='unparsed';phase='request'
            try:
                self.validate_origin();path=urlsplit(self.path).path;raw=self.body()
                if path.startswith('/oauth/'):
                    phase='oauth_form'
                    if self.headers.get_content_type()!='application/x-www-form-urlencoded':raise ValueError('form encoding required')
                    form=parse_qs(raw.decode(),strict_parsing=True)
                    if any(len(v)!=1 for v in form.values()):raise ValueError('duplicate OAuth field')
                    params={k:v[0] for k,v in form.items()}
                    if path=='/oauth/authorize':
                        phase='oauth_authorize'
                        token=params.pop('admin_token','');scopes=self.check_authorization(params)
                        if not hmac.compare_digest(token,read_token(service.config['admin_token'])):raise McpError(-32001,'administrator authentication required',403)
                        code=secrets.token_urlsafe(48)
                        with database(service.db) as db:
                            db.execute('DELETE FROM codes WHERE expires<?',(int(time.time()),))
                            db.execute('INSERT INTO codes VALUES (?,?,?,?,?,?)',(hashlib.sha256(code.encode()).hexdigest(),params['client_id'],params['redirect_uri'],params['code_challenge'],json.dumps(sorted(scopes)),int(time.time())+120))
                        location=params['redirect_uri']+('&' if '?' in params['redirect_uri'] else '?')+urlencode({'code':code,'state':params['state'],'iss':service.config['issuer']})
                        return self.reply(303,b'',{'Location':location})
                    if path=='/oauth/token':
                        phase='oauth_token'
                        if params.get('resource')!=service.config['issuer']+'/mcp':return self.reply(400,{'error':'invalid_target'})
                        client_id=params.get('client_id');client=service.client(client_id)
                        if not client:return self.reply(400,{'error':'invalid_client'})
                        with service.lock, database(service.db) as db:
                            if params.get('grant_type')=='authorization_code':
                                verifier=params.get('code_verifier','')
                                if not re.fullmatch('[A-Za-z0-9._~-]{43,128}',verifier):raise ValueError('invalid verifier')
                                digest=hashlib.sha256(params.get('code','').encode()).hexdigest()
                                row=db.execute('SELECT client,redirect,challenge,scopes,expires FROM codes WHERE hash=?',(digest,)).fetchone()
                                challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
                                if not row or row[0]!=client_id or row[1]!=params.get('redirect_uri') or not hmac.compare_digest(row[2],challenge) or row[4]<=time.time():return self.reply(400,{'error':'invalid_grant'})
                                scopes=set(json.loads(row[3]));db.execute('DELETE FROM codes WHERE hash=?',(digest,))
                            elif params.get('grant_type')=='refresh_token':
                                digest=service.token_digest(params.get('refresh_token',''))
                                row=db.execute('SELECT client,scopes,expires FROM tokens WHERE hash=? AND refresh=1',(digest,)).fetchone()
                                if not row or row[0]!=client_id or row[2]<=time.time():return self.reply(400,{'error':'invalid_grant'})
                                scopes=set(json.loads(row[1]));db.execute('DELETE FROM tokens WHERE hash=?',(digest,))
                                if 'scope' in params:
                                    if not set(params['scope'].split())<=scopes:raise ValueError('cannot expand scopes')
                                    scopes=set(params['scope'].split())
                            else:return self.reply(400,{'error':'unsupported_grant_type'})
                        return self.reply(200,service.issue(client_id,scopes&set(client['scopes'])))
                    if path=='/oauth/revoke':
                        phase='oauth_revoke'
                        principal=service.auth(self.headers.get('Authorization'))
                        with database(service.db) as db:db.execute('DELETE FROM tokens WHERE hash=? AND client=?',(service.token_digest(params.get('token','')),principal['client']))
                        return self.reply(200,b'')
                    return self.reply(404,{'error':'not found'})
                if path!='/mcp':return self.reply(404,{'error':'not found'})
                phase='mcp_rpc'
                if self.headers.get_content_type()!='application/json':raise McpError(-32600,'JSON required',415)
                accept=self.headers.get('Accept','')
                if accept and not all(t in accept for t in ('application/json','text/event-stream')):raise McpError(-32600,'Accept must list JSON and SSE',406)
                request=json.loads(raw,object_pairs_hook=unique);request_id=request.get('id') if isinstance(request,dict) else None
                # ChatGPT deliberately bootstraps MCP without credentials, then applies
                # per-tool OAuth schemes from tools/list before authenticating tool calls.
                unauthenticated_bootstrap=isinstance(request,dict) and request.get('method') in {'initialize','tools/list','server/discover','notifications/initialized','ping'}
                principal=({'client':'__public_bootstrap__','scopes':set(),'expires':2**63,'public':True} if unauthenticated_bootstrap and not self.headers.get('Authorization') else service.auth(self.headers.get('Authorization')))
                result=service.rpc(request,principal,self.headers)
                if 'id' not in request:return self.reply(202,b'')
                return self.reply(200,{'jsonrpc':'2.0','id':request_id,'result':result})
            except McpError as exc:
                log.warning('MCP HTTP POST rejected path=%s phase=%s code=%s',path,phase,exc.code)
                self.error(exc,request_id)
            except (ValueError,KeyError,UnicodeError) as exc:
                log.warning('MCP HTTP POST invalid_request path=%s phase=%s error_type=%s',path,phase,type(exc).__name__)
                self.reply(400,{'error':'invalid_request'})
            except Exception as exc:
                log.error('MCP HTTP POST unavailable path=%s phase=%s error_type=%s',path,phase,type(exc).__name__)
                self.reply(503,{'error':'component_unavailable'})
        def do_OPTIONS(self):
            try:
                self.validate_origin()
                self.reply(204,b'',{'Access-Control-Allow-Methods':'POST, GET, OPTIONS','Access-Control-Allow-Headers':'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name','Access-Control-Max-Age':'600'})
            except McpError as exc:self.error(exc)
        def do_DELETE(self):self.reply(405,b'',{'Allow':'POST'})
    return Handler


def register(sub):
    parser=sub.add_parser('mcp',help='authenticated native MCP tools and resources')
    actions=parser.add_subparsers(dest='mcp_action',required=True)
    for name in ('serve','stdio','catalog','telegram-worker'):
        action=actions.add_parser(name);action.add_argument('--config',type=Path,required=True)
    token=actions.add_parser('issue-token');token.add_argument('--config',type=Path,required=True);token.add_argument('--client',required=True)


def execute(args):
    config=strict_json(secure_read(args.config));config['config_path']=str(args.config.resolve())
    if config.get('schema')!='ziokt.mcp.v1':raise ValueError('invalid MCP configuration')
    from .endpoint_config import https_origin,local_listener
    https_origin(config['issuer'])
    if args.mcp_action=='telegram-worker':
        from .telegram_worker import TelegramWorker
        TelegramWorker(args.config).run();return {}
    service=Service(config)
    if args.mcp_action=='catalog':return {'tools':list(service.tools.values()),'scopes':service.scopes,'protocols':VERSIONS}
    if args.mcp_action=='issue-token':
        client=config['clients'][args.client]
        # Local owner-only administration command; credentials must go into a 0600 file.
        return service.issue(args.client,set(client['scopes']))
    if args.mcp_action=='serve':
        server=Server((local_listener(config.get('listen','127.0.0.1')),config.get('port',8186)),http_handler(service))
        service.start_protocol_publisher()
        service.start_native_etp()
        try:server.serve_forever()
        finally:server.server_close();service.close()
        return {}
    client=os.environ.get('ZIOKT_MCP_CLIENT')
    if client not in config['clients']:raise ValueError('explicit ZIOKT_MCP_CLIENT required')
    principal=service.auth('Bearer '+os.environ.get('ZIOKT_MCP_TOKEN',''))
    if principal['client']!=client:raise ValueError('MCP client token mismatch')
    while True:
        line=sys.stdin.buffer.readline(RPC_BYTES+1)
        if not line:break
        principal=service.auth('Bearer '+os.environ.get('ZIOKT_MCP_TOKEN',''))
        if len(line)>RPC_BYTES:raise ValueError('message budget exceeded')
        request_id=None
        try:
            request=json.loads(line,object_pairs_hook=unique);request_id=request.get('id') if isinstance(request,dict) else None
            result=service.rpc(request,principal)
            if 'id' not in request:continue
            response={'jsonrpc':'2.0','id':request_id,'result':result}
        except McpError as exc:response={'jsonrpc':'2.0','id':request_id,'error':{'code':exc.code,'message':exc.message}}
        except Exception:response={'jsonrpc':'2.0','id':request_id,'error':{'code':-32600,'message':'invalid request'}}
        sys.stdout.buffer.write(encoded(response)+b'\n');sys.stdout.buffer.flush()
    service.close()
    return None
