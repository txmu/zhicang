"""Independently replay federated declarations, interregional democracy and bridge
records from genesis. All operations here are pure local state transitions: a
witness never calls an external native adapter. Native service authorities are
pinned by the BFT policy; signed receipts are checked by the original engine.
"""
from contextlib import contextmanager,ExitStack
from pathlib import Path
import json,sqlite3,tempfile,time
from .governance_guard import replay_root
from .governance_finality import canon,snapshot,record,history_init,verify_history
from .federated_declaration import DeclarationRegistry,federated_identity
from .inter_community_federation import InterCommunityFederationEngine
from .cross_app_governance import CrossAppGovernanceEngine,GOVERNANCE_POLICY_MATRIX
from .native_action_authorization import NativeService

PROFILE='federated-governance-genesis-v1'
# Methods are never selected by a caller-supplied dotted Python path.
COMMANDS={
 'declaration':('registry','apply',{'envelope'},{'detect_equivocation'}),
 'union-create':('union','create_union',{'name','mechanism','scopes','founding_members'},{'rule','mandates'}),
 'union-exit':('union','leave_union',{'union_id','community_id','exit_proof'},set()),
 'union-settlement':('union','record_exit_receipt',{'union_id','community_id','category','disposition','evidence_sha256','member_proof','steward_proof','steward_cid'},set()),
 'union-propose':('union','propose_resolution',{'union_id','proposer_cid','target_scope','title','payload','proposer_proof','proposal_type','voting_window_seconds'},set()),
 'union-vote':('union','cast_community_vote',{'resolution_id','community_id','vote','vote_proof','revision'},{'rationale'}),
 'union-tally':('union','tally_resolution',{'resolution_id'},set()),
 'ticket-issue':('bridge','issue_delegation_ticket',{'envelope'},set()),
 'ticket-revoke':('bridge','revoke_delegation_ticket',{'ticket_id','revocation_envelope'},set()),
 'delegated-action':('bridge','execute_delegated_action',{'ticket_id','action','params','delegate_proof','request_nonce'},set()),
 'native-proposal':('bridge','propose_native_action',{'community_id','action','params','authority_proof','service_endpoint','service_id','proposal_nonce'},{'co_approvals'}),
 'native-receipt':('bridge','confirm_native_action',{'proposal_id','native_receipt'},set()),
 'conflict-scan':('bridge','scan_declaration_conflicts',set(),set()),
 'conflict-escalate':('bridge','escalate_conflict',{'conflict_type','community_id','evidence'},set()),
 'conflict-resolve':('bridge','resolve_manual_conflict',{'conflict_id','resolution_envelope','human_reviewer_identity'},set()),
}

def require(cond,message):
    if not cond:raise ValueError(message)

def service_objects(p):
    values=p.get('federated_services',[]);require(isinstance(values,list) and len(values)<=4096,'invalid native service trust list')
    services=[];seen=set()
    for value in values:
        require(isinstance(value,dict) and set(value)=={'target_service','service_endpoint','service_id','authority','actions'},'exact service trust fields required')
        require(isinstance(value['actions'],list) and value['actions']==sorted(set(value['actions'])),'canonical action allowlist required')
        obj=NativeService(**value)
        require(obj.coordinate not in seen,'duplicate native service');seen.add(obj.coordinate)
        require(obj.authority['network']==p['network'],'native authority network mismatch')
        for a in obj.actions:
            spec=GOVERNANCE_POLICY_MATRIX.get(a);require(spec and (spec['tier'],spec['target_service'])==('native_confirmation_required',obj.target_service),'invalid native authority action')
        services.append(obj)
    return services

def validate_policy(p):
    from .generation import IDENTITY
    source=p.get('ordered_public')
    require(p.get('generation')==IDENTITY['symbol'] and p['generation']!='H','wrong federated governance generation')
    require(p.get('replay')=={source:PROFILE} and p.get('bft')=='pbft-prepare-commit-v1' and set(p['sources'])=={source},'ordered federated BFT domain required')
    require(isinstance(p.get('federated_reviewers'),list) and p['federated_reviewers']==sorted(set(p['federated_reviewers'])),'explicit reviewer ID allowlist required')
    service_objects(p)

def rows(tables):
    verify_history(tables);result=sorted(tables['governance_history']['rows'],key=lambda row:row[0]);last=-1
    for row in result:
        e=json.loads(row[2]);b=e['body'];require(e['kind'] in COMMANDS and set(b)=={'args','at','result'} and type(b['at']) is int and b['at']>=last,'invalid federated event order');last=b['at']
    return result

def check_clock(tables,*,now=None):
    events=rows(tables)
    if events:
        at=json.loads(events[-1][2])['body']['at'];now=int(time.time()) if now is None else now;require(now-300<=at<=now+30,'event time outside witness clock window')

class State:
    def __init__(self,root,p,stack):
        self.p=p;self.registry=DeclarationRegistry(root/'registry.db',network=p['network']);stack.callback(self.registry.close)
        self.union=InterCommunityFederationEngine(root/'union.db',self.registry);stack.callback(self.union.close)
        self.bridge=CrossAppGovernanceEngine(root/'bridge.db',self.registry);stack.callback(self.bridge.close)
        for service in service_objects(p):self.bridge.register_native_service(service)
        self.history=sqlite3.connect(root/'history.db');stack.callback(self.history.close);history_init(self.history);self.history.commit()
    def tables(self):
        table=snapshot(self.history)
        for name in ('registry','union','bridge'):
            table.update({name+'.'+k:v for k,v in snapshot(getattr(self,name).db).items()})
        return table
    def apply(self,event):
        require(isinstance(event,dict) and set(event)=={'kind','args','at'},'exact event required');kind=event['kind'];args=event['args'];at=event['at'];require(kind in COMMANDS and type(at) is int and at>=0,'invalid event')
        last=self.history.execute('SELECT record_json FROM governance_history ORDER BY ordinal DESC LIMIT 1').fetchone();require(not last or at>=json.loads(last[0])['body']['at'],'event time rollback')
        target,method,required,optional=COMMANDS[kind];require(isinstance(args,dict) and required<=set(args)<=required|optional,'invalid command arguments');args=dict(args)
        if kind=='declaration':args.setdefault('detect_equivocation',True);require(args['detect_equivocation'] is True,'equivocation detection required')
        if kind=='union-vote':require(type(args['revision']) is int,'signed union revision required')
        if kind=='union-propose':args['proposal_version']=2
        if kind in ('delegated-action','native-proposal'):require(isinstance(args['request_nonce' if kind=='delegated-action' else 'proposal_nonce'],str) and args['request_nonce' if kind=='delegated-action' else 'proposal_nonce'],'signed request nonce required')
        if kind=='conflict-resolve':require(federated_identity(args['human_reviewer_identity']) in self.p['federated_reviewers'],'untrusted conflict reviewer')
        # A native receipt can deterministically commit a rejection for a live
        # authority conflict. Preserve that outcome; never treat it as execution.
        engine=getattr(self,target)
        try:result=getattr(engine,method)(**args,now=at)
        except ValueError:
            if kind!='native-receipt':raise
            row=self.bridge.db.execute('SELECT status FROM native_confirm_proposals WHERE proposal_id=?',(args['proposal_id'],)).fetchone()
            # A previously rejected receipt is not an additional accepted event.
            if row!=('rejected_conflict',):raise
            previous=self.history.execute('SELECT record_json FROM governance_history ORDER BY ordinal').fetchall()
            if any((x:=json.loads(raw))['kind']=='native-receipt' and x['body']['args']['proposal_id']==args['proposal_id'] for raw, in previous):raise
            result={'proposal_id':args['proposal_id'],'status':'rejected_conflict','executed':False}
        with self.history:record(self.history,kind,{'args':event['args'],'at':at,'result':result})
        return result

@contextmanager
def reconstructed(prior,p):
    validate_policy(p)
    with tempfile.TemporaryDirectory(prefix='ziokt-federated-replay-') as tmp,replay_root(tmp),ExitStack() as stack:
        state=State(Path(tmp),p,stack)
        if prior is not None:
            for row in rows(prior):
                e=json.loads(row[2]);b=e['body'];state.apply({'kind':e['kind'],'args':b['args'],'at':b['at']})
                actual=state.history.execute('SELECT ordinal,parent,record_json,hash FROM governance_history ORDER BY ordinal DESC LIMIT 1').fetchone();require(list(actual)==row,'replayed federated event differs')
            require(canon(state.tables())==canon(prior),'federated state differs from independent replay')
        yield state

def verify_state(tables,p):
    with reconstructed(tables,p):return {'profile':PROFILE,'events':len(rows(tables))}

class OrderedFederated:
    def __init__(self,ledger):
        self.ledger=ledger;self.p=ledger.p;validate_policy(self.p);self.source=self.p['ordered_public']
    def propose(self,event):
        self.ledger.require_unsealed();head,prior=self.ledger.validated_head()
        require(head is not None or 'predecessor' not in self.p,'rotated genesis requires predecessor state')
        with reconstructed(None if prior is None else prior[self.source],self.p) as state:
            if head is None:require(event is None,'genesis must be empty');result=None
            else:result=state.apply(event)
            sources={self.source:state.tables()};return {'schema':'ziokt.ordered-federated-proposal.v1','event':event,'sources':sources,'checkpoint':self.ledger.propose(sources),'result':result}

    @contextmanager
    def read(self,anchor):
        finalized=self.ledger.read(anchor);require(finalized['anchor']==anchor,'current independent anchor required')
        with reconstructed(finalized['state'][self.source],self.p) as state:yield state
