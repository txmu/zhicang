"""Explicit public naming projection from component-owned encrypted communities.

The signed community owner assigns roots. This is a community authority, not an
invented Corium consensus proof. Corium suffixes exclusively use native NNS.
"""
import hashlib
from pathlib import Path
from .protocol import ProtocolError,encoded,strict_json,secure_read
from .security import verify
from .naming import LABEL,Names,GROUPS
from ._verified_guards import fresh_revision

DOMAIN='Ziokt/component-name-registration/v1'
PQ_SCHEMA='ziokt.component-name-registration.pq.v1'


def load_naming_policy(config, namespaces):
    configured = config.get('naming_pq')
    if configured is None and 'naming_pq' not in config:
        return {}
    if type(configured) is not dict or not configured or not set(configured) <= set(namespaces):
        raise ProtocolError('INVALID_BRIDGE', 'explicit naming policies must use configured namespaces')
    from .pq_services import ServicePolicy
    return {network: ServicePolicy(policy, network, 'zdns') for network, policy in configured.items()}


def registration_payload(registration, community_id):
    return encoded({'schema': PQ_SCHEMA, 'community_id': community_id, 'registration': registration})


def registration_parts(envelope):
    if isinstance(envelope, dict) and envelope.get('schema') == PQ_SCHEMA:
        if set(envelope) != {'schema', 'registration', 'publisher_pq'}:
            raise ProtocolError('NAME_REJECTED', 'exact native naming wrapper required')
        return envelope['registration'], envelope['publisher_pq']
    return envelope, None

APP_COMPONENT={'sim-manager':'sim'}
def component_of(bridge):return APP_COMPONENT.get(bridge.app,bridge.app)


def key_for(component,network_id,root):
    return hashlib.sha256(encoded([component,network_id,root])).hexdigest()


def check_record(bridge,envelope,network_id,root,*,previous=False):
    envelope, publisher_proof = registration_parts(envelope)
    authorities = []
    if hasattr(bridge, 'signing_public') and bridge.signing_public:
        authorities.append(bridge.signing_public)
    if hasattr(bridge, 'signing_key') and bridge.signing_key:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            key_bytes = bridge.signing_key
            if isinstance(key_bytes, (str, Path)):key_bytes = secure_read(key_bytes, 32)
            authorities.append(Ed25519PrivateKey.from_private_bytes(key_bytes).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex())
        except Exception:pass
    if hasattr(bridge, 'community') and hasattr(bridge.community, 'owner') and bridge.community.owner:
        authorities.append(bridge.community.owner)
    record = None
    verified_authority = None
    for auth in authorities:
        for domain in (DOMAIN, 'Ziokt/tc16-name-registration/v1'):
            try:
                record = verify(envelope, auth, domain)
                verified_authority = auth
                break
            except ProtocolError:pass
        if record is not None:break
    if record is None:
        raise ProtocolError('SCOPE_MISMATCH', 'registration is not authorized by companion native signing authority')
    fields={'network_id','component','root','owner','revision','expires_at','delegations','published_suffixes'}
    if (not isinstance(record,dict) or set(record)!=fields or record['network_id']!=network_id or
            record['component']!=component_of(bridge) or record['root']!=root or (not isinstance(root,str) or not LABEL.fullmatch(root)) or
            component_of(bridge) not in GROUPS or component_of(bridge)=='corium' or network_id not in bridge.naming_namespaces):
        raise ProtocolError('SCOPE_MISMATCH','component node, community network and root must match registration')
    comp=component_of(bridge)
    if type(record['revision']) is not int or not 1 <= record['revision'] < 2**53:
        raise ProtocolError('NAME_REJECTED', 'bounded positive registration revision required')
    native={k:v for k,v in record.items() if k not in {'root','component'}}
    native['proof']={'kind':f'native-{comp}-authority','component':comp,'application':bridge.app,
                     'community_id':getattr(bridge.community,'community_id',None),
                     'authority':verified_authority,'vault_root':getattr(bridge,'vault_root',None),'registration':envelope}
    policy = getattr(bridge, 'naming_pq', {}).get(network_id)
    if policy is not None and not previous:
        from .pq_services import verify_compact_proof
        try:
            publisher = verify_compact_proof(policy, publisher_proof, f'{comp}:{root}',
                                             'name-publication', registration_payload(record, bridge.community.community_id))
        except (ValueError, TypeError, KeyError) as error:
            policy.report('rejected')
            raise ProtocolError('NAME_REJECTED', 'component naming publisher proof rejected') from error
        native['proof']['publisher_pq'] = {'credential': publisher, 'proof': publisher_proof['proof']}
    elif publisher_proof is not None and policy is None:
        raise ProtocolError('NAME_REJECTED', 'no policy configured for component publisher proof')
    suffixes = record['published_suffixes']
    if not isinstance(suffixes, list) or not isinstance(record['delegations'], dict):
        raise ProtocolError('NAME_REJECTED', 'explicit suffix list and delegation map required')
    if suffixes and not previous:
        Names({comp:lambda _:native},network_id=network_id).resolve(root+'.'+record['published_suffixes'][0])
    return record,native


def current(bridge,network_id,root,*,previous=False):
    view=bridge.community.view('names',key_for(component_of(bridge),network_id,root))
    if view['conflicts']:raise ProtocolError('NAME_REJECTED','conflicting naming publications require owner reconciliation')
    if not view['heads']:raise ProtocolError('NAME_NOT_FOUND','name not explicitly published by component')
    head=next(event for event in view['events'] if event['id']==view['heads'][0])
    if head['deleted']:raise ProtocolError('NAME_NOT_FOUND','publication deleted')
    manifest=strict_json(head['body']['target'].encode())
    envelope=strict_json(bridge.community.get_file(manifest))
    return check_record(bridge,envelope,network_id,root,previous=previous)


def publish(bridge,envelope):
    registration,_=registration_parts(envelope)
    raw=registration.get('payload',{}) if isinstance(registration,dict) else {}
    if not isinstance(raw,dict):
        raise ProtocolError('NAME_REJECTED','registration payload required')
    record,_=check_record(bridge,envelope,raw.get('network_id'),raw.get('root',''))
    policy=getattr(bridge,'naming_pq',{}).get(record['network_id'])
    try:
        old,_=current(bridge,record['network_id'],record['root'],previous=policy is not None)
        if not fresh_revision(old['revision'],record['revision']):
            if old==record and policy is None:return {'published':bool(record['published_suffixes']),'revision':record['revision'],'duplicate':True}
            if old==record and policy is not None:
                # A retry must have a currently valid proof in the stored publication.
                try:
                    current(bridge,record['network_id'],record['root'])
                except ProtocolError as error:
                    raise ProtocolError('REPLAY_REJECTED','renewal requires a higher revision') from error
                return {'published':bool(record['published_suffixes']),'revision':record['revision'],'duplicate':True}
            raise ProtocolError('REPLAY_REJECTED','name registration revision cannot decrease or fork')
    except ProtocolError as error:
        if error.code!='NAME_NOT_FOUND':raise
    manifest=bridge.community.put_file(encoded(envelope))
    event=bridge.community.publish(bridge.private,'names',key_for(component_of(bridge),record['network_id'],record['root']),{'target':encoded(manifest).decode()})
    if policy is not None:
        policy.report('authenticated')
    return {'published':bool(record['published_suffixes']),'revision':record['revision'],'event':event,'native_consensus':False}


class ComponentNames:
    def __init__(self,path,*,component,network_id,require_pq=False):
        if component not in GROUPS or component=='corium':raise ValueError('component-owned source required; Corium uses native NNS')
        if type(require_pq) is not bool:raise ValueError('explicit naming security flag required')
        self.path,self.component,self.network_id=path,component,network_id
        self.require_pq=require_pq
    def __call__(self,root):
        from types import SimpleNamespace
        from .community import Community
        config=strict_json(secure_read(self.path))
        if config.get('schema')!='ziokt.companion-bridge.v1':raise ProtocolError('INVALID_BRIDGE','configured component node required')
        community=Community(config['community_root'],strict_json(secure_read(config['policy'])),config['owner'],secure_read(config['encryption_key'],32),readonly=True)
        bridge=SimpleNamespace(app=config['application'],community=community,naming_namespaces=config.get('naming_namespaces',[community.community_id]),
                               signing_key=config.get('signing_key'),vault_root=config.get('vault_root'),application_key=config.get('application_key'))
        try:
            bridge.naming_pq=load_naming_policy(config,bridge.naming_namespaces)
            if self.require_pq and self.network_id not in bridge.naming_pq:
                raise ProtocolError('SOURCE_UNAVAILABLE','required component naming policy is not configured')
            if component_of(bridge)!=self.component or self.network_id not in bridge.naming_namespaces:
                raise ProtocolError('SCOPE_MISMATCH','configured node belongs to another component or network')
            _,native=current(bridge,self.network_id,root)
            return native
        finally:community.close()
