from __future__ import annotations
"""Minimal Federated Community Declaration Protocol (Ziokt v1.4.2).

Supports unrestricted 1:1, 1:N, N:1, and M:N community-to-service topologies:
  - A single community may declare arbitrary multiple instances of any service type (up to 256 entries),
    including Corium on-chain custom governance templates (`corium_custom_template`), personal vault chains
    (`corium_vault_chain`), Corium governance (`corium_governance`), and extensible `ext:<name>` services.
  - Explicitly distinguishes four verifiable relationship semantics:
      * `exclusive_owner`: sole community ownership (conflicting claims trigger `service_claim_conflict`)
      * `co_managed`: joint multi-community stewardship (shared across communities without false conflict)
      * `authorized_use`: licensed/shared facility usage (shared across communities without false conflict)
      * `referenced`: read-only external reference/link without claiming ownership
  - Supports bilateral counter-signatures (`service_counter_proof`) from the service operator's own key,
    plus signed inter-community relations (`ally`, `merge_into`, `split_from`, `succeeds`).
  - Strictly enforces `grants_execution_authority == False` and `auth_mode == "native"`.
"""
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .protocol import encoded
from .social_identity import APPS as SOCIAL_APPS, digest

_FORBIDDEN_SERVITUDE_KEYS = (
    "irrevocable_delegation", "lifetime_membership_lock", "waive_exit_right",
    "surrender_private_keys", "allow_asset_confiscation", "permanent_dictator",
    "secret_unreasoned_ban", "voluntary_servitude_waiver",
)


def _enforce_protocol_rights_floor(obj: dict, _depth: int = 0) -> None:
    if _depth > 8:raise ValueError('metadata depth exceeded')
    if isinstance(obj,list):
        for item in obj:
            if isinstance(item,(dict,list)):_enforce_protocol_rights_floor(item,_depth+1)
        return
    if not isinstance(obj,dict):raise ValueError('metadata object required')
    for k in _FORBIDDEN_SERVITUDE_KEYS:
        if k in obj and type(obj[k]) is not bool:raise ValueError('boolean required')
        if obj.get(k) is True:
            raise ValueError(f"protocol_inalienable_rights_violation: {k} is forbidden across all Ziokt communities")
    for field in ('require_exit_approval','revocable'):
        if field in obj and type(obj[field]) is not bool:raise ValueError('boolean required')
    if type(obj.get('exit_penalty_amount',0)) not in (int,type(None)):raise ValueError('integer penalty required')
    if obj.get("exit_penalty_amount", 0) not in (0, None) or obj.get("require_exit_approval") is True:
        raise ValueError("protocol_inalienable_rights_violation: unconditional exit cannot be restricted")
    if obj.get("revocable") is False:
        raise ValueError("protocol_inalienable_rights_violation: irrevocable servitude/delegation is forbidden")
    for v in obj.values():
        if isinstance(v,(dict,list)):_enforce_protocol_rights_floor(v,_depth+1)


DOMAIN = 'Ziokt/federated-community-declaration/v1'
DOMAIN_COUNTER = 'Ziokt/federated-service-acceptance/v1'
SCHEMA = 'ziokt.federated-community-declaration.v1'

FEDERATED_IDENTITY_APPS = SOCIAL_APPS | {'shadow6', 'netnews', 'mail'}

BUILTIN_SERVICE_TYPES = (
    # Messaging & Discussion
    'etp_forum',
    'netnews',
    'watchat',
    'shadow_chat',
    'mail',
    # Corium Native Chain, Vault, Governance & Custom Templates
    'corium_assets',
    'corium_vault_chain',
    'corium_forum',
    'corium_cooperative',
    'corium_nns',
    'corium_openci',
    'corium_governance',
    'corium_custom_template',
    # Ziokt Native Community & Publishing
    'ziokt_community',
    'ziokt_library_site',
)
SERVICE_TYPES = BUILTIN_SERVICE_TYPES

RELATION_TYPES = ('exclusive_owner', 'co_managed', 'authorized_use', 'referenced')
COMMUNITY_RELATION_TYPES = ('ally', 'merge_into', 'split_from', 'succeeds')
MAX_SERVICES_PER_DECLARATION = 256
MAX_COMMUNITY_RELATIONS = 64

DECLARATION_FIELDS = {
    'schema',
    'network',
    'community_id',
    'display_name',
    'authority',
    'revision',
    'previous',
    'action',
    'services',
    'issued',
    'expires',
    'grants_execution_authority',
}
DECLARATION_OPTIONAL_FIELDS = {'community_relations', 'recovery_attestation'}
SERVICE_ENTRY_FIELDS = {'service_type', 'service_id', 'endpoint', 'auth_mode'}
SERVICE_ENTRY_OPTIONAL = {
    'service_identity',
    'label',
    'relation',
    'service_counter_proof',
    'template_pkg_id',
    'metadata',
}


def is_valid_service_type(stype: str) -> bool:
    if not isinstance(stype, str):
        return False
    if stype in BUILTIN_SERVICE_TYPES:
        return True
    return bool(re.fullmatch(r'ext:[a-z0-9][a-z0-9_-]{1,47}', stype))


def federated_identity(value: dict) -> str:
    """Validate a key-addressed identity (compatible with `social_identity.identity` + shadow6/netnews/mail)."""
    if not isinstance(value, dict) or set(value) != {'app', 'network', 'algorithm', 'public_key'}:
        raise ValueError('exact key-addressed identity required')
    if value['app'] not in FEDERATED_IDENTITY_APPS or not isinstance(value['network'], str) or not re.fullmatch('[A-Za-z0-9_-]{1,64}', value['network']):
        raise ValueError('identity application/network')
    public = value['public_key']
    if value['algorithm'] == 'ed25519':
        if not isinstance(public, str) or not re.fullmatch('[a-f0-9]{64}', public):
            raise ValueError('canonical Ed25519 public key')
    elif value['algorithm'] in {'secp256k1', 'p256'}:
        curve = ec.SECP256K1() if value['algorithm'] == 'secp256k1' else ec.SECP256R1()
        if not isinstance(public, str) or not re.fullmatch('0[23][a-f0-9]{64}', public):
            raise ValueError('canonical compressed EC public key')
        ec.EllipticCurvePublicKey.from_encoded_point(curve, bytes.fromhex(public))
    else:
        raise ValueError('unsupported signing algorithm')
    return digest(value)


def _sign_with_domain(payload: dict, signer_identity: dict, private_key, domain: str) -> dict:
    federated_identity(signer_identity)
    message = (domain + '\n').encode('utf-8') + encoded(payload)
    alg = signer_identity['algorithm']
    if alg == 'ed25519':
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise ValueError('ed25519 private key required')
        sig = private_key.sign(message)
    elif alg in {'secp256k1', 'p256'}:
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise ValueError('EC private key required')
        sig = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    else:
        raise ValueError(f'unsupported algorithm: {alg}')
    proof = {'identity': signer_identity, 'signature': sig.hex()}
    _verify_with_domain(payload, proof, domain)
    return proof


def _verify_with_domain(payload: dict, proof: dict, domain: str) -> str:
    if not isinstance(proof, dict) or set(proof) != {'identity', 'signature'}:
        raise ValueError('proof requires exact keys: identity, signature')
    who = proof['identity']
    signer_id = federated_identity(who)
    sig_hex = proof['signature']
    if not isinstance(sig_hex, str) or not re.fullmatch('[a-f0-9]{16,256}', sig_hex) or len(sig_hex) % 2 != 0:
        raise ValueError('canonical hex signature required')
    message = (domain + '\n').encode('utf-8') + encoded(payload)
    alg = who['algorithm']
    try:
        if alg == 'ed25519':
            ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(who['public_key'])).verify(
                bytes.fromhex(sig_hex), message
            )
        else:
            curve = ec.SECP256K1() if alg == 'secp256k1' else ec.SECP256R1()
            ec.EllipticCurvePublicKey.from_encoded_point(curve, bytes.fromhex(who['public_key'])).verify(
                bytes.fromhex(sig_hex), message, ec.ECDSA(hashes.SHA256())
            )
    except (InvalidSignature, ValueError) as exc:
        raise ValueError('invalid cryptographic signature') from exc
    return signer_id


def sign_declaration(statement: dict, authority_identity: dict, private_key) -> dict:
    """Sign a declaration statement locally using the authority's native private key."""
    return _sign_with_domain(statement, authority_identity, private_key, DOMAIN)


def verify_declaration_proof(statement: dict, proof: dict) -> str:
    """Verify a declaration signature reusing Social Identity key-addressed verification."""
    return _verify_with_domain(statement, proof, DOMAIN)


def service_acceptance_body(community_id: str, entry: dict, revision: int) -> dict:
    """Canonical payload signed by a service operator to bilaterally accept a community binding."""
    return {
        'schema': 'ziokt.service-acceptance.v1',
        'community_id': community_id,
        'service_type': entry['service_type'],
        'service_id': entry['service_id'],
        'endpoint': entry['endpoint'],
        'relation': entry.get('relation', 'exclusive_owner'),
        'revision': revision,
    }


def sign_service_acceptance(community_id: str, entry: dict, revision: int, service_identity: dict, private_key) -> dict:
    """Produce a bilateral counter-signature (`service_counter_proof`) from the native service operator."""
    body = service_acceptance_body(community_id, entry, revision)
    return _sign_with_domain(body, service_identity, private_key, DOMAIN_COUNTER)


def verify_service_acceptance(community_id: str, entry: dict, revision: int) -> bool:
    """Verify optional bilateral counter-signature on a service entry; returns True if bilaterally verified."""
    counter = entry.get('service_counter_proof')
    if counter is None:
        return False
    svc_id = entry.get('service_identity')
    if svc_id is None:
        raise ValueError('service_counter_proof requires service_identity on the service entry')
    expected_signer = federated_identity(svc_id)
    body = service_acceptance_body(community_id, entry, revision)
    actual_signer = _verify_with_domain(body, counter, DOMAIN_COUNTER)
    if actual_signer != expected_signer:
        raise ValueError('service_counter_proof signer does not match declared service_identity')
    return True


def compute_community_id(network: str, authority_identity: dict, salt: str = '') -> str:
    """Derive a deterministic 64-hex community identifier bound to its genesis authority key."""
    key_id = federated_identity(authority_identity)
    return hashlib.sha256(encoded({'network': network, 'authority': key_id, 'salt': salt})).hexdigest()


def service_instance_key(entry: dict) -> str:
    """Deterministic key uniquely identifying one service instance inside a multi-instance declaration."""
    return f'{entry["service_type"]}::{entry["service_id"]}'


def _validate_service_entry(entry: dict, community_id: str, revision: int) -> tuple[str, str, str]:
    if not isinstance(entry, dict):
        raise ValueError('service entry must be an object')
    keys = set(entry)
    if not SERVICE_ENTRY_FIELDS.issubset(keys) or not keys.issubset(SERVICE_ENTRY_FIELDS | SERVICE_ENTRY_OPTIONAL):
        raise ValueError('unexpected fields in service entry (permissions/execution fields are forbidden)')
    stype = entry['service_type']
    if not is_valid_service_type(stype):
        raise ValueError(f'unsupported service_type: {stype}')
    sid = entry['service_id']
    ep = entry['endpoint']
    if not isinstance(sid, str) or not re.fullmatch('[A-Za-z0-9._:@#/-]{1,128}', sid):
        raise ValueError('invalid service_id')
    if not isinstance(ep, str) or not (1 <= len(ep) <= 256) or any(c.isspace() for c in ep):
        raise ValueError('invalid service endpoint')
    if entry['auth_mode'] != 'native':
        raise ValueError('service auth_mode must strictly be "native"')
    rel = entry.get('relation', 'exclusive_owner')
    if rel not in RELATION_TYPES:
        raise ValueError(f'unsupported service relation: {rel}')
    if 'service_identity' in entry and entry['service_identity'] is not None:
        federated_identity(entry['service_identity'])
    if 'label' in entry and entry['label'] is not None:
        if not isinstance(entry['label'], str) or not (1 <= len(entry['label']) <= 96):
            raise ValueError('invalid service label')
    if 'template_pkg_id' in entry and entry['template_pkg_id'] is not None:
        if not isinstance(entry['template_pkg_id'], str) or not re.fullmatch('[A-Za-z0-9._:/-]{1,128}', entry['template_pkg_id']):
            raise ValueError('invalid template_pkg_id')
    if 'metadata' in entry and entry['metadata'] is not None:
        if not isinstance(entry['metadata'], dict) or len(encoded(entry['metadata'])) > 2048:
            raise ValueError('bounded JSON object metadata required')
        _enforce_protocol_rights_floor(entry['metadata'])
    # Cryptographically verify bilateral counter-proof if provided
    verify_service_acceptance(community_id, entry, revision)
    return (stype, ep, sid)


def _validate_community_relations(relations: list, self_cid: str) -> None:
    if not isinstance(relations, list) or len(relations) > MAX_COMMUNITY_RELATIONS:
        raise ValueError('community_relations must be a bounded list')
    seen = set()
    for rel in relations:
        if not isinstance(rel, dict) or not {'relation_type', 'peer_community_id'}.issubset(set(rel)):
            raise ValueError('community relation requires relation_type and peer_community_id')
        if not set(rel).issubset({'relation_type', 'peer_community_id', 'note', 'peer_counter_proof'}):
            raise ValueError('unexpected fields in community relation')
        rtype = rel['relation_type']
        peer = rel['peer_community_id']
        if rtype not in COMMUNITY_RELATION_TYPES:
            raise ValueError(f'unsupported community relation_type: {rtype}')
        if not isinstance(peer, str) or not re.fullmatch('[a-f0-9]{64}', peer) or peer == self_cid:
            raise ValueError('distinct 64-hex peer_community_id required')
        k = (rtype, peer)
        if k in seen:
            raise ValueError('duplicate community relation entry')
        seen.add(k)
        if 'peer_counter_proof' in rel and rel['peer_counter_proof'] is not None:
            _verify_with_domain(
                {'schema': 'ziokt.community-relation-acceptance.v1', 'source_community_id': self_cid,
                 'peer_community_id': peer, 'relation_type': rtype},
                rel['peer_counter_proof'],
                DOMAIN_COUNTER,
            )


def validate_statement(statement: dict, expected_network: str, now: int | None = None) -> dict:
    """Validate minimal declaration schema (supporting M:N instances & 4 relation types) with zero execution grant."""
    if not isinstance(statement, dict):
        raise ValueError('declaration statement must be an object')
    keys = set(statement)
    if not DECLARATION_FIELDS.issubset(keys) or not keys.issubset(DECLARATION_FIELDS | DECLARATION_OPTIONAL_FIELDS):
        raise ValueError('exact minimal declaration schema required (no permission/execution fields allowed)')
    if statement['schema'] != SCHEMA:
        raise ValueError(f'unsupported schema: {statement["schema"]}')
    if statement['network'] != expected_network:
        raise ValueError('declaration network mismatch')
    if statement['grants_execution_authority'] is not False:
        raise ValueError('federated community declarations MUST NEVER grant execution authority')
    cid = statement['community_id']
    if not isinstance(cid, str) or not re.fullmatch('[a-f0-9]{64}', cid):
        raise ValueError('64-hex community_id required')
    name = statement['display_name']
    if not isinstance(name, str) or not (1 <= len(name.strip()) <= 128):
        raise ValueError('bounded display_name required')
    federated_identity(statement['authority'])
    rev = statement['revision']
    if type(rev) is not int or not (1 <= rev <= 100000):
        raise ValueError('monotonic integer revision >= 1 required')
    if statement['action'] not in {'declare', 'update', 'revoke', 'recover'}:
        raise ValueError('action must be declare, update, revoke, or recover')
    now_ts = int(time.time()) if now is None else int(now)
    issued = statement['issued']
    expires = statement['expires']
    if type(issued) is not int or not (0 <= issued <= now_ts + 60):
        raise ValueError('valid issued timestamp required')
    if type(expires) is not int or not (issued < expires <= issued + 366 * 86400):
        raise ValueError('bounded expires timestamp required')

    services = statement['services']
    if not isinstance(services, list) or len(services) > MAX_SERVICES_PER_DECLARATION:
        raise ValueError(f'services must be a list of at most {MAX_SERVICES_PER_DECLARATION} entries')
    # Allow arbitrary 1:N instances of the same service_type; deduplicate only exact (type, endpoint, id) or instance key
    seen_coords = set()
    seen_inst_keys = set()
    for entry in services:
        coord = _validate_service_entry(entry, cid, rev)
        inst_k = service_instance_key(entry)
        if coord in seen_coords or inst_k in seen_inst_keys:
            raise ValueError(f'duplicate service instance in declaration: {inst_k}')
        seen_coords.add(coord)
        seen_inst_keys.add(inst_k)

    if 'community_relations' in statement and statement['community_relations'] is not None:
        _validate_community_relations(statement['community_relations'], cid)
    return statement


class DeclarationRegistry:
    """SQLite-backed registry for minimal M:N federated community declarations & revocations."""

    def __init__(self, path: Path | str, network: str = 'ziokt-main'):
        if not isinstance(network, str) or not re.fullmatch('[A-Za-z0-9_-]{1,64}', network):
            raise ValueError('explicit network identifier required')
        self.network = network
        path = Path(path)
        from .governance_guard import guard_database
        guard_database(path)
        if path.is_symlink():
            raise ValueError('declaration database path must not be a symlink')
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=15, check_same_thread=False)
        path.chmod(0o600)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.lock = threading.RLock()
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS federated_declarations (
                community_id TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                head TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('active', 'revoked', 'equivocated_frozen')),
                authority_id TEXT NOT NULL,
                expires INTEGER NOT NULL,
                statement BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS federated_declaration_proofs (
                community_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                head TEXT NOT NULL,
                envelope BLOB NOT NULL,
                PRIMARY KEY (community_id, revision)
            );
            CREATE TABLE IF NOT EXISTS federated_declaration_equivocations (
                equivocation_id TEXT PRIMARY KEY,
                community_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                head_a TEXT NOT NULL,
                head_b TEXT NOT NULL,
                envelope_a BLOB NOT NULL,
                envelope_b BLOB NOT NULL,
                detected_at INTEGER NOT NULL
            );
        ''')

    def close(self) -> None:
        self.db.close()

    def apply(self, envelope: dict, now: int | None = None, detect_equivocation: bool = False) -> dict:
        with self.lock:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                res = self._apply(envelope, now=now, detect_equivocation=detect_equivocation)
                self.db.commit()
                return res
            except BaseException:
                self.db.rollback()
                raise

    def _apply(self, envelope: dict, now: int | None = None, detect_equivocation: bool = False) -> dict:
        if not isinstance(envelope, dict) or set(envelope) != {'statement', 'proof'}:
            raise ValueError('envelope requires exact keys: statement, proof')
        if len(encoded(envelope)) > 262144:
            raise ValueError('declaration envelope exceeds 256 KiB budget')
        stmt = validate_statement(envelope['statement'], self.network, now=now)
        signer_id = verify_declaration_proof(stmt, envelope['proof'])
        auth_id = federated_identity(stmt['authority'])
        if signer_id != auth_id:
            raise ValueError('declaration proof must be signed by declared community authority')

        cid = stmt['community_id']
        head = digest(envelope)
        row = self.db.execute(
            'SELECT revision, head, state, authority_id FROM federated_declarations WHERE community_id=?',
            (cid,),
        ).fetchone()
        if row and row[1] == head:
            return {
                'community_id': cid,
                'revision': row[0],
                'head': head,
                'state': row[2],
                'duplicate': True,
                'grants_execution_authority': False,
            }

        if row:
            prev_rev, prev_head, prev_state, prev_auth = row
            if auth_id != prev_auth:
                raise ValueError('authority key mismatch for existing community_id')
            if prev_state == 'revoked':
                raise ValueError('declaration permanently revoked; further updates rejected')
            # v1.4.4: Detect same-authority equivocation (two distinct valid signed envelopes for the same revision!)
            existing_at_rev = self.db.execute(
                'SELECT head, envelope FROM federated_declaration_proofs WHERE community_id=? AND revision=?',
                (cid, stmt['revision']),
            ).fetchone()
            if existing_at_rev and existing_at_rev[0] == head:
                return {
                    'community_id': cid,
                    'revision': stmt['revision'],
                    'head': head,
                    'state': prev_state,
                    'duplicate': True,
                    'grants_execution_authority': False,
                }
            if detect_equivocation and existing_at_rev and existing_at_rev[0] != head:
                # If a higher revision already formally recovered this community to `active`, do not re-freeze on old history replay!
                if prev_rev > stmt['revision'] and prev_state == 'active':
                    return {
                        'community_id': cid,
                        'revision': stmt['revision'],
                        'head': prev_head,
                        'state': prev_state,
                        'duplicate': True,
                        'grants_execution_authority': False,
                    }
                # Only treat as equivocation if both share the same valid parent (`previous`) — genuine fork!
                stored_env = json.loads(existing_at_rev[1])
                if stored_env['statement']['previous'] == stmt['previous']:
                    eq_id = digest({'community_id': cid, 'revision': stmt['revision'], 'heads': sorted([existing_at_rev[0], head])})
                    self.db.execute(
                        'INSERT OR IGNORE INTO federated_declaration_equivocations VALUES (?,?,?,?,?,?,?,?)',
                        (eq_id, cid, stmt['revision'], existing_at_rev[0], head, existing_at_rev[1], encoded(envelope), int(time.time()) if now is None else int(now)),
                    )
                    self.db.execute(
                        "UPDATE federated_declarations SET state='equivocated_frozen' WHERE community_id=?",
                        (cid,),
                    )
                    return {
                        'community_id': cid,
                        'revision': stmt['revision'],
                        'head': prev_head,
                        'state': 'equivocated_frozen',
                        'equivocation_detected': True,
                        'equivocation_id': eq_id,
                        'conflicting_heads': [existing_at_rev[0], head],
                        'duplicate': False,
                        'grants_execution_authority': False,
                    }
            if prev_state == 'equivocated_frozen':
                if stmt['action'] != 'recover':
                    raise ValueError('declaration frozen due to same-authority equivocation; manual recovery (action="recover") required')
                rec_att = stmt.get('recovery_attestation')
                if not isinstance(rec_att, dict) or set(rec_att) != {'equivocation_id', 'adopted_head', 'resolution', 'resolution_proof'}:
                    raise ValueError('recover action requires recovery_attestation with equivocation_id, adopted_head, resolution, resolution_proof')
                eq_row = self.db.execute(
                    'SELECT head_a, head_b FROM federated_declaration_equivocations WHERE equivocation_id=? AND community_id=?',
                    (rec_att['equivocation_id'], cid),
                ).fetchone()
                if not eq_row:
                    raise ValueError('recovery_attestation references unknown equivocation_id')
                res_obj = rec_att['resolution']
                if (not isinstance(res_obj, dict)
                        or res_obj.get('schema') != 'ziokt.equivocation-recovery-resolution.v1'
                        or res_obj.get('equivocation_id') != rec_att['equivocation_id']
                        or res_obj.get('community_id') != cid
                        or res_obj.get('adopted_head') != rec_att['adopted_head']
                        or res_obj.get('automated') is not False
                        or not isinstance(res_obj.get('rationale'), str) or len(res_obj['rationale'].strip()) < 8):
                    raise ValueError('invalid human recovery resolution payload')
                _verify_with_domain(res_obj, rec_att['resolution_proof'], DOMAIN_COUNTER)
                if stmt['revision'] != prev_rev + 1 or stmt['previous'] != rec_att['adopted_head']:
                    raise ValueError('recovery must advance revision by +1 from adopted_head')
            else:
                if stmt['action'] not in {'update', 'revoke'}:
                    raise ValueError('existing declaration requires update or revoke action')
                if stmt['revision'] != prev_rev + 1 or stmt['previous'] != prev_head:
                    raise ValueError('stale revision or previous head mismatch (rollback rejected)')
        else:
            if stmt['action'] != 'declare' or stmt['revision'] != 1 or stmt['previous'] != '':
                raise ValueError('initial declaration requires action="declare", revision=1, previous=""')

        # v1.4.3 Fix: Strictly bind any community_relations `peer_counter_proof` to the actual `peer_community_id` authority!
        for rel in (stmt.get('community_relations') or []):
            counter = rel.get('peer_counter_proof')
            if counter is None:
                continue
            peer_cid = rel['peer_community_id']
            peer_row = self.db.execute(
                'SELECT state, authority_id FROM federated_declarations WHERE community_id=?',
                (peer_cid,),
            ).fetchone()
            if not peer_row:
                raise ValueError(f'peer_counter_proof references unknown peer_community_id: {peer_cid}')
            peer_state, peer_auth_id = peer_row
            if peer_state != 'active' and not (peer_state == 'revoked' and rel['relation_type'] == 'succeeds'):
                raise ValueError(f'peer_community_id is {peer_state}; cannot accept {rel["relation_type"]} counter-proof')
            actual_signer = _verify_with_domain(
                {
                    'schema': 'ziokt.community-relation-acceptance.v1',
                    'source_community_id': cid,
                    'peer_community_id': peer_cid,
                    'relation_type': rel['relation_type'],
                },
                counter,
                DOMAIN_COUNTER,
            )
            if actual_signer != peer_auth_id:
                raise ValueError('peer_counter_proof signer does not match peer_community_id authority')

        new_state = 'revoked' if stmt['action'] == 'revoke' else 'active'
        self.db.execute(
            'INSERT OR REPLACE INTO federated_declarations VALUES (?,?,?,?,?,?,?)',
            (cid, stmt['revision'], head, new_state, auth_id, stmt['expires'], encoded(stmt)),
        )
        self.db.execute(
            'INSERT INTO federated_declaration_proofs VALUES (?,?,?,?)',
            (cid, stmt['revision'], head, encoded(envelope)),
        )
        bilateral_count = sum(1 for e in stmt['services'] if e.get('service_counter_proof') is not None)
        return {
            'community_id': cid,
            'revision': stmt['revision'],
            'head': head,
            'state': new_state,
            'duplicate': False,
            'service_count': len(stmt['services']),
            'bilateral_verified_count': bilateral_count,
            'grants_execution_authority': False,
        }

    def get(self, community_id: str, now: int | None = None) -> dict | None:
        now_ts = int(time.time()) if now is None else int(now)
        with self.lock:
            row = self.db.execute(
                'SELECT revision, head, state, authority_id, expires, statement FROM federated_declarations WHERE community_id=?',
                (community_id,),
            ).fetchone()
            if not row:
                return None
            rev, head, state, auth_id, expires, raw_stmt = row
            effective_state = 'expired' if state == 'active' and expires <= now_ts else state
            return {
                'community_id': community_id,
                'revision': rev,
                'head': head,
                'state': effective_state,
                'authority_id': auth_id,
                'expires': expires,
                'statement': json.loads(raw_stmt),
                'grants_execution_authority': False,
            }

    def list(self, now: int | None = None) -> list[dict]:
        now_ts = int(time.time()) if now is None else int(now)
        with self.lock:
            rows = self.db.execute(
                'SELECT community_id, revision, head, state, authority_id, expires, statement '
                'FROM federated_declarations ORDER BY community_id LIMIT 1024'
            ).fetchall()
            out = []
            for cid, rev, head, state, auth_id, expires, raw_stmt in rows:
                effective_state = 'expired' if state == 'active' and expires <= now_ts else state
                out.append({
                    'community_id': cid,
                    'revision': rev,
                    'head': head,
                    'state': effective_state,
                    'authority_id': auth_id,
                    'expires': expires,
                    'statement': json.loads(raw_stmt),
                    'grants_execution_authority': False,
                })
            return out

    def verify_community_relation_bilateral(self, source_cid: str, peer_cid: str, relation_type: str) -> bool:
        """Return True iff `source_cid` declares `relation_type` to `peer_cid` with a valid counter-proof signed by `peer_cid` authority."""
        src = self.get(source_cid)
        peer = self.get(peer_cid)
        if not src or not peer:
            return False
        for rel in (src['statement'].get('community_relations') or []):
            if rel['peer_community_id'] == peer_cid and rel['relation_type'] == relation_type:
                counter = rel.get('peer_counter_proof')
                if not counter:
                    return False
                try:
                    signer = _verify_with_domain(
                        {
                            'schema': 'ziokt.community-relation-acceptance.v1',
                            'source_community_id': source_cid,
                            'peer_community_id': peer_cid,
                            'relation_type': relation_type,
                        },
                        counter,
                        DOMAIN_COUNTER,
                    )
                    return signer == peer['authority_id']
                except ValueError:
                    return False
        return False

    def list_equivocations(self, community_id: str | None = None) -> list[dict]:
        with self.lock:
            if community_id:
                rows = self.db.execute(
                    'SELECT equivocation_id, community_id, revision, head_a, head_b, detected_at '
                    'FROM federated_declaration_equivocations WHERE community_id=? ORDER BY detected_at DESC',
                    (community_id,),
                ).fetchall()
            else:
                rows = self.db.execute(
                    'SELECT equivocation_id, community_id, revision, head_a, head_b, detected_at '
                    'FROM federated_declaration_equivocations ORDER BY detected_at DESC'
                ).fetchall()
        return [
            {'equivocation_id': r[0], 'community_id': r[1], 'revision': r[2], 'head_a': r[3], 'head_b': r[4], 'detected_at': r[5]}
            for r in rows
        ]

    def sync_from_peer(self, envelopes: list[dict], now: int | None = None) -> dict:
        """Replay peer-exported envelopes in revision order; detect and freeze any same-authority equivocation."""
        applied = 0
        duplicates = 0
        equivocations = []
        for env in envelopes:
            res = self.apply(env, now=now, detect_equivocation=True)
            if res.get('equivocation_detected'):
                equivocations.append(res)
            elif res.get('duplicate'):
                duplicates += 1
            else:
                applied += 1
        return {'applied': applied, 'duplicates': duplicates, 'equivocations': equivocations}

    def export_history(self, community_id: str) -> list[dict]:
        with self.lock:
            rows = self.db.execute(
                'SELECT envelope FROM federated_declaration_proofs WHERE community_id=? ORDER BY revision',
                (community_id,),
            ).fetchall()
            return [json.loads(r[0]) for r in rows]

    def communities_using_service(self, service_type: str, endpoint: str, service_id: str, now: int | None = None) -> list[dict]:
        """Reverse N:1 / M:N lookup: list all active communities bound to a given native service coordinate."""
        out = []
        for item in self.list(now=now):
            if item['state'] != 'active':
                continue
            for svc in item['statement']['services']:
                if (svc['service_type'], svc['endpoint'], svc['service_id']) == (service_type, endpoint, service_id):
                    out.append({
                        'community_id': item['community_id'],
                        'display_name': item['statement']['display_name'],
                        'relation': svc.get('relation', 'exclusive_owner'),
                        'bilateral_verified': svc.get('service_counter_proof') is not None,
                        'revision': item['revision'],
                    })
        return out

    def detect_service_claim_conflicts(self, now: int | None = None) -> list[dict]:
        """Relation-aware M:N conflict detection:
          - Multiple communities sharing `co_managed`, `authorized_use`, or `referenced` on the same
            service coordinate is VALID (no conflict).
          - A conflict is raised ONLY when at least one claimant asserts `exclusive_owner` while
            another community also asserts `exclusive_owner` or `co_managed` on the same coordinate.
        """
        claims: dict[tuple[str, str, str], list[dict]] = {}
        for item in self.list(now=now):
            if item['state'] != 'active':
                continue
            for svc in item['statement']['services']:
                key = (svc['service_type'], svc['endpoint'], svc['service_id'])
                claims.setdefault(key, []).append({
                    'community_id': item['community_id'],
                    'display_name': item['statement']['display_name'],
                    'relation': svc.get('relation', 'exclusive_owner'),
                    'bilateral_verified': svc.get('service_counter_proof') is not None,
                    'revision': item['revision'],
                    'head': item['head'],
                })
        conflicts = []
        for (stype, ep, sid), claimants in sorted(claims.items()):
            if len(claimants) <= 1:
                continue
            rels = [c['relation'] for c in claimants]
            has_exclusive = 'exclusive_owner' in rels
            non_ref_count = sum(1 for r in rels if r in ('exclusive_owner', 'co_managed'))
            if has_exclusive and non_ref_count > 1:
                conflicts.append({
                    'conflict_type': 'service_claim_conflict',
                    'service_type': stype,
                    'endpoint': ep,
                    'service_id': sid,
                    'claimants': claimants,
                })
        return conflicts
