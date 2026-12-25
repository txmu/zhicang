"""Decentralized multi-validator & multi-publisher federation governance for SaveAnna.

Replaces single-founder catalog authority with cryptographically verified M-of-N
threshold proposals (add_publisher, add_validator, revoke_publisher, rotate_key,
set_quorum) signed via Ziokt Ed25519 envelopes and anchored on the SaveAnna chain.
"""
import hashlib
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE / 'native') not in sys.path:
    sys.path.insert(0, str(HERE / 'native'))

from ziokt import security

DOMAIN_PROPOSAL = 'Ziokt/Zhicang/governance/proposal/v1'
DOMAIN_VOTE = 'Ziokt/Zhicang/governance/vote/v1'
VALID_ACTIONS = ('add_publisher', 'add_validator', 'revoke_publisher', 'rotate_key', 'set_quorum')
lock = threading.Lock()


def gov_path(data_dir):
    return Path(data_dir) / 'private' / 'governance.json'


def _key_fp(pub_key: str) -> str:
    return hashlib.sha256(pub_key.strip().encode('utf-8')).hexdigest()


def _genesis_validators():
    gen_file = HERE / 'SaveAnna.json'
    if not gen_file.is_file():
        return []
    try:
        raw = json.loads(gen_file.read_bytes())
        return [v for v in raw.get('genesis_validators', []) if v.get('public_key')]
    except (OSError, ValueError):
        return []


def _instance_pubkey(data_dir):
    kfile = Path(data_dir) / 'private' / 'instance.key'
    if not kfile.is_file():
        return ''
    sig = security.sign({}, kfile.read_bytes(), 'Ziokt/Zhicang/id-probe/v1')
    return sig['public_key']


def _bootstrap_state(data_dir):
    now = int(time.time())
    publishers = []
    validators = []
    for idx, v in enumerate(_genesis_validators()):
        pk = v['public_key'].strip()
        fp = _key_fp(pk)
        publishers.append({
            'id': fp[:16],
            'public_key': pk,
            'fingerprint': fp,
            'label': f'genesis-validator-{idx + 1}',
            'role': 'genesis',
            'added_at': now,
            'proposal_id': 'genesis',
        })
        validators.append({
            'id': fp[:16],
            'public_key': pk,
            'fingerprint': fp,
            'stake': int(v.get('stake', 1000)),
            'label': f'genesis-validator-{idx + 1}',
            'status': 'active',
            'added_at': now,
        })
    # Include the local installation's Ed25519 key as a community candidate/governor if opted in
    local_pk = _instance_pubkey(data_dir)
    if local_pk:
        lfp = _key_fp(local_pk)
        if not any(x['fingerprint'] == lfp for x in validators):
            validators.append({
                'id': lfp[:16],
                'public_key': local_pk,
                'fingerprint': lfp,
                'stake': 100,
                'label': 'local-instance',
                'status': 'candidate',
                'added_at': now,
            })
    return {
        'schema': 'zhicang.governance.state.v1',
        'chain': os.getenv('ZC_CHAIN', 'SaveAnna'),
        'quorum_threshold': 1,
        'publishers': publishers,
        'validators': validators,
        'revoked': [],
        'proposals': [],
        'history': [],
        'updated_at': now,
    }


def load(data_dir):
    p = gov_path(data_dir)
    if not p.is_file():
        return _bootstrap_state(data_dir)
    try:
        st = json.loads(p.read_bytes())
        if isinstance(st, dict) and 'publishers' in st:
            return st
    except (OSError, ValueError):
        pass
    return _bootstrap_state(data_dir)


def _save(data_dir, state):
    p = gov_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    state['updated_at'] = int(time.time())
    tmp = p.with_suffix('.tmp')
    tmp.write_bytes(json.dumps(state, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))
    tmp.replace(p)
    return state


def active_publishers(data_dir):
    """Return active non-revoked publisher keys merging genesis, governance, and env overrides."""
    st = load(data_dir)
    revoked = set(st.get('revoked', []))
    env_rev = os.getenv('ZC_REVOKED_PUBLISHERS', '').strip()
    if env_rev:
        revoked.update(x.strip() for x in env_rev.split(',') if x.strip())

    keys = []
    seen = set()

    def _add(pk):
        k = pk.strip()
        fp = _key_fp(k)
        if not k or k in revoked or fp in revoked or fp in seen:
            return
        seen.add(fp)
        keys.append(k)

    env_pub = os.getenv('ZC_PUBLISHERS', '').strip()
    if env_pub:
        for k in env_pub.split(','):
            _add(k)
    for item in st.get('publishers', []):
        _add(item.get('public_key', ''))
    return keys


def active_ed25519_governors(state):
    """Return set of active Ed25519 hex public keys eligible to co-sign governance proposals."""
    revoked = set(state.get('revoked', []))
    out = set()
    for item in state.get('publishers', []):
        pk = item.get('public_key', '').strip()
        fp = _key_fp(pk)
        if pk in revoked or fp in revoked:
            continue
        if len(pk) == 64 and all(c in '0123456789abcdef' for c in pk.lower()):
            out.add(pk.lower())
    for item in state.get('validators', []):
        if item.get('status') != 'active':
            continue
        pk = item.get('public_key', '').strip()
        fp = _key_fp(pk)
        if pk in revoked or fp in revoked:
            continue
        if len(pk) == 64 and all(c in '0123456789abcdef' for c in pk.lower()):
            out.add(pk.lower())
    return out


def effective_quorum(state):
    govs = active_ed25519_governors(state)
    configured = max(1, int(state.get('quorum_threshold', 1)))
    if not govs:
        return 1
    return min(configured, len(govs))


def create_proposal(data_dir, action, target_key='', label='', stake=100, new_quorum=None, signer_priv_bytes=None):
    """Create a cryptographically signed governance proposal (and auto-cast proposer's approval)."""
    if action not in VALID_ACTIONS:
        raise ValueError(f'action must be one of {VALID_ACTIONS}')
    if action == 'set_quorum':
        if type(new_quorum) is not int or new_quorum < 1 or new_quorum > 100:
            raise ValueError('new_quorum must be integer 1..100')
    else:
        if not isinstance(target_key, str) or not target_key.strip():
            raise ValueError('target_key required')
        target_key = target_key.strip()

    if signer_priv_bytes is None:
        kfile = Path(data_dir) / 'private' / 'instance.key'
        if not kfile.is_file():
            raise FileNotFoundError('instance.key missing')
        signer_priv_bytes = kfile.read_bytes()

    now = int(time.time())
    proposal_id = 'gov-' + secrets.token_hex(8)
    payload = {
        'proposal_id': proposal_id,
        'chain': os.getenv('ZC_CHAIN', 'SaveAnna'),
        'action': action,
        'target_key': target_key,
        'target_fingerprint': _key_fp(target_key) if target_key else '',
        'label': (label or '')[:80],
        'stake': int(stake) if action == 'add_validator' else 0,
        'new_quorum': int(new_quorum) if action == 'set_quorum' else 0,
        'created_at': now,
    }
    envelope = security.sign(payload, signer_priv_bytes, DOMAIN_PROPOSAL)
    return submit_proposal(data_dir, envelope, auto_vote_priv=signer_priv_bytes)


def submit_proposal(data_dir, envelope, auto_vote_priv=None):
    """Verify and record a signed governance proposal; optionally cast an approval vote."""
    if not isinstance(envelope, dict) or not envelope.get('public_key'):
        raise ValueError('signed proposal envelope required')
    payload = security.verify(envelope, envelope['public_key'], DOMAIN_PROPOSAL)
    if payload.get('action') not in VALID_ACTIONS:
        raise ValueError('unsupported proposal action')
    pid = payload['proposal_id']

    with lock:
        st = load(data_dir)
        if any(p['proposal_id'] == pid for p in st['proposals']):
            raise ValueError('duplicate proposal_id')
        record = {
            'proposal_id': pid,
            'payload': payload,
            'envelope': envelope,
            'proposer': envelope['public_key'],
            'approvals': [],
            'status': 'pending',
            'created_at': payload['created_at'],
            'enacted_at': None,
        }
        st['proposals'].append(record)
        _save(data_dir, st)

    if auto_vote_priv is not None:
        return vote_proposal(data_dir, pid, approve=True, signer_priv_bytes=auto_vote_priv)
    return record


def vote_proposal(data_dir, proposal_id, approve=True, signer_priv_bytes=None, vote_envelope=None):
    """Sign or import a cryptographic vote on a proposal; auto-enact once M-of-N quorum is reached."""
    if vote_envelope is None:
        if signer_priv_bytes is None:
            kfile = Path(data_dir) / 'private' / 'instance.key'
            if not kfile.is_file():
                raise FileNotFoundError('instance.key missing')
            signer_priv_bytes = kfile.read_bytes()
        vote_payload = {
            'proposal_id': proposal_id,
            'approve': bool(approve),
            'voted_at': int(time.time()),
        }
        vote_envelope = security.sign(vote_payload, signer_priv_bytes, DOMAIN_VOTE)
    else:
        vote_payload = security.verify(vote_envelope, vote_envelope['public_key'], DOMAIN_VOTE)
        if vote_payload.get('proposal_id') != proposal_id:
            raise ValueError('vote proposal_id mismatch')

    voter_pk = vote_envelope['public_key'].lower()

    with lock:
        st = load(data_dir)
        prop = next((p for p in st['proposals'] if p['proposal_id'] == proposal_id), None)
        if prop is None:
            raise KeyError(f'unknown proposal: {proposal_id}')
        if prop['status'] == 'enacted':
            return prop

        # Prevent duplicate vote from same key
        prop['approvals'] = [v for v in prop['approvals'] if v['voter'] != voter_pk]
        if vote_payload.get('approve'):
            prop['approvals'].append({
                'voter': voter_pk,
                'voted_at': vote_payload['voted_at'],
                'envelope': vote_envelope,
            })

        # Evaluate quorum: if no Ed25519 governors exist yet (genesis-only bootstrap),
        # allow the first local bootstrap publisher/validator proposal to self-bootstrap;
        # once >= 1 Ed25519 governors exist, require >= effective_quorum(st) distinct governor votes!
        govs = active_ed25519_governors(st)
        threshold = effective_quorum(st)
        valid_approvals = [v for v in prop['approvals'] if (not govs or v['voter'] in govs)]
        if len(valid_approvals) >= threshold:
            _enact_locked(st, prop)
        _save(data_dir, st)
        return prop


def _enact_locked(state, prop):
    p = prop['payload']
    act = p['action']
    tk = p.get('target_key', '').strip()
    fp = _key_fp(tk) if tk else ''
    now = int(time.time())

    if act == 'add_publisher':
        if not any(x['fingerprint'] == fp for x in state['publishers']):
            state['publishers'].append({
                'id': fp[:16],
                'public_key': tk,
                'fingerprint': fp,
                'label': p.get('label') or f'community-{fp[:8]}',
                'role': 'community',
                'added_at': now,
                'proposal_id': prop['proposal_id'],
            })
        if fp in state['revoked']:
            state['revoked'].remove(fp)
        # Auto-raise quorum to 2 once >= 2 Ed25519 governors exist so single-key capture is prevented
        if len(active_ed25519_governors(state)) >= 2 and state.get('quorum_threshold', 1) < 2:
            state['quorum_threshold'] = 2

    elif act == 'add_validator':
        existing = next((x for x in state['validators'] if x['fingerprint'] == fp), None)
        if existing:
            existing['status'] = 'active'
            existing['stake'] = max(1, int(p.get('stake') or existing.get('stake', 100)))
            if p.get('label'):
                existing['label'] = p['label']
        else:
            state['validators'].append({
                'id': fp[:16],
                'public_key': tk,
                'fingerprint': fp,
                'stake': max(1, int(p.get('stake') or 100)),
                'label': p.get('label') or f'validator-{fp[:8]}',
                'status': 'active',
                'added_at': now,
            })
        if len(active_ed25519_governors(state)) >= 2 and state.get('quorum_threshold', 1) < 2:
            state['quorum_threshold'] = 2

    elif act == 'revoke_publisher':
        if fp and fp not in state['revoked']:
            state['revoked'].append(fp)
        for v in state['validators']:
            if v['fingerprint'] == fp or v['public_key'].strip() == tk:
                v['status'] = 'revoked'

    elif act == 'rotate_key':
        # Target key format "old_key|new_key" or single new key replacing proposer's key
        if '|' in tk:
            old_k, new_k = [x.strip() for x in tk.split('|', 1)]
        else:
            old_k, new_k = prop['proposer'], tk
        old_fp, new_fp = _key_fp(old_k), _key_fp(new_k)
        if old_fp not in state['revoked']:
            state['revoked'].append(old_fp)
        if not any(x['fingerprint'] == new_fp for x in state['publishers']):
            state['publishers'].append({
                'id': new_fp[:16],
                'public_key': new_k,
                'fingerprint': new_fp,
                'label': p.get('label') or f'rotated-{new_fp[:8]}',
                'role': 'community',
                'added_at': now,
                'proposal_id': prop['proposal_id'],
            })

    elif act == 'set_quorum':
        state['quorum_threshold'] = max(1, int(p['new_quorum']))

    prop['status'] = 'enacted'
    prop['enacted_at'] = now
    state['history'].append({
        'proposal_id': prop['proposal_id'],
        'action': act,
        'target_fingerprint': fp,
        'enacted_at': now,
        'approvals': len(prop['approvals']),
    })


def status(data_dir):
    st = load(data_dir)
    act_pubs = active_publishers(data_dir)
    act_vals = [v for v in st.get('validators', []) if v.get('status') == 'active']
    pending = [p for p in st.get('proposals', []) if p.get('status') == 'pending']
    enacted = [p for p in st.get('proposals', []) if p.get('status') == 'enacted']
    gov_keys = active_ed25519_governors(st)
    return {
        'schema': 'zhicang.governance.v1',
        'chain': st.get('chain', 'SaveAnna'),
        'governance_mode': 'federated_multi_publisher' if len(act_pubs) >= 2 else 'bootstrap_single_ready_for_federation',
        'quorum_threshold': effective_quorum(st),
        'configured_quorum': int(st.get('quorum_threshold', 1)),
        'active_publisher_count': len(act_pubs),
        'active_validator_count': len(act_vals),
        'active_ed25519_governor_count': len(gov_keys),
        'revoked_count': len(st.get('revoked', [])),
        'pending_proposal_count': len(pending),
        'enacted_proposal_count': len(enacted),
        'local_instance_pubkey': _instance_pubkey(data_dir),
        'publishers': [
            {k: item[k] for k in ('id', 'fingerprint', 'label', 'role', 'added_at') if k in item}
            for item in st.get('publishers', [])
        ],
        'validators': [
            {k: item[k] for k in ('id', 'fingerprint', 'stake', 'label', 'status', 'added_at') if k in item}
            for item in st.get('validators', [])
        ],
        'proposals': [
            {
                'proposal_id': p['proposal_id'],
                'action': p['payload']['action'],
                'label': p['payload'].get('label', ''),
                'target_fingerprint': p['payload'].get('target_fingerprint', '')[:16],
                'approvals': len(p['approvals']),
                'status': p['status'],
                'created_at': p['created_at'],
                'enacted_at': p.get('enacted_at'),
            }
            for p in st.get('proposals', [])[-30:]
        ],
    }


def _is_valid_validator_pubkey(pk: str) -> bool:
    if not isinstance(pk, str):
        return False
    s = pk.strip()
    if not s or 'REPLACE_WITH' in s.upper() or 'PLACEHOLDER' in s.upper():
        return False
    if len(s) == 64 and all(c in '0123456789abcdef' for c in s.lower()):
        return True
    if s.startswith('-----BEGIN PUBLIC KEY-----') and s.endswith('-----END PUBLIC KEY-----') and len(s) >= 80:
        return True
    return False


def validate_federation_genesis(doc: dict):
    """Strictly validate a multi-validator federation genesis document; reject placeholders."""
    if not isinstance(doc, dict):
        raise ValueError('federation genesis must be an object')
    if doc.get('template_only') is True:
        raise ValueError('template_only federation genesis cannot be launched without real steward keys')
    vals = doc.get('genesis_validators')
    if not isinstance(vals, list) or len(vals) < 2:
        raise ValueError('federation genesis requires at least 2 independent validators')
    seen = set()
    cleaned = []
    for idx, v in enumerate(vals):
        if not isinstance(v, dict):
            raise ValueError(f'invalid validator entry #{idx}')
        pk = str(v.get('public_key', '')).strip()
        if not _is_valid_validator_pubkey(pk):
            raise ValueError(f'validator #{idx} public_key is missing, malformed, or placeholder')
        fp = _key_fp(pk)
        if fp in seen:
            raise ValueError(f'duplicate validator public_key at #{idx}')
        seen.add(fp)
        stake = int(v.get('stake', 1000))
        if stake < 1 or stake > 10**9:
            raise ValueError(f'invalid stake at #{idx}')
        cleaned.append({
            'label': str(v.get('label') or f'steward-{idx + 1}')[:80],
            'public_key': pk.lower() if len(pk) == 64 else pk,
            'stake': stake,
        })
    quorum = int(doc.get('quorum_threshold', 2))
    if quorum < 2 or quorum > len(cleaned):
        raise ValueError(f'quorum_threshold must be 2..{len(cleaned)}')
    return {
        'schema': 'zhicang.federation-genesis.v2',
        'template_only': False,
        'ready_for_launch': True,
        'quorum_threshold': quorum,
        'genesis_validators': cleaned,
    }


def init_federation_genesis(validators, quorum_threshold=2):
    """Build and strictly validate a launch-ready multi-validator federation genesis config."""
    doc = {
        'schema': 'zhicang.federation-genesis.v2',
        'template_only': False,
        'ready_for_launch': True,
        'quorum_threshold': int(quorum_threshold),
        'genesis_validators': list(validators),
    }
    return validate_federation_genesis(doc)


def apply_federation_genesis(data_dir, doc):
    """Apply a validated multi-validator federation genesis to local governance state."""
    valid = validate_federation_genesis(doc)
    now = int(time.time())
    with lock:
        st = load(data_dir)
        for v in valid['genesis_validators']:
            pk = v['public_key']
            fp = _key_fp(pk)
            if not any(x['fingerprint'] == fp for x in st['publishers']):
                st['publishers'].append({
                    'id': fp[:16],
                    'public_key': pk,
                    'fingerprint': fp,
                    'label': v['label'],
                    'role': 'federation-steward',
                    'added_at': now,
                    'proposal_id': 'federation-genesis',
                })
            existing_v = next((x for x in st['validators'] if x['fingerprint'] == fp), None)
            if existing_v:
                existing_v['status'] = 'active'
                existing_v['stake'] = v['stake']
                existing_v['label'] = v['label']
            else:
                st['validators'].append({
                    'id': fp[:16],
                    'public_key': pk,
                    'fingerprint': fp,
                    'stake': v['stake'],
                    'label': v['label'],
                    'status': 'active',
                    'added_at': now,
                })
            if fp in st['revoked']:
                st['revoked'].remove(fp)
        st['quorum_threshold'] = valid['quorum_threshold']
        _save(data_dir, st)
    return status(data_dir)
