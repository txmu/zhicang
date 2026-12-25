"""Cross-node peer observation receipts with per-target anti-self-witnessing quorum."""
import json
import os
import re
import threading
import time
from pathlib import Path

DOMAIN = 'Ziokt/Zhicang/attestation/v1'
CHALLENGE_DOMAIN = 'Ziokt/Zhicang/challenge/v1'
RESPONSE_DOMAIN = 'Ziokt/Zhicang/challenge-response/v1'
DEFAULT_TTL = 86400
HEX64 = re.compile(r'^[0-9a-f]{64}$')
HEX40 = re.compile(r'^[0-9a-f]{40}$')
lock = threading.Lock()


def _uint(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f'invalid {name}')
    return value


def _store_path(directory):
    return Path(directory) / 'attestations.json'


def _load_raw(directory):
    path = _store_path(directory)
    if not path.exists():
        return []
    data = json.loads(path.read_bytes())
    if not isinstance(data, list):
        raise ValueError('corrupt attestation store')
    return data


def _save_raw(directory, rows):
    target = _store_path(directory)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix('.tmp')
    tmp.write_bytes(json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode())
    tmp.replace(target)


def validate_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError('payload must be an object')
    chain = payload.get('chain', '')
    if not isinstance(chain, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', chain):
        raise ValueError('invalid chain')
    sha256 = payload.get('sha256', '')
    if not isinstance(sha256, str) or not HEX64.fullmatch(sha256):
        raise ValueError('invalid sha256')
    btih = payload.get('btih', '')
    if not isinstance(btih, str) or not HEX40.fullmatch(btih):
        raise ValueError('invalid btih')
    subject = payload.get('subject_key', '')
    if not isinstance(subject, str) or (subject and not HEX64.fullmatch(subject)):
        raise ValueError('invalid subject_key')
    verified = payload.get('verified')
    if not isinstance(verified, bool):
        raise ValueError('invalid verified flag')
    return {
        'chain': chain,
        'sha256': sha256,
        'btih': btih,
        'size': _uint(payload.get('size'), 'size'),
        'bytes_verified': _uint(payload.get('bytes_verified'), 'bytes_verified'),
        'latency_ms': _uint(payload.get('latency_ms', 0), 'latency_ms'),
        'observed_at': _uint(payload.get('observed_at'), 'observed_at'),
        'subject_key': subject,
        'verified': verified,
    }


def create_observation(private_key_bytes, chain, sha256, btih, size, bytes_verified,
                       verified=True, subject_key='', latency_ms=0, observed_at=None):
    """Sign a peer observation envelope using this instance's key."""
    from ziokt import security
    payload = validate_payload({
        'chain': chain,
        'sha256': sha256,
        'btih': btih,
        'size': size,
        'bytes_verified': bytes_verified,
        'latency_ms': latency_ms,
        'observed_at': int(time.time()) if observed_at is None else observed_at,
        'subject_key': subject_key,
        'verified': bool(verified),
    })
    return security.sign(payload, private_key_bytes, DOMAIN)


def verify_envelope(envelope):
    """Cryptographically verify and normalize an observation envelope."""
    from ziokt import security
    if not isinstance(envelope, dict) or not isinstance(envelope.get('public_key'), str):
        raise ValueError('invalid envelope')
    observer = envelope['public_key']
    if not HEX64.fullmatch(observer):
        raise ValueError('invalid observer key')
    raw_payload = security.verify(envelope, observer, DOMAIN)
    payload = validate_payload(raw_payload)
    return observer, payload


def record(directory, envelope, ttl=DEFAULT_TTL, now=None):
    """Verify and store an observation, deduplicating by (observer, chain, sha256, subject)."""
    observer, payload = verify_envelope(envelope)
    with lock:
        rows = _load_raw(directory)
        key = (observer, payload['chain'], payload['sha256'], payload['subject_key'])
        kept = []
        replaced = False
        for item in rows:
            p = item['payload']
            item_key = (item['public_key'], p['chain'], p['sha256'], p['subject_key'])
            if item_key == key:
                if payload['observed_at'] >= p['observed_at']:
                    kept.append(envelope)
                else:
                    kept.append(item)
                replaced = True
            else:
                kept.append(item)
        if not replaced:
            kept.append(envelope)
        _save_raw(directory, kept)
    return summarize(directory, ttl=ttl, now=now)


def summarize(directory, target_sha256=None, ttl=DEFAULT_TTL, now=None):
    """Aggregate distinct, fresh, non-self witnesses per (chain, sha256, subject_key).

    Quorum is strictly per target tuple so two nodes attesting different objects
    cannot combine to produce a false cross_verified status.
    """
    current = int(time.time()) if now is None else int(now)
    with lock:
        rows = _load_raw(directory)
    active = []
    targets = {}
    for item in rows:
        try:
            observer, payload = verify_envelope(item)
        except Exception:
            continue
        if target_sha256 and payload['sha256'] != target_sha256:
            continue
        age = current - payload['observed_at']
        if age < -300 or age > ttl:
            continue
        is_self = bool(payload['subject_key']) and observer == payload['subject_key']
        entry = {
            'observer': observer[:12],
            'observer_key': observer,
            'chain': payload['chain'],
            'sha256': payload['sha256'],
            'btih': payload['btih'],
            'size': payload['size'],
            'bytes_verified': payload['bytes_verified'],
            'verified': payload['verified'],
            'observed_at': payload['observed_at'],
            'subject_key': payload['subject_key'],
            'self_witness': is_self,
        }
        active.append(entry)
        group_key = (payload['chain'], payload['sha256'], payload['subject_key'])
        bucket = targets.setdefault(group_key, {
            'chain': payload['chain'],
            'sha256': payload['sha256'],
            'btih': payload['btih'],
            'subject_key': payload['subject_key'],
            'witnesses': set(),
            'verified': 0,
            'failed': 0,
            'self_reports': 0,
            'latest': 0,
        })
        bucket['latest'] = max(bucket['latest'], payload['observed_at'])
        if is_self:
            bucket['self_reports'] += 1
        else:
            if payload['verified']:
                bucket['witnesses'].add(observer)
                bucket['verified'] += 1
            else:
                bucket['failed'] += 1

    distinct_observers = {e['observer_key'] for e in active if not e['self_witness'] and e['verified']}
    target_list = []
    max_target_witnesses = 0
    has_cross_verified = False
    for t in targets.values():
        wc = len(t['witnesses'])
        if t['failed'] == 0 and wc >= 2:
            t_status = 'cross_verified'
            has_cross_verified = True
        elif wc >= 1:
            t_status = 'single_witness'
        else:
            t_status = 'unverified'
        if t['failed'] == 0:
            max_target_witnesses = max(max_target_witnesses, wc)
        target_list.append({
            'chain': t['chain'],
            'sha256': t['sha256'],
            'btih': t['btih'],
            'subject_key': t['subject_key'],
            'witness_count': wc,
            'verified': t['verified'],
            'failed': t['failed'],
            'self_reports': t['self_reports'],
            'latest': t['latest'],
            'status': t_status,
        })
    target_list.sort(key=lambda x: x['latest'], reverse=True)
    status = 'cross_verified' if has_cross_verified else 'single_witness' if max_target_witnesses >= 1 else 'unverified'
    return {
        'schema': DOMAIN,
        'status': status,
        'witness_count': max_target_witnesses,
        'distinct_observers': len(distinct_observers),
        'active_observations': len(active),
        'verified_count': sum(1 for e in active if not e['self_witness'] and e['verified']),
        'failed_count': sum(1 for e in active if not e['self_witness'] and not e['verified']),
        'self_report_count': sum(1 for e in active if e['self_witness']),
        'ttl_seconds': ttl,
        'targets': target_list,
    }


def create_challenge(challenger_key_bytes, chain, sha256, byte_offset, byte_length,
                     nonce=None, ttl=300, issued_at=None):
    """Issue a signed random byte-range storage challenge (anti-replay Proof-of-Retrievability)."""
    import secrets
    from ziokt import security
    if not isinstance(chain, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', chain):
        raise ValueError('invalid chain')
    if not isinstance(sha256, str) or not HEX64.fullmatch(sha256):
        raise ValueError('invalid sha256')
    off = _uint(byte_offset, 'byte_offset')
    length = _uint(byte_length, 'byte_length')
    if length < 1 or length > 1_048_576:
        raise ValueError('byte_length must be 1..1048576')
    t = int(time.time()) if issued_at is None else _uint(issued_at, 'issued_at')
    ttl = _uint(ttl, 'ttl')
    if ttl < 1 or ttl > 86400:
        raise ValueError('ttl out of range')
    token = secrets.token_hex(32) if nonce is None else str(nonce)
    if not HEX64.fullmatch(token):
        raise ValueError('invalid nonce')
    payload = {
        'chain': chain,
        'sha256': sha256,
        'byte_offset': off,
        'byte_length': length,
        'nonce': token,
        'issued_at': t,
        'expires_at': t + ttl,
    }
    return security.sign(payload, challenger_key_bytes, CHALLENGE_DOMAIN)


def answer_challenge(responder_key_bytes, challenge_envelope, data_bytes, now=None):
    """Verify a storage challenge and sign a salted digest proving possession of the requested bytes."""
    import hashlib
    from ziokt import security
    challenger = challenge_envelope.get('public_key', '')
    if not isinstance(challenger, str) or not HEX64.fullmatch(challenger):
        raise ValueError('invalid challenger key')
    ch = security.verify(challenge_envelope, challenger, CHALLENGE_DOMAIN)
    current = int(time.time()) if now is None else _uint(now, 'now')
    if current > ch['expires_at']:
        raise ValueError('challenge expired')
    if hashlib.sha256(data_bytes).hexdigest() != ch['sha256']:
        raise ValueError('data digest does not match challenged sha256')
    off, length = ch['byte_offset'], ch['byte_length']
    if off + length > len(data_bytes):
        raise ValueError('requested byte range out of bounds')
    proof_hash = hashlib.sha256(bytes.fromhex(ch['nonce']) + data_bytes[off:off + length]).hexdigest()
    challenge_digest = hashlib.sha256(json.dumps(challenge_envelope, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    payload = {
        'chain': ch['chain'],
        'sha256': ch['sha256'],
        'challenge_digest': challenge_digest,
        'challenger_key': challenger,
        'byte_offset': off,
        'byte_length': length,
        'nonce': ch['nonce'],
        'response_hash': proof_hash,
        'responded_at': current,
    }
    return security.sign(payload, responder_key_bytes, RESPONSE_DOMAIN)


def verify_challenge_response(challenge_envelope, response_envelope, expected_data_bytes, now=None):
    """Independently verify a challenge-response pair against known data (rejects self-challenges)."""
    import hashlib
    from ziokt import security
    challenger = challenge_envelope.get('public_key', '')
    responder = response_envelope.get('public_key', '')
    if not HEX64.fullmatch(str(challenger)) or not HEX64.fullmatch(str(responder)):
        raise ValueError('invalid participant key')
    if challenger == responder:
        raise ValueError('self-challenge rejected')
    ch = security.verify(challenge_envelope, challenger, CHALLENGE_DOMAIN)
    resp = security.verify(response_envelope, responder, RESPONSE_DOMAIN)
    current = int(time.time()) if now is None else _uint(now, 'now')
    if resp['responded_at'] > ch['expires_at'] or current > ch['expires_at'] + 86400:
        raise ValueError('challenge response expired')
    expected_ch_digest = hashlib.sha256(json.dumps(challenge_envelope, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if (resp['challenge_digest'] != expected_ch_digest
            or resp['challenger_key'] != challenger
            or resp['chain'] != ch['chain']
            or resp['sha256'] != ch['sha256']
            or resp['nonce'] != ch['nonce']
            or resp['byte_offset'] != ch['byte_offset']
            or resp['byte_length'] != ch['byte_length']):
        raise ValueError('challenge response binding mismatch')
    if hashlib.sha256(expected_data_bytes).hexdigest() != ch['sha256']:
        raise ValueError('expected data sha256 mismatch')
    off, length = ch['byte_offset'], ch['byte_length']
    expected_hash = hashlib.sha256(bytes.fromhex(ch['nonce']) + expected_data_bytes[off:off + length]).hexdigest()
    if resp['response_hash'] != expected_hash:
        raise ValueError('storage proof digest mismatch')
    return {
        'verified': True,
        'chain': ch['chain'],
        'sha256': ch['sha256'],
        'challenger': challenger,
        'responder': responder,
        'byte_offset': off,
        'byte_length': length,
        'responded_at': resp['responded_at'],
    }


if __name__ == '__main__':
    import argparse
    import identity
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['verify'])
    parser.add_argument('receipt', type=Path)
    parser.add_argument('--key', required=True)
    args = parser.parse_args()
    data = identity.security.verify(json.loads(args.receipt.read_bytes()), args.key, DOMAIN)
    print(json.dumps(data, indent=2))
