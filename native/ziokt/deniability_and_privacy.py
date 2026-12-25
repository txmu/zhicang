from __future__ import annotations
"""Anonymity, Censorship Resistance & Plausible Deniability Primitives (Ziokt v1.5.1).

Clear cryptographic separation between:
  - Non-repudiable public accountability (Ed25519 / ECDSA in declarations, governance receipts, Corium titles)
  - Plausibly deniable private deliberation (symmetric HMAC-SHA256 transcripts over ephemeral/ECDH keys:
    both peers can verify authenticity during a session, yet either peer could forge an identical transcript
    afterward, so a leaked log cannot cryptographically prove authorship to an external censor/coercer).
  - Legacy pseudonymous ballot commitments. The anonymous voting protocol lives in anonymous_voting.
"""
import hashlib
import hmac
import secrets

from .protocol import encoded

DENIABLE_SCHEMA = 'ziokt.deniable-transcript.v1'


def derive_deniable_session_key(shared_secret: bytes, session_context: str) -> bytes:
    """Derive a domain-separated 32-byte symmetric MAC key for plausibly deniable deliberation."""
    if not isinstance(shared_secret, (bytes, bytearray)) or len(shared_secret) < 16:
        raise ValueError('shared_secret must be at least 16 bytes')
    return hashlib.sha256(b'Ziokt/deniable-session/v1\n' + session_context.encode('utf-8') + b'\n' + bytes(shared_secret)).digest()


def create_deniable_transcript(session_key: bytes, session_id: str, speaker_label: str, message: str, seq: int) -> dict:
    """Authenticate a private deliberation message using symmetric HMAC-SHA256 (plausibly deniable)."""
    body = {
        'schema': DENIABLE_SCHEMA,
        'session_id': session_id,
        'speaker_label': speaker_label,
        'message': message,
        'seq': seq,
        'non_repudiable': False,
    }
    mac = hmac.new(session_key, encoded(body), hashlib.sha256).hexdigest()
    return {'body': body, 'mac': mac}


def verify_deniable_transcript(session_key: bytes, transcript: dict) -> bool:
    """Verify a symmetric MAC transcript between session participants."""
    if not isinstance(transcript, dict) or set(transcript) != {'body', 'mac'}:
        return False
    body = transcript['body']
    if not isinstance(body, dict) or body.get('schema') != DENIABLE_SCHEMA or body.get('non_repudiable') is not False:
        return False
    expected = hmac.new(session_key, encoded(body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(transcript.get('mac', '')))


def simulate_deniable_forgery(session_key: bytes, session_id: str, claimed_speaker: str, fabricated_message: str, seq: int) -> dict:
    """Demonstrates mathematical plausible deniability: any holder of `session_key` can produce an
    indistinguishable valid MAC transcript for any claimed speaker, preventing third-party attribution."""
    return create_deniable_transcript(session_key, session_id, claimed_speaker, fabricated_message, seq)


def create_pseudonymous_vote_commitment(ballot_id: str, voter_secret_hex: str, choice: str, salt: str | None = None) -> dict:
    """Create a legacy local commitment. Eligibility and nullifier consumption are external."""
    salt_val = salt or secrets.token_hex(16)
    nullifier = hashlib.sha256(f'ziokt/vote-nullifier/v1:{ballot_id}:{voter_secret_hex}'.encode('utf-8')).hexdigest()
    commitment = hashlib.sha256(
        encoded({'schema': 'ziokt.blind-vote.v1', 'ballot_id': ballot_id, 'nullifier': nullifier, 'choice': choice, 'salt': salt_val})
    ).hexdigest()
    return {
        'schema': 'ziokt.blind-vote-commitment.v1',
        'ballot_id': ballot_id,
        'nullifier': nullifier,
        'commitment': commitment,
        'salt': salt_val,
    }


def verify_pseudonymous_vote_reveal(ballot_id: str, nullifier: str, commitment: str, choice: str, salt: str) -> bool:
    expected = hashlib.sha256(
        encoded({'schema': 'ziokt.blind-vote.v1', 'ballot_id': ballot_id, 'nullifier': nullifier, 'choice': choice, 'salt': salt})
    ).hexdigest()
    return hmac.compare_digest(expected, commitment)
