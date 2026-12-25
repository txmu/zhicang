"""Proof of possession linking one pre-existing Ed25519 identity to one scoped PQ credential."""
from .pq_policy import digest, identifier, require, verify
from .protocol import encoded


def statement(policy, scope, legacy_public, credential, reference):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    require(isinstance(legacy_public, Ed25519PublicKey), 'legacy Ed25519 key required')
    require(policy.network == credential.network and scope == credential.scope, 'scope or network mismatch')
    return b'Ziokt/Legacy-PQ-Binding/v1\0' + encoded({
        'network': policy.network, 'scope': scope, 'legacy': digest(legacy_public.public_bytes_raw()),
        'credential': credential.id, 'historical_reference': identifier(reference),
    })


def verify_binding(policy, scope, legacy_public, legacy_pin, credential, reference, legacy_signature, pq_proof, *, now=None):
    from cryptography.exceptions import InvalidSignature
    msg = statement(policy, scope, legacy_public, credential, reference)
    require(digest(legacy_public.public_bytes_raw()) == legacy_pin, 'legacy identity is not pinned')
    try:
        legacy_public.verify(legacy_signature, msg)
    except InvalidSignature as error:
        raise ValueError('legacy identity binding signature rejected') from error
    return verify(policy, credential, 'bind-legacy', msg, pq_proof, expected_scope=scope, now=now)
