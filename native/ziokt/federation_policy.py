"""Portable policy statements for inter-regional governance."""
import re

from .federated_declaration import verify_declaration_proof
from .social_identity import digest

HEX64 = r'[a-f0-9]{64}'
EXIT_CATEGORIES = ('common_assets', 'outstanding_obligations', 'native_access')


def verify_federation_proof(statement, proof):
    try:
        return verify_declaration_proof(statement, proof)
    except (TypeError, KeyError) as exc:
        raise ValueError('invalid federation signature proof') from exc


def authority_key(identity):
    return digest({'algorithm': identity['algorithm'], 'public_key': identity['public_key']})


def admission_statement(union_id, community_id, proposer_cid, title, created_at, voting_deadline):
    return {
        'schema': 'ziokt.union-admission-consent.v1',
        'union_id': union_id,
        'community_id': community_id,
        'proposer_cid': proposer_cid,
        'title': title,
        'created_at': created_at,
        'voting_deadline': voting_deadline,
    }


def admission_identity(resolution):
    payload = resolution['payload']
    if set(payload) != {'community_id', 'proof'}:
        raise ValueError('membership admission requires community_id and signed applicant consent')
    cid = payload['community_id']
    if not isinstance(cid, str) or not re.fullmatch(HEX64, cid):
        raise ValueError('invalid admission community ID')
    statement = admission_statement(
        resolution['union_id'], cid, resolution['proposer_cid'], resolution['title'],
        resolution['created_at'], resolution['voting_deadline'],
    )
    return cid, verify_federation_proof(statement, payload['proof'])


def exit_receipt_statement(union_id, community_id, exited_at, category, disposition, evidence_sha256, steward_cid):
    return {
        'schema': 'ziokt.union-exit-receipt.v1',
        'union_id': union_id,
        'community_id': community_id,
        'exited_at': exited_at,
        'category': category,
        'disposition': disposition,
        'evidence_sha256': evidence_sha256,
        'steward_cid': steward_cid,
    }
