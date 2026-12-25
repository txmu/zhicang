"""Validation of portable inter-regional snapshots."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import json
import re

from ._verified_guards import admission_floor, snapshot_pinned
from .federation_policy import EXIT_CATEGORIES, HEX64, admission_identity, authority_key, exit_receipt_statement, verify_federation_proof
from .protocol import encoded
from .social_identity import digest

BUNDLE_V1 = 'ziokt.inter-regional-bundle.v1'
BUNDLE_V2 = 'ziokt.inter-regional-bundle.v2'
MAX_BUNDLE_BYTES = capacity("FEDERATION_BUNDLE_MAX_BUNDLE_BYTES", 16 * 1024 * 1024)


def parse_bundle(raw):
    """Parse legacy finite decimals while rejecting duplicate keys and deep structures."""
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError('bundle exceeds 16 MiB')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    def invalid(_):
        raise ValueError('nonfinite JSON number')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid)
        stack = [(data, 0)]
        while stack:
            value, depth = stack.pop()
            if depth > 32:
                raise ValueError('bundle nesting exceeds 32')
            if isinstance(value, dict):
                stack.extend((item, depth + 1) for item in value.values())
            elif isinstance(value, list):
                stack.extend((item, depth + 1) for item in value)
        return data
    except RecursionError as exc:
        raise ValueError('bundle nesting exceeds 32') from exc


def exact(obj, keys, label):
    if type(obj) is not dict or set(obj) != set(keys.split()):
        raise ValueError(f'invalid {label} fields')
    return obj


def identifier(value, label):
    if not isinstance(value, str) or not re.fullmatch(HEX64, value):
        raise ValueError(f'invalid {label}')
    return value


def timestamp(value):
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise ValueError('invalid SQLite timestamp')
    return value


def ordered(items, field):
    values = [item[field] for item in items]
    return values == sorted(set(values))


def validate_bundle(bundle, expected_digest):
    from .inter_community_federation import (
        INALIENABLE_RIGHTS, PROPOSAL_TYPES, UNION_MECHANISMS, normalize_union_rule,
        scope_is_permitted, validate_constitutional_clause, validate_mandates, validate_scopes,
    )
    try:
        bundle = parse_bundle(encoded(bundle))
    except (TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError('bundle must be bounded UTF-8 JSON') from exc
    schema = bundle.get('schema') if isinstance(bundle, dict) else None
    if schema not in (BUNDLE_V1, BUNDLE_V2):
        raise ValueError('unsupported union bundle schema')
    fields = 'schema union members resolutions bundle_digest'
    exact(bundle, fields + (' governance' if schema == BUNDLE_V2 else ''), 'bundle')
    identifier(expected_digest, 'independently trusted bundle digest')
    claimed = identifier(bundle['bundle_digest'], 'bundle_digest')
    if not snapshot_pinned(expected_digest, claimed, digest({k: v for k, v in bundle.items() if k != 'bundle_digest'})):
        raise ValueError('union bundle digest mismatch')

    u = exact(bundle['union'], 'union_id name category mechanism scopes mandates rule created_at', 'union')
    uid = identifier(u['union_id'], 'union ID')
    t0 = timestamp(u['created_at'])
    name, category, mechanism = u['name'], u['category'], u['mechanism']
    if not isinstance(name, str) or not 1 <= len(name) <= 128 or name.strip() != name:
        raise ValueError('invalid union name')
    if not isinstance(mechanism, str) or mechanism not in UNION_MECHANISMS or UNION_MECHANISMS[mechanism] != category:
        raise ValueError('union mechanism/category mismatch')
    if validate_scopes(u['scopes']) != u['scopes']:
        raise ValueError('noncanonical scopes')
    mandates = u['mandates']
    if not isinstance(mandates, list) or not (mandates == list(PROPOSAL_TYPES) or validate_mandates(mandates) == mandates):
        raise ValueError('noncanonical mandates')
    if type(u['rule']) is not dict or normalize_union_rule(category, u['rule']) != u['rule']:
        raise ValueError('invalid union rule')

    if not isinstance(bundle['members'], list) or len(bundle['members']) < 2:
        raise ValueError('invalid union members')
    members = {}
    governance = exact(bundle['governance'], 'electorates admissions exit_settlements', 'governance') if schema == BUNDLE_V2 else {}
    electorates = governance.get('electorates', {})
    admissions = governance.get('admissions', {})
    settlements = governance.get('exit_settlements', {})
    if (any(type(obj) is not dict for obj in (electorates, admissions, settlements))
            or schema == BUNDLE_V2 and not any(governance.values())):
        raise ValueError('invalid governance records')
    for m in bundle['members']:
        exact(m, 'community_id status joined_at exited_at', 'membership')
        cid = identifier(m['community_id'], 'member ID')
        joined = timestamp(m['joined_at'])
        if joined < t0 or (cid not in admissions and joined != t0):
            raise ValueError('invalid membership start')
        if m['status'] == 'active' and m['exited_at'] is None:
            pass
        elif m['status'] != 'exited' or timestamp(m['exited_at']) < joined:
            raise ValueError('invalid membership exit')
        members[cid] = m
    if not ordered(bundle['members'], 'community_id'):
        raise ValueError('duplicate or out-of-order members')
    founders = sorted(members.keys() - admissions.keys())
    charter = {'schema': 'ziokt.community-union-charter.v1', 'name': name, 'category': category,
               'mechanism': mechanism, 'scopes': u['scopes'], 'rule': u['rule'],
               'inalienable_rights': list(INALIENABLE_RIGHTS)}
    if mandates != list(PROPOSAL_TYPES):
        charter['mandates'] = mandates
    if len(founders) < 2 or digest({'charter': charter, 'founders': founders, 'ts': t0}) != uid:
        raise ValueError('union ID does not match charter and founders')

    resolutions = {}
    last_created = t0
    if not isinstance(bundle['resolutions'], list):
        raise ValueError('invalid resolutions')
    for r in bundle['resolutions']:
        exact(r, 'resolution_id proposer_cid proposal_type target_scope title payload voting_deadline status created_at votes', 'resolution')
        rid = identifier(r['resolution_id'], 'resolution ID')
        proposer = identifier(r['proposer_cid'], 'proposer ID')
        created, deadline = timestamp(r['created_at']), timestamp(r['voting_deadline'])
        if rid in resolutions or proposer not in members or created < last_created or not 60 <= deadline - created <= 90 * 86400:
            raise ValueError('duplicate or invalid resolution')
        last_created = created
        if r['proposal_type'] not in mandates or r['status'] not in ('open', 'passed', 'rejected'):
            raise ValueError('invalid resolution mandate or status')
        if not isinstance(r['target_scope'], str) or not scope_is_permitted(r['target_scope'], u['scopes']):
            raise ValueError('resolution exceeds scope')
        if not isinstance(r['title'], str):
            raise ValueError('invalid resolution title')
        validate_constitutional_clause(r['payload'])
        stmt = {'schema': 'ziokt.union-resolution-proposal.v1', 'union_id': uid}
        stmt.update({k: r[k] for k in ('proposer_cid', 'target_scope', 'title', 'payload')})
        if digest({'stmt': stmt, 'proposal_type': r['proposal_type'], 'ts': created}) != rid:
            raise ValueError('resolution ID does not match signed statement fields')
        seats = electorates.get(rid)
        if rid in electorates:
            if (type(seats) is not dict or proposer not in seats or not seats.keys() <= members.keys()
                    or any(not isinstance(a, str) or not re.fullmatch(HEX64, a) for a in seats.values())
                    or len(set(seats.values())) != len(seats)):
                raise ValueError('invalid frozen electorate')
            if r['proposal_type'] == 'membership_admission':
                admission_identity(dict(r, union_id=uid))
        if not isinstance(r['votes'], list):
            raise ValueError('invalid votes')
        for v in r['votes']:
            exact(v, 'community_id vote rationale cast_at', 'vote')
            cid = identifier(v['community_id'], 'voter ID')
            if (cid not in members or seats is not None and cid not in seats
                    or v['vote'] not in ('approve', 'abstain', 'object')
                    or v['rationale'] is not None and not isinstance(v['rationale'], str)
                    or timestamp(v['cast_at']) > deadline):
                raise ValueError('invalid vote')
        if not ordered(r['votes'], 'community_id'):
            raise ValueError('duplicate or out-of-order votes')
        resolutions[rid] = r
    if not electorates.keys() <= resolutions.keys() or not admissions.keys() <= members.keys() or not settlements.keys() <= members.keys():
        raise ValueError('orphan governance record')
    for cid, rid in admissions.items():
        rid = identifier(rid, 'admission resolution ID')
        row = resolutions.get(rid)
        if (not row or rid not in electorates or row['status'] != 'passed'
                or row['proposal_type'] != 'membership_admission' or row['payload']['community_id'] != cid
                or members[cid]['joined_at'] < row['created_at']
                or not admission_floor(sum(v['vote'] == 'approve' for v in row['votes']), len(electorates[rid]))):
            raise ValueError('invalid admission record')
    for rid in electorates:
        row = resolutions[rid]
        if (row['proposal_type'] == 'membership_admission' and row['status'] == 'passed'
                and admissions.get(row['payload']['community_id']) != rid):
            raise ValueError('passed admission has no membership')
    for cid, receipts in settlements.items():
        exited = members[cid]['exited_at']
        if exited is None or type(receipts) is not dict or not receipts.keys() <= set(EXIT_CATEGORIES):
            raise ValueError('invalid exit settlement')
        for category, receipt in receipts.items():
            exact(receipt, 'disposition evidence_sha256 member_proof steward_proof steward_cid', 'exit receipt')
            steward = identifier(receipt['steward_cid'], 'settlement steward ID')
            designated = u['rule'].get('exit_steward_cid')
            if steward == cid or steward not in members or designated not in (None, cid, steward):
                raise ValueError('invalid settlement steward')
            if receipt['disposition'] not in ('not_applicable', 'handled_externally'):
                raise ValueError('invalid exit disposition')
            reference = identifier(receipt['evidence_sha256'], 'exit evidence digest')
            statement = exit_receipt_statement(uid, cid, exited, category, receipt['disposition'], reference, steward)
            verify_federation_proof(statement, receipt['member_proof'])
            verify_federation_proof(statement, receipt['steward_proof'])
            if authority_key(receipt['member_proof']['identity']) == authority_key(receipt['steward_proof']['identity']):
                raise ValueError('exit receipt signers must be independent')
    return bundle
