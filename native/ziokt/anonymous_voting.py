"""Anonymous ballot messages and SQLite-backed commit, reveal and audit."""

from collections.abc import Iterable
from contextlib import contextmanager
import hmac
import json
import secrets
import sqlite3
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from .anonymous_credentials import (
    blind_message, canonical_hex, finalize_signature, issuer_public_key, load_issuer_public_key,
    sign_blinded, verify_signature,
)
from .federated_declaration import verify_declaration_proof
from .protocol import encoded, strict_json
from .social_identity import digest

MANIFEST = 'ziokt.anonymous-ballot.v1'
ENROLL = 'ziokt.anonymous-enrollment.v1'
TOKEN = 'ziokt.anonymous-credential.v1'
COMMIT = 'ziokt.anonymous-commit.v1'
REVEAL = 'ziokt.anonymous-reveal.v1'
AUDIT = 'ziokt.anonymous-audit.v1'
SECRET = 'ziokt.anonymous-voter-state.v1'
CHOICES = ('yes', 'no', 'abstain', 'block')
MAX_ELECTORATE = 100_000
MODES = ('direct_democracy', 'representative_council', 'sortition_jury',
         'consensus_with_fallback', 'quadratic_voting')
WINDOWS = ('enrollment_window_seconds', 'commit_window_seconds', 'reveal_window_seconds')

SCHEMA = '''
    CREATE TABLE IF NOT EXISTS anonymous_elections (
        ballot_id TEXT PRIMARY KEY REFERENCES democracy_ballots(ballot_id),
        manifest_json TEXT NOT NULL,
        issuer_key TEXT NOT NULL UNIQUE,
        issued_count INTEGER NOT NULL DEFAULT 0,
        committed_count INTEGER NOT NULL DEFAULT 0,
        canceled INTEGER NOT NULL DEFAULT 0,
        final_json TEXT,
        role TEXT NOT NULL CHECK(role IN ('combined', 'issuer', 'tally'))
    );
    CREATE TABLE IF NOT EXISTS anonymous_electors (
        ballot_id TEXT NOT NULL REFERENCES anonymous_elections(ballot_id),
        member_id TEXT NOT NULL,
        request_digest TEXT,
        blind_signature TEXT,
        PRIMARY KEY (ballot_id, member_id),
        UNIQUE (ballot_id, request_digest)
    );
    CREATE TABLE IF NOT EXISTS anonymous_votes (
        ballot_id TEXT NOT NULL REFERENCES anonymous_elections(ballot_id),
        nullifier TEXT NOT NULL,
        commit_json TEXT NOT NULL,
        reveal_json TEXT,
        PRIMARY KEY (ballot_id, nullifier)
    );
'''


@contextmanager
def transaction(db: sqlite3.Connection):
    """Serialize writes even across independent engine instances."""
    with db:
        db.execute('BEGIN IMMEDIATE')
        yield


def validate_anonymous_rule(rule: dict) -> None:
    privacy = rule.get('ballot_privacy', 'public')
    if privacy not in ('public', 'anonymous'):
        raise ValueError('ballot_privacy must be public or anonymous')
    if privacy == 'anonymous':
        if rule.get('mode') not in MODES:
            raise ValueError('this democracy mode does not support anonymous ballots')
        common_fields = {'mode', 'ballot_privacy', 'quorum_pct', 'pass_threshold_pct', *WINDOWS}
        mode_fields = {
            'representative_council': {'term_days', 'recall_threshold_pct', 'require_term'},
            'sortition_jury': {'panel_size'},
            'consensus_with_fallback': {'fallback_supermajority_pct'},
            'quadratic_voting': {'voice_credits_per_member'},
        }
        if set(rule) - common_fields - mode_fields.get(rule['mode'], set()):
            raise ValueError('unknown anonymous charter rule field')
        for rate in ('quorum_pct', 'pass_threshold_pct', 'recall_threshold_pct', 'fallback_supermajority_pct'):
            if rate in rule and type(rule[rate]) is not int:
                raise ValueError(f'{rate} must use whole percentages for anonymous ballots')
        for window in WINDOWS:
            seconds = rule.get(window)
            if type(seconds) is not int or not 60 <= seconds <= 90 * 86400:
                raise ValueError(f'{window} must be 60 seconds to 90 days')


def _shape(obj: dict, schema: str, *fields: str) -> None:
    if not isinstance(obj, dict) or set(obj) != {'schema', *fields} or obj.get('schema') != schema:
        raise ValueError(f'exact {schema} schema required')


def _phase(manifest: dict, now: int) -> str:
    if now < manifest['created_at']:
        return 'scheduled'
    for phase, deadline in (('enrollment', 'enrollment_deadline'), ('commit', 'commit_deadline'),
                            ('reveal', 'reveal_deadline')):
        if now < manifest[deadline]:
            return phase
    return 'closed'


def _issuer(manifest: dict):
    _shape(manifest, MANIFEST, 'ballot_id', 'community_id', 'category', 'title', 'rule', 'seed',
           'electorate_digest', 'eligible_count', 'issuer_key', 'created_at', 'enrollment_deadline', 'payload',
           'commit_deadline', 'reveal_deadline')
    for name in ('ballot_id', 'electorate_digest'):
        canonical_hex(manifest[name], 32, name)
    for name, limit in (('community_id', 256), ('category', 64), ('title', 512), ('seed', 256)):
        value = manifest[name]
        if not isinstance(value, str) or not 1 <= len(value.encode('utf-8')) <= limit:
            raise ValueError(f'invalid anonymous ballot {name}')
    if manifest['payload'] is not None:
        if not isinstance(manifest['payload'], dict):
            raise ValueError('anonymous ballot payload must be a JSON object')
        strict_json(encoded(manifest['payload']), 16384)
    count = manifest['eligible_count']
    if type(count) is not int or not 1 <= count <= MAX_ELECTORATE:
        raise ValueError('invalid anonymous ballot electorate size')
    from .constitutional_democracy import validate_democracy_mode_rule
    rule = manifest['rule']
    validate_democracy_mode_rule(rule)
    if rule.get('ballot_privacy') != 'anonymous':
        raise ValueError('anonymous ballot rule required')
    start = manifest['created_at']
    if type(start) is not int or not 0 <= start <= 2**53 - 1:
        raise ValueError('invalid anonymous ballot start')
    for duration, name in zip(WINDOWS, ('enrollment_deadline', 'commit_deadline', 'reveal_deadline')):
        start += rule[duration]
        if type(manifest[name]) is not int or manifest[name] != start:
            raise ValueError('anonymous ballot deadlines do not match charter')
    strict_json(encoded(manifest), 32768)
    return load_issuer_public_key(manifest['issuer_key'])


def _token_message(manifest: dict, voter_key: str, randomizer: str) -> bytes:
    canonical_hex(voter_key, 32, 'ballot voter public key')
    prefix = canonical_hex(randomizer, 32, 'credential randomizer')
    return prefix + encoded({
        'schema': TOKEN, 'manifest_digest': digest(manifest), 'voter_key': voter_key,
    })


def _opening(rule: dict, choice: str, weight_units: int) -> None:
    if choice not in CHOICES:
        raise ValueError('invalid anonymous ballot choice')
    limit = rule.get('voice_credits_per_member', 100) if rule['mode'] == 'quadratic_voting' else 1
    if type(weight_units) is not int or not 1 <= weight_units <= 100 or weight_units ** 2 > limit:
        raise ValueError('invalid anonymous ballot vote weight')


def prepare_anonymous_vote(manifest: dict, choice: str, weight_units: int = 1) -> tuple[dict, str]:
    """Return private voter state and the sole value sent for anonymous credential issuance."""
    key = _issuer(manifest)
    _opening(manifest['rule'], choice, weight_units)
    voter = ed25519.Ed25519PrivateKey.generate()
    randomizer = secrets.token_hex(32)
    prepared = _token_message(manifest, voter.public_key().public_bytes_raw().hex(), randomizer)
    blinded, inverse = blind_message(key, prepared)
    state = {
        'schema': SECRET, 'manifest_digest': digest(manifest), 'voter_secret_hex': voter.private_bytes_raw().hex(),
        'randomizer': randomizer, 'unblinder': inverse.hex(), 'choice': choice,
        'weight_units': weight_units, 'salt': secrets.token_hex(32),
    }
    return state, blinded.hex()


def anonymous_enrollment_statement(manifest: dict, member_id: str, blinded_request: str) -> dict:
    """The member signs this with their existing membership key and sends it only to the issuer."""
    key = _issuer(manifest)
    canonical_hex(member_id, 32, 'member ID')
    canonical_hex(blinded_request, key.key_size // 8, 'blinded credential request')
    return {'schema': ENROLL, 'manifest_digest': digest(manifest),
            'member_id': member_id, 'blinded_request': blinded_request}


def finish_anonymous_vote(manifest: dict, private_state: dict, blind_signature: str) -> tuple[dict, dict]:
    """Unblind locally and derive two independently publishable messages for their respective phases."""
    key = _issuer(manifest)
    _shape(private_state, SECRET, 'manifest_digest', 'voter_secret_hex', 'randomizer', 'unblinder',
           'choice', 'weight_units', 'salt')
    if private_state['manifest_digest'] != digest(manifest):
        raise ValueError('anonymous voter state belongs to another ballot')
    voter = ed25519.Ed25519PrivateKey.from_private_bytes(
        canonical_hex(private_state['voter_secret_hex'], 32, 'voter secret')
    )
    voter_key = voter.public_key().public_bytes_raw().hex()
    randomizer = private_state['randomizer']
    size = key.key_size // 8
    credential = finalize_signature(
        key, _token_message(manifest, voter_key, randomizer),
        canonical_hex(blind_signature, size, 'blinded signature'),
        canonical_hex(private_state['unblinder'], size, 'credential unblinder'),
    )
    ballot_id = manifest['ballot_id']
    nullifier = _nullifier(ballot_id, voter_key)
    reveal = {'schema': REVEAL, 'ballot_id': ballot_id, 'nullifier': nullifier,
              **{name: private_state[name] for name in ('choice', 'weight_units', 'salt')}}
    _opening(manifest['rule'], reveal['choice'], reveal['weight_units'])
    canonical_hex(reveal['salt'], 32, 'vote salt')
    commit = {
        'schema': COMMIT, 'ballot_id': ballot_id, 'nullifier': nullifier,
        'credential': {'voter_key': voter_key, 'randomizer': randomizer, 'signature': credential.hex()},
        'commitment': digest(reveal),
    }
    return dict(commit, proof=voter.sign(encoded(commit)).hex()), reveal


def _nullifier(ballot_id: str, voter_key: str) -> str:
    return digest({'schema': 'ziokt.anonymous-nullifier.v1', 'ballot_id': ballot_id, 'voter_key': voter_key})


def _verify_commit(manifest: dict, key, commit: dict) -> None:
    _shape(commit, COMMIT, 'ballot_id', 'nullifier', 'credential', 'commitment', 'proof')
    credential = commit['credential']
    if not isinstance(credential, dict) or set(credential) != {'voter_key', 'randomizer', 'signature'}:
        raise ValueError('exact anonymous ballot credential fields required')
    voter_key = credential['voter_key']
    prepared = _token_message(manifest, voter_key, credential['randomizer'])
    if commit['ballot_id'] != manifest['ballot_id'] or commit['nullifier'] != _nullifier(manifest['ballot_id'], voter_key):
        raise ValueError('anonymous commitment ballot or nullifier mismatch')
    canonical_hex(commit['commitment'], 32, 'vote commitment')
    verify_signature(key, prepared, canonical_hex(credential['signature'], key.key_size // 8, 'credential signature'))
    proof = canonical_hex(commit['proof'], 64, 'commitment proof')
    try:
        signable = {name: value for name, value in commit.items() if name != 'proof'}
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(voter_key)).verify(proof, encoded(signable))
    except InvalidSignature as exc:
        raise ValueError('invalid anonymous commitment proof') from exc


def _verify_reveal(manifest: dict, commit: dict, reveal: dict) -> None:
    _shape(reveal, REVEAL, 'ballot_id', 'nullifier', 'choice', 'weight_units', 'salt')
    _opening(manifest['rule'], reveal['choice'], reveal['weight_units'])
    canonical_hex(reveal['salt'], 32, 'vote salt')
    if reveal['ballot_id'] != commit['ballot_id'] or reveal['nullifier'] != commit['nullifier']:
        raise ValueError('anonymous reveal belongs to another commitment')
    if not hmac.compare_digest(digest(reveal), commit['commitment']):
        raise ValueError('anonymous reveal does not match commitment')


def electorate_digest(member_ids: Iterable[str]) -> str:
    """Hash the frozen electorate, allowing an authorized roster auditor to check it."""
    return digest({'schema': 'ziokt.anonymous-electorate.v1', 'member_ids': sorted(set(member_ids))})


def verify_anonymous_audit(expected_manifest: dict, audit: dict) -> dict:
    """Recompute a final tally against a manifest retained before voting."""
    key = _issuer(expected_manifest)
    _shape(audit, AUDIT, 'manifest', 'issued_count', 'votes', 'result')
    if audit['manifest'] != expected_manifest:
        raise ValueError('anonymous audit manifest differs from pinned manifest')
    count = audit['issued_count']
    votes = audit['votes']
    max_votes = expected_manifest['eligible_count']
    if count is not None and (type(count) is not int or not 0 <= count <= max_votes):
        raise ValueError('anonymous audit has an invalid issuance count')
    if not isinstance(votes, list) or len(votes) > (max_votes if count is None else count):
        raise ValueError('anonymous audit exceeds electorate or issued credential count')
    used, openings = set(), []
    for row in votes:
        if not isinstance(row, dict) or set(row) != {'commit', 'reveal'}:
            raise ValueError('invalid anonymous audit record')
        commit, reveal = row['commit'], row['reveal']
        _verify_commit(expected_manifest, key, commit)
        if commit['nullifier'] in used:
            raise ValueError('duplicate anonymous audit nullifier')
        used.add(commit['nullifier'])
        if reveal is not None:
            _verify_reveal(expected_manifest, commit, reveal)
            openings.append((reveal['choice'], reveal['weight_units']))
    result = _tally(expected_manifest, len(votes), openings)
    if encoded(audit['result']) != encoded(result):
        raise ValueError('anonymous audit tally mismatch')
    return result


def _tally(manifest: dict, committed: int, opened: list[tuple[str, int]]) -> dict:
    from .constitutional_democracy import tally_effective_votes
    return dict(tally_effective_votes(manifest['ballot_id'], manifest['rule'], manifest['eligible_count'], opened),
                ballot_privacy='anonymous', committed_count=committed, unrevealed_count=committed - len(opened))


class AnonymousBallots:
    """Store managed by the constitutional engine and called under its connection lock."""

    def __init__(self, db: sqlite3.Connection):
        self.db = db
        db.executescript(SCHEMA)

    def open(self, ballot_id, community_id, category, title, rule, seed, issuer_key, now, members, payload, *, issuer_only=False):
        if not 1 <= len(members) <= MAX_ELECTORATE:
            raise ValueError('anonymous electorate must contain 1 to 100000 eligible members')
        enrollment, commit, reveal = (rule[name] for name in WINDOWS)
        manifest = {
            'schema': MANIFEST, 'ballot_id': ballot_id, 'community_id': community_id, 'category': category,
            'title': title, 'rule': rule, 'seed': seed, 'electorate_digest': electorate_digest(members),
            'eligible_count': len(members), 'issuer_key': issuer_key, 'created_at': now, 'payload': payload,
            'enrollment_deadline': now + enrollment, 'commit_deadline': now + enrollment + commit,
            'reveal_deadline': now + enrollment + commit + reveal,
        }
        self._store_manifest(manifest, 'issuer' if issuer_only else 'combined')
        self.db.executemany('INSERT INTO anonymous_electors (ballot_id, member_id) VALUES (?,?)',
                            ((ballot_id, member_id) for member_id in members))
        return manifest

    def _store_manifest(self, manifest, role):
        _issuer(manifest)
        issuer_key = manifest['issuer_key']
        if self.db.execute('SELECT 1 FROM anonymous_elections WHERE issuer_key=?', (issuer_key,)).fetchone():
            raise ValueError('anonymous ballot issuer key already used')
        self.db.execute(
            'INSERT INTO anonymous_elections (ballot_id, manifest_json, issuer_key, role) VALUES (?,?,?,?)',
            (manifest['ballot_id'], encoded(manifest).decode(), issuer_key, role),
        )

    def adopt_tally(self, manifest):
        # This method receives a manifest pinned by the tally operator, not arbitrary input from voters.
        _issuer(manifest)
        ballot_id = manifest['ballot_id']
        existing = self.db.execute('SELECT manifest_json, role FROM anonymous_elections WHERE ballot_id=?',
                                   (ballot_id,)).fetchone()
        if existing is not None:
            if existing != (encoded(manifest).decode(), 'tally'):
                raise ValueError('anonymous ballot already has a different pinned manifest or role')
            return manifest
        rule = manifest['rule']
        self.db.execute(
            "INSERT INTO democracy_ballots VALUES (?,?,?,?,?,?,?,'open',?)",
            (ballot_id, manifest['community_id'], manifest['category'], manifest['title'], rule['mode'],
             encoded(rule).decode(), manifest['seed'], manifest['created_at']),
        )
        self._store_manifest(manifest, 'tally')
        return manifest

    def _load(self, ballot_id):
        row = self.db.execute(
            'SELECT manifest_json, issued_count, committed_count, canceled, final_json, role '
            'FROM anonymous_elections WHERE ballot_id=?', (ballot_id,),
        ).fetchone()
        if not row:
            raise ValueError('unknown anonymous ballot')
        manifest, issued, committed, canceled, final, role = row
        return json.loads(manifest), None if role == 'tally' else issued, committed, canceled, final, role

    def manifest(self, ballot_id):
        return self._load(ballot_id)[0]

    def cancel(self, ballot_id):
        _, _, _, canceled, final, _ = self._load(ballot_id)
        if final is not None:
            raise ValueError('finalized anonymous ballot cannot be canceled')
        if not canceled:
            self.db.execute('UPDATE anonymous_elections SET canceled=1 WHERE ballot_id=?', (ballot_id,))
            self.db.execute("UPDATE democracy_ballots SET status='rejected' WHERE ballot_id=?", (ballot_id,))
        return {'ballot_id': ballot_id, 'status': 'canceled'}

    def issue(self, ballot_id, member_id, blinded_request, proof, private_key, now):
        manifest, _, _, canceled, final, role = self._load(ballot_id)
        if role == 'tally':
            raise ValueError('tally-only database does not issue credentials')
        if canceled or final is not None or _phase(manifest, now) not in ('enrollment', 'commit'):
            raise ValueError('anonymous enrollment is closed')
        statement = anonymous_enrollment_statement(manifest, member_id, blinded_request)
        if verify_declaration_proof(statement, proof) != member_id:
            raise ValueError('anonymous enrollment must be signed by the eligible member')
        row = self.db.execute(
            'SELECT request_digest, blind_signature FROM anonymous_electors '
            'WHERE ballot_id=? AND member_id=?', (ballot_id, member_id),
        ).fetchone()
        if row is None:
            raise ValueError('member absent from frozen electorate')
        request_digest = digest(blinded_request)
        if row[0] is not None:
            if hmac.compare_digest(row[0], request_digest):
                return {'ballot_id': ballot_id, 'blind_signature': row[1]}
            raise ValueError('member already issued one anonymous credential')
        if _phase(manifest, now) != 'enrollment':
            raise ValueError('anonymous enrollment is closed')
        if not self.db.execute(
            "SELECT 1 FROM community_members WHERE community_id=? AND member_id=? AND status='active'",
            (manifest['community_id'], member_id),
        ).fetchone():
            raise ValueError('only active members on the electorate snapshot may enroll')
        if issuer_public_key(private_key) != manifest['issuer_key']:
            raise ValueError('issuer key does not match ballot manifest')
        if self.db.execute(
            'SELECT 1 FROM anonymous_electors WHERE ballot_id=? AND request_digest=?', (ballot_id, request_digest),
        ).fetchone():
            raise ValueError('blinded credential request already used')
        signed = sign_blinded(private_key, bytes.fromhex(blinded_request)).hex()
        self.db.execute(
            'UPDATE anonymous_electors SET request_digest=?, blind_signature=? WHERE ballot_id=? AND member_id=?',
            (request_digest, signed, ballot_id, member_id),
        )
        self.db.execute('UPDATE anonymous_elections SET issued_count=issued_count+1 WHERE ballot_id=?', (ballot_id,))
        return {'ballot_id': ballot_id, 'blind_signature': signed}

    def commit(self, ballot_id, commit, now):
        manifest, issued, committed, canceled, final, role = self._load(ballot_id)
        if role == 'issuer':
            raise ValueError('issuer-only database does not accept ballots')
        if canceled or final is not None or _phase(manifest, now) != 'commit':
            raise ValueError('anonymous commitment phase is closed')
        _verify_commit(manifest, _issuer(manifest), commit)
        nullifier = commit['nullifier']
        wire = encoded(commit).decode()
        prior = self.db.execute(
            'SELECT commit_json FROM anonymous_votes WHERE ballot_id=? AND nullifier=?', (ballot_id, nullifier),
        ).fetchone()
        if prior is not None:
            if prior[0] != wire:
                raise ValueError('anonymous ballot nullifier already used')
            return {'ballot_id': ballot_id, 'nullifier': nullifier, 'status': 'committed'}
        if committed >= (manifest['eligible_count'] if issued is None else issued):
            raise ValueError('anonymous ballot credential count exhausted')
        self.db.execute('INSERT INTO anonymous_votes VALUES (?,?,?,NULL)', (ballot_id, nullifier, wire))
        self.db.execute('UPDATE anonymous_elections SET committed_count=committed_count+1 WHERE ballot_id=?', (ballot_id,))
        return {'ballot_id': ballot_id, 'nullifier': nullifier, 'status': 'committed'}

    def reveal(self, ballot_id, reveal, now):
        manifest, _, _, canceled, final, role = self._load(ballot_id)
        if role == 'issuer':
            raise ValueError('issuer-only database does not accept ballots')
        if canceled or final is not None or _phase(manifest, now) != 'reveal':
            raise ValueError('anonymous reveal phase is closed')
        _shape(reveal, REVEAL, 'ballot_id', 'nullifier', 'choice', 'weight_units', 'salt')
        nullifier = reveal['nullifier']
        canonical_hex(nullifier, 32, 'nullifier')
        row = self.db.execute(
            'SELECT commit_json, reveal_json FROM anonymous_votes WHERE ballot_id=? AND nullifier=?',
            (ballot_id, nullifier),
        ).fetchone()
        if row is None:
            raise ValueError('no accepted anonymous commitment')
        _verify_reveal(manifest, json.loads(row[0]), reveal)
        if row[1] is None:
            self.db.execute('UPDATE anonymous_votes SET reveal_json=? WHERE ballot_id=? AND nullifier=?',
                            (encoded(reveal).decode(), ballot_id, nullifier))
        return {'ballot_id': ballot_id, 'nullifier': nullifier, 'status': 'revealed'}

    def tally(self, ballot_id, now):
        manifest, issued, committed, canceled, final, role = self._load(ballot_id)
        if role == 'issuer':
            raise ValueError('issuer-only database does not tally ballots')
        if canceled:
            raise ValueError('anonymous ballot canceled')
        if final is not None:
            return json.loads(final)
        if _phase(manifest, now) != 'closed':
            raise ValueError('anonymous reveal deadline has not passed')
        votes = self._votes(ballot_id)
        openings = [(r['reveal']['choice'], r['reveal']['weight_units']) for r in votes if r['reveal'] is not None]
        result = _tally(manifest, committed, openings)
        verify_anonymous_audit(manifest, {'schema': AUDIT, 'manifest': manifest, 'issued_count': issued,
                                         'votes': votes, 'result': result})
        self.db.execute('UPDATE anonymous_elections SET final_json=? WHERE ballot_id=?',
                        (encoded(result).decode(), ballot_id))
        self.db.execute('UPDATE democracy_ballots SET status=? WHERE ballot_id=?',
                        (result['status'], ballot_id))
        return result

    def _votes(self, ballot_id):
        return [{'commit': json.loads(c), 'reveal': json.loads(r) if r is not None else None}
                for c, r in self.db.execute(
                    'SELECT commit_json, reveal_json FROM anonymous_votes WHERE ballot_id=? ORDER BY nullifier',
                    (ballot_id,),
                )]

    def audit(self, ballot_id):
        manifest, issued, _, _, final, _ = self._load(ballot_id)
        if final is None:
            raise ValueError('anonymous audit requires finalized tally')
        return {'schema': AUDIT, 'manifest': manifest, 'issued_count': issued,
                'votes': self._votes(ballot_id), 'result': json.loads(final)}


def current_time(now: int | None) -> int:
    if now is None:
        return int(time.time())
    if type(now) is not int or now < 0:
        raise ValueError('nonnegative integer server time required')
    return now
