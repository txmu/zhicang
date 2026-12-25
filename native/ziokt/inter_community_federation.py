from __future__ import annotations
"""Inter-Regional Organization Engine: Inter-Community & Super-Community Federation.

Unifies Inter-Community (`inter_community`, unanimous no-objection) and Super-Community
(`super_community`, majority rule) under the formal Inter-Regional Organization (区际组织) model:
  1. `inter_community` (社区间组织 — 全社区无反对制):
       - Mechanisms: `inter_community_compact`, `shared_resource_pool`, `mutual_defense_and_audit`.
       - ANY single `object` immediately vetoes (`rejected`).
       - Passing (`passed`) requires `objections == 0`, `approvals >= min_approvals`, AND either:
         * ALL active member communities have voted (`len(votes) == len(active_cids)`), OR
         * `now >= voting_deadline` (full objection window elapsed — prevents premature tally!).
  2. `super_community` (超社区组织 — 多数决):
       - Mechanisms: `super_community_federation`, `federated_standards_council`, `joint_treasury_grant_board`.
       - Passing requires `quorum_pct` and `pass_threshold_pct` (default > 50% of decisive votes).
       - Prevents premature tally: before `voting_deadline`, may finalize ONLY if all active members
         have voted OR mathematical early certainty is achieved (remaining unvoted communities cannot flip outcome).
  3. Formal Mandates & 6 Proposal Types (`PROPOSAL_TYPES`):
       - `policy_standard`, `resource_allocation`, `membership_admission`, `mutual_audit_review`,
         `charter_amendment`, `bridge_governance_dispatch`.
  4. Censorship-Resistant Portable Bundle Export/Import (`export_union_bundle` / `import_union_bundle`):
       - Restores a digest-pinned snapshot or applies a quorum-signed replica checkpoint.
       - New proposals freeze a one-community-one-vote electorate. Admissions require
         applicant consent, two independent approvals and a two-thirds electorate floor.
"""
import fnmatch
import json
from pathlib import Path
import re
import sqlite3
import threading
import time

from ._verified_guards import admission_floor, exit_receipts_complete, replica_can_advance, snapshot_installable
from .anonymous_voting import transaction
from .constitutional_democracy import (
    INALIENABLE_RIGHTS,
    validate_constitutional_clause,
)
from .federated_declaration import (
    DeclarationRegistry,
    verify_declaration_proof,
)
from .federation_bundle import BUNDLE_V1, BUNDLE_V2, validate_bundle
from .federation_policy import EXIT_CATEGORIES, HEX64, admission_identity, authority_key, exit_receipt_statement, verify_federation_proof
from .federation_replica import GENESIS, check_snapshot_transition, validate_checkpoint
from .social_identity import digest
from .protocol import encoded

UNION_CATEGORIES = ('inter_community', 'super_community')

UNION_MECHANISMS = {
    # Inter-community (unanimous no-objection)
    'inter_community_compact': 'inter_community',
    'shared_resource_pool': 'inter_community',
    'mutual_defense_and_audit': 'inter_community',
    # Super-community (majority rule)
    'super_community_federation': 'super_community',
    'federated_standards_council': 'super_community',
    'joint_treasury_grant_board': 'super_community',
}

PROPOSAL_TYPES = (
    'policy_standard',
    'resource_allocation',
    'membership_admission',
    'mutual_audit_review',
    'charter_amendment',
    'bridge_governance_dispatch',
)

DEFAULT_VOTING_WINDOW_SECONDS = 72 * 3600


def validate_scopes(scopes: list[str]) -> list[str]:
    if not isinstance(scopes, list) or not (1 <= len(scopes) <= 64):
        raise ValueError('scope must be a non-empty list of 1..64 scope patterns')
    cleaned = []
    for s in scopes:
        if not isinstance(s, str) or not re.fullmatch(r'[A-Za-z0-9._:*#/@-]{1,128}', s):
            raise ValueError(f'invalid scope pattern: {s!r}')
        cleaned.append(s)
    return sorted(set(cleaned))


def validate_mandates(mandates: list[str] | None) -> list[str]:
    if mandates is None:
        return list(PROPOSAL_TYPES)
    if not isinstance(mandates, list) or not (1 <= len(mandates) <= len(PROPOSAL_TYPES)):
        raise ValueError('mandates must be a non-empty subset of PROPOSAL_TYPES')
    for m in mandates:
        if m not in PROPOSAL_TYPES:
            raise ValueError(f'unsupported inter-regional mandate/proposal_type: {m}')
    return sorted(set(mandates))


def scope_is_permitted(target_scope: str, allowed_scopes: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(target_scope, pat) for pat in allowed_scopes)


def normalize_union_rule(category: str, rule: dict | None) -> dict:
    rule_cfg = dict(rule or {})
    validate_constitutional_clause(rule_cfg)

    if category == 'inter_community':
        rule_cfg.setdefault('min_approvals', 1)
        rule_cfg.setdefault('decision_rule', 'unanimous_no_objection')
        if type(rule_cfg['min_approvals']) is not int or rule_cfg['min_approvals'] < 1:
            raise ValueError('min_approvals must be integer >= 1')
    else:
        rule_cfg.setdefault('quorum_pct', 50)
        rule_cfg.setdefault('pass_threshold_pct', 50)
        rule_cfg.setdefault('decision_rule', 'majority')
        try:
            quorum = float(rule_cfg['quorum_pct'])
            threshold = float(rule_cfg['pass_threshold_pct'])
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError('quorum and threshold must be numeric') from exc
        if not 0 < quorum <= 100:
            raise ValueError('quorum_pct must be in (0, 100]')
        if not 50 <= threshold <= 100:
            raise ValueError('pass_threshold_pct must be in [50, 100]')
    steward = rule_cfg.get('exit_steward_cid')
    if steward is not None and (not isinstance(steward, str) or not re.fullmatch(HEX64, steward)):
        raise ValueError('exit_steward_cid must be a community ID')
    return rule_cfg


class InterCommunityFederationEngine:
    """SQLite-backed engine for Inter-Regional Organizations (Inter-Community & Super-Community)."""

    def __init__(self, db_path: Path | str, declaration_registry: DeclarationRegistry):
        self.registry = declaration_registry
        path = Path(db_path)
        from .governance_guard import guard_database
        guard_database(path)
        if path.is_symlink():
            raise ValueError('federation union database path must not be a symlink')
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=15, check_same_thread=False)
        path.chmod(0o600)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.lock = threading.RLock()
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS community_unions (
                union_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL CHECK(category IN ('inter_community', 'super_community')),
                mechanism TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                mandates_json TEXT NOT NULL,
                rule_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS union_memberships (
                union_id TEXT NOT NULL,
                community_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'exited')),
                joined_at INTEGER NOT NULL,
                exited_at INTEGER,
                PRIMARY KEY (union_id, community_id)
            );
            CREATE TABLE IF NOT EXISTS union_resolutions (
                resolution_id TEXT PRIMARY KEY,
                union_id TEXT NOT NULL,
                proposer_cid TEXT NOT NULL,
                proposal_type TEXT NOT NULL,
                target_scope TEXT NOT NULL,
                title TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                voting_deadline INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('open', 'passed', 'rejected')),
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS union_votes (
                resolution_id TEXT NOT NULL,
                community_id TEXT NOT NULL,
                vote TEXT NOT NULL CHECK(vote IN ('approve', 'abstain', 'object')),
                rationale TEXT,
                cast_at INTEGER NOT NULL,
                PRIMARY KEY (resolution_id, community_id)
            );
            CREATE TABLE IF NOT EXISTS union_signed_votes (
                resolution_id TEXT NOT NULL,
                community_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                statement_json TEXT NOT NULL,
                proof_json TEXT NOT NULL,
                cast_at INTEGER NOT NULL,
                rationale TEXT NOT NULL,
                PRIMARY KEY (resolution_id, community_id, revision)
            );
            CREATE TABLE IF NOT EXISTS union_electorates (
                resolution_id TEXT PRIMARY KEY,
                seats_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS union_admissions (
                union_id TEXT NOT NULL,
                community_id TEXT NOT NULL,
                resolution_id TEXT NOT NULL UNIQUE,
                PRIMARY KEY (union_id, community_id)
            );
            CREATE TABLE IF NOT EXISTS union_exit_settlements (
                union_id TEXT NOT NULL,
                community_id TEXT NOT NULL,
                receipts_json TEXT NOT NULL,
                PRIMARY KEY (union_id, community_id)
            );
            CREATE TABLE IF NOT EXISTS union_replica_heads (
                union_id TEXT PRIMARY KEY,
                trust_digest TEXT NOT NULL,
                height INTEGER NOT NULL,
                checkpoint_digest TEXT NOT NULL,
                bundle_digest TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_union_members_status ON union_memberships(union_id, status);
            CREATE INDEX IF NOT EXISTS idx_union_resolutions_union ON union_resolutions(union_id, status);
        ''')

    def close(self) -> None:
        self.db.close()

    def _require_authoring_union(self, union_id):
        if self.db.execute('SELECT 1 FROM union_replica_heads WHERE union_id=?', (union_id,)).fetchone():
            raise ValueError('checkpoint replica is read-only; submit the action to an authoring node')

    def _require_active_community(self, community_id: str, now_ts: int) -> dict:
        decl = self.registry.get(community_id, now=now_ts)
        if not decl or decl['state'] != 'active':
            raise ValueError(f'community {community_id} is not active')
        return decl

    def create_union(
        self,
        name: str,
        mechanism: str,
        scopes: list[str],
        founding_members: list[dict],
        rule: dict | None = None,
        mandates: list[str] | None = None,
        now: int | None = None,
    ) -> dict:
        """Create an Inter-Regional Organization (`inter_community` or `super_community`) with custom `scopes` & `mandates`."""
        if not isinstance(name, str) or not (1 <= len(name.strip()) <= 128):
            raise ValueError('bounded union name required')
        if mechanism not in UNION_MECHANISMS:
            raise ValueError(f'unsupported union mechanism: {mechanism}')
        category = UNION_MECHANISMS[mechanism]
        norm_scopes = validate_scopes(scopes)
        norm_mandates = validate_mandates(mandates)
        rule_cfg = normalize_union_rule(category, rule)

        if not isinstance(founding_members, list) or len(founding_members) < 2:
            raise ValueError('at least 2 founding communities required to form a union')

        now_ts = int(time.time()) if now is None else int(now)
        charter_stmt = {
            'schema': 'ziokt.community-union-charter.v1',
            'name': name.strip(),
            'category': category,
            'mechanism': mechanism,
            'scopes': norm_scopes,
            'rule': rule_cfg,
            'inalienable_rights': list(INALIENABLE_RIGHTS),
        }
        if mandates is not None:
            charter_stmt['mandates'] = norm_mandates
        verified_cids = {}
        for item in founding_members:
            if not isinstance(item, dict) or set(item) != {'community_id', 'proof'}:
                raise ValueError('founding_members entries require community_id and proof')
            cid = item['community_id']
            decl = self._require_active_community(cid, now_ts)
            if verify_declaration_proof(charter_stmt, item['proof']) != decl['authority_id']:
                raise ValueError(f'invalid charter signature from founding community {cid}')
            key = authority_key(decl['statement']['authority'])
            if cid not in verified_cids and key in verified_cids.values():
                raise ValueError('founding communities must have distinct authorities')
            verified_cids[cid] = key
        if len(verified_cids) < 2:
            raise ValueError('at least 2 distinct founding communities required')
        if (steward := rule_cfg.get('exit_steward_cid')) and steward not in verified_cids:
            raise ValueError('exit steward must be a founding community')

        uid = digest({'charter': charter_stmt, 'founders': sorted(verified_cids), 'ts': now_ts})
        with self.lock, transaction(self.db):
            self.db.execute(
                'INSERT INTO community_unions VALUES (?,?,?,?,?,?,?,?)',
                (uid, name.strip(), category, mechanism, json.dumps(norm_scopes), json.dumps(norm_mandates), json.dumps(rule_cfg, sort_keys=True), now_ts),
            )
            for cid in verified_cids:
                self.db.execute("INSERT INTO union_memberships VALUES (?,?,'active',?,NULL)", (uid, cid, now_ts))
        return {
            'union_id': uid,
            'name': name.strip(),
            'category': category,
            'mechanism': mechanism,
            'scopes': norm_scopes,
            'mandates': norm_mandates,
            'members': list(verified_cids),
            'rule': rule_cfg,
        }

    def leave_union(self, union_id: str, community_id: str, exit_proof: dict, now: int | None = None) -> dict:
        """Unconditional community exit from any Inter-Regional Organization (zero penalty)."""
        now_ts = int(time.time()) if now is None else int(now)
        decl = self.registry.get(community_id, now=now_ts)
        if not decl:
            raise ValueError('unknown community_id')
        stmt = {'schema': 'ziokt.union-unconditional-exit.v1', 'union_id': union_id, 'community_id': community_id}
        if verify_declaration_proof(stmt, exit_proof) != decl['authority_id']:
            raise ValueError('union exit must be signed by community authority')
        with self.lock, transaction(self.db):
            self._require_authoring_union(union_id)
            row = self.db.execute(
                'SELECT joined_at, exited_at FROM union_memberships WHERE union_id=? AND community_id=?',
                (union_id, community_id),
            ).fetchone()
            if not row:
                raise ValueError('community is not a union member')
            joined_at, exited_at = row
            if exited_at is None:
                if now_ts < joined_at:
                    raise ValueError('exit precedes admission')
                exited_at = now_ts
                self.db.execute(
                    "UPDATE union_memberships SET status='exited', exited_at=? WHERE union_id=? AND community_id=?",
                    (exited_at, union_id, community_id),
                )
            self.db.execute("INSERT OR IGNORE INTO union_exit_settlements VALUES (?,?,'{}')",
                            (union_id, community_id))
        return {'union_id': union_id, 'community_id': community_id, 'status': 'exited',
                'exited_at': exited_at, 'exit_penalty': 0}

    def get_exit_settlement(self, union_id: str, community_id: str) -> dict:
        with self.lock:
            row = self.db.execute(
                'SELECT m.exited_at, s.receipts_json FROM union_exit_settlements s JOIN union_memberships m '
                'USING (union_id, community_id) WHERE union_id=? AND community_id=?',
                (union_id, community_id),
            ).fetchone()
        if not row:
            raise ValueError('exit settlement docket not found')
        receipts = json.loads(row[1])
        complete = exit_receipts_complete(*(key in receipts for key in EXIT_CATEGORIES))
        return {'union_id': union_id, 'community_id': community_id, 'exited_at': row[0],
                'status': 'settled' if complete else 'pending', 'receipts': receipts,
                'pending_categories': [category for category in EXIT_CATEGORIES if category not in receipts]}

    def record_exit_receipt(self, union_id: str, community_id: str, category: str,
                            disposition: str, evidence_sha256: str, member_proof: dict,
                            steward_proof: dict, *, steward_cid: str, now: int | None = None) -> dict:
        """Record a joint acknowledgement of a disposition handled in its native system."""
        if category not in EXIT_CATEGORIES or disposition not in ('not_applicable', 'handled_externally'):
            raise ValueError('unknown exit receipt category or disposition')
        if not isinstance(evidence_sha256, str) or not re.fullmatch(HEX64, evidence_sha256):
            raise ValueError('exit receipt requires a SHA-256 evidence reference')
        now_ts = int(time.time()) if now is None else int(now)
        receipt = {'disposition': disposition, 'evidence_sha256': evidence_sha256,
                   'member_proof': member_proof, 'steward_proof': steward_proof, 'steward_cid': steward_cid}
        with self.lock, transaction(self.db):
            self._require_authoring_union(union_id)
            docket = self.get_exit_settlement(union_id, community_id)
            receipts = docket['receipts']
            if category in receipts:
                if receipts[category] != receipt:
                    raise ValueError('conflicting exit receipt')
                return docket
            raw_rule, = self.db.execute('SELECT rule_json FROM community_unions WHERE union_id=?',
                                        (union_id,)).fetchone()
            designated = json.loads(raw_rule).get('exit_steward_cid')
            witness = self.db.execute(
                "SELECT 1 FROM union_memberships WHERE union_id=? AND community_id=? AND status='active'",
                (union_id, steward_cid),
            ).fetchone()
            if (not witness or steward_cid == community_id
                    or designated is not None and designated not in (community_id, steward_cid)):
                raise ValueError('settlement requires an independent active member or the charter-designated steward')
            statement = exit_receipt_statement(union_id, community_id, docket['exited_at'],
                                               category, disposition, evidence_sha256, steward_cid)
            member = self.registry.get(community_id, now=now_ts)
            custodian = self.registry.get(steward_cid, now=now_ts)
            if (not member or not custodian or custodian['state'] != 'active'
                    or authority_key(member['statement']['authority']) == authority_key(custodian['statement']['authority'])
                    or verify_federation_proof(statement, member_proof) != member['authority_id']
                    or verify_federation_proof(statement, steward_proof) != custodian['authority_id']):
                raise ValueError('settlement requires the exiting community and independent steward signatures')
            receipts[category] = receipt
            self.db.execute('UPDATE union_exit_settlements SET receipts_json=? WHERE union_id=? AND community_id=?',
                            (json.dumps(receipts, sort_keys=True), union_id, community_id))
            return self.get_exit_settlement(union_id, community_id)

    def _electorate(self, union_id, now_ts):
        """One deterministic representative per current authority, including for legacy unions."""
        seats, seen = {}, set()
        for cid, in self.db.execute(
            "SELECT community_id FROM union_memberships WHERE union_id=? AND status='active' ORDER BY community_id",
            (union_id,),
        ):
            declaration = self.registry.get(cid, now=now_ts)
            if declaration and declaration['state'] == 'active':
                key = authority_key(declaration['statement']['authority'])
                if key not in seen:
                    seats[cid] = key
                    seen.add(key)
        return seats

    def _validate_applicant(self, union_id, cid, signer, now_ts):
        declaration = self._require_active_community(cid, now_ts)
        if signer != declaration['authority_id']:
            raise ValueError('admission consent must match the applicant’s current authority')
        key = authority_key(declaration['statement']['authority'])
        if self.db.execute('SELECT 1 FROM union_memberships WHERE union_id=? AND community_id=?',
                           (union_id, cid)).fetchone():
            raise ValueError('existing or former member ID cannot be admitted')
        for incumbent, in self.db.execute(
            "SELECT community_id FROM union_memberships WHERE union_id=? AND status='active'", (union_id,)
        ):
            declaration = self.registry.get(incumbent, now=now_ts)
            if declaration and key == authority_key(declaration['statement']['authority']):
                raise ValueError('applicant authority already has a membership in this union')

    def propose_resolution(
        self,
        union_id: str,
        proposer_cid: str,
        target_scope: str,
        title: str,
        payload: dict,
        proposer_proof: dict,
        proposal_type: str = 'policy_standard',
        voting_window_seconds: int = DEFAULT_VOTING_WINDOW_SECONDS,
        now: int | None = None,
        *, proposal_version: int = 1,
    ) -> dict:
        """Propose a scoped, mandate-checked resolution with an explicit `voting_deadline`."""
        validate_constitutional_clause(payload)
        if proposal_type not in PROPOSAL_TYPES:
            raise ValueError(f'unsupported proposal_type: {proposal_type}')
        if type(voting_window_seconds) is not int or not (60 <= voting_window_seconds <= 90 * 86400):
            raise ValueError('voting_window_seconds must be in [60, 90 days]')
        now_ts = int(time.time()) if now is None else int(now)
        decl = self._require_active_community(proposer_cid, now_ts)
        stmt = {
            'schema': 'ziokt.union-resolution-proposal.v1',
            'union_id': union_id,
            'proposer_cid': proposer_cid,
            'target_scope': target_scope,
            'title': title,
            'payload': payload,
        }
        if proposal_version==2:stmt.update(schema='ziokt.union-resolution-proposal.v2',proposal_type=proposal_type,voting_window_seconds=voting_window_seconds)
        elif proposal_version!=1:raise ValueError('unsupported proposal version')
        if verify_declaration_proof(stmt, proposer_proof) != decl['authority_id']:
            raise ValueError('resolution proposal must be signed by proposer community authority')
        with self.lock, transaction(self.db):
            self._require_authoring_union(union_id)
            u = self.db.execute('SELECT scopes_json, mandates_json, created_at FROM community_unions WHERE union_id=?', (union_id,)).fetchone()
            if not u:
                raise ValueError('unknown union_id')
            if now_ts < u[2]:
                raise ValueError('proposal precedes the union')
            allowed_scopes = json.loads(u[0])
            allowed_mandates = json.loads(u[1])
            if not scope_is_permitted(target_scope, allowed_scopes):
                raise ValueError(f'scope_exceeded: target_scope "{target_scope}" is outside union scopes {allowed_scopes}')
            if proposal_type not in allowed_mandates:
                raise ValueError(f'mandate_exceeded: proposal_type "{proposal_type}" not in union mandates {allowed_mandates}')
            seats = self._electorate(union_id, now_ts)
            if proposer_cid not in seats:
                raise ValueError('only eligible active member communities may propose resolutions')
            rid = digest({'stmt': stmt, 'proposal_type': proposal_type, 'ts': now_ts})
            deadline = now_ts + voting_window_seconds
            if proposal_type == 'membership_admission':
                cid, signer = admission_identity(dict(stmt, created_at=now_ts, voting_deadline=deadline))
                self._validate_applicant(union_id, cid, signer, now_ts)
            self.db.execute(
                "INSERT INTO union_resolutions VALUES (?,?,?,?,?,?,?,?,'open',?)",
                (rid, union_id, proposer_cid, proposal_type, target_scope, title, json.dumps(payload, sort_keys=True), deadline, now_ts),
            )
            self.db.execute('INSERT INTO union_electorates VALUES (?,?)', (rid, json.dumps(seats, sort_keys=True)))
        return {
            'resolution_id': rid,
            'union_id': union_id,
            'proposal_type': proposal_type,
            'target_scope': target_scope,
            'voting_deadline': deadline,
            'status': 'open',
        }

    def cast_community_vote(
        self,
        resolution_id: str,
        community_id: str,
        vote: str,
        vote_proof: dict,
        rationale: str = '',
        now: int | None = None,
        *, revision: int | None = None,
    ) -> dict:
        if vote not in ('approve', 'abstain', 'object'):
            raise ValueError('vote must be approve, abstain, or object')
        now_ts = int(time.time()) if now is None else int(now)
        if not isinstance(rationale,str) or len(rationale)>4096:raise ValueError('bounded vote rationale required')
        if revision is not None and (type(revision) is not int or not 1<=revision<=2**31-1):raise ValueError('invalid signed vote revision')
        decl = self._require_active_community(community_id, now_ts)
        stmt = {'schema': 'ziokt.union-vote.v1', 'resolution_id': resolution_id, 'community_id': community_id, 'vote': vote}
        if revision is not None:stmt.update(schema='ziokt.union-vote.v2', revision=revision, rationale=rationale)
        if verify_declaration_proof(stmt, vote_proof) != decl['authority_id']:
            raise ValueError('union vote must be signed by community authority')
        with self.lock, transaction(self.db):
            r = self.db.execute('SELECT union_id, status, voting_deadline, created_at FROM union_resolutions WHERE resolution_id=?', (resolution_id,)).fetchone()
            if not r or r[1] != 'open':
                raise ValueError('resolution is not open')
            self._require_authoring_union(r[0])
            if now_ts < r[3]:
                raise ValueError('vote precedes the proposal')
            if now_ts > int(r[2]):
                raise ValueError('voting_deadline has already passed')
            mem = self.db.execute(
                "SELECT 1 FROM union_memberships WHERE union_id=? AND community_id=? AND status='active'",
                (r[0], community_id),
            ).fetchone()
            if not mem:
                raise ValueError('only active union member communities may vote')
            frozen = self.db.execute('SELECT seats_json FROM union_electorates WHERE resolution_id=?',
                                     (resolution_id,)).fetchone()
            seats = json.loads(frozen[0]) if frozen else self._electorate(r[0], now_ts)
            if seats.get(community_id) != authority_key(decl['statement']['authority']):
                raise ValueError('community authority is outside the eligible electorate')
            previous = self.db.execute('SELECT revision,statement_json,cast_at,rationale FROM union_signed_votes WHERE resolution_id=? AND community_id=? ORDER BY revision DESC LIMIT 1',(resolution_id,community_id)).fetchone()
            old_vote = self.db.execute('SELECT vote,rationale,cast_at FROM union_votes WHERE resolution_id=? AND community_id=?',(resolution_id,community_id)).fetchone()
            if previous:
                old_statement=json.loads(previous[1])
                if not old_vote or tuple(old_vote)!=(old_statement['vote'],previous[3],previous[2]):raise ValueError('signed vote projection differs')
                if revision is not None and old_statement==stmt:
                    return {'resolution_id':resolution_id,'community_id':community_id,'vote':vote,'revision':revision,'replay':True}
                if old_statement['schema']=='ziokt.union-vote.v2' and revision is None:raise ValueError('signed vote revision downgrade')
                if revision is not None and revision!=previous[0]+1:raise ValueError('nonconsecutive signed vote revision')
                if now_ts<previous[2]:raise ValueError('vote time rollback')
                if revision is None and old_statement==stmt:
                    # Compatibility: an identical latest request is idempotent. Legacy
                    # vote replacement is still permitted; use v2 for signed ordering.
                    return {'resolution_id':resolution_id,'community_id':community_id,'vote':vote,'replay':True}
            elif revision is not None and revision!=1:raise ValueError('first signed vote revision must be 1')
            ordinal=(previous[0]+1) if previous else 1
            self.db.execute('INSERT INTO union_signed_votes VALUES (?,?,?,?,?,?,?)',(resolution_id,community_id,ordinal,encoded(stmt).decode(),encoded(vote_proof).decode(),now_ts,rationale))
            self.db.execute(
                'INSERT OR REPLACE INTO union_votes VALUES (?,?,?,?,?)',
                (resolution_id, community_id, vote, rationale, now_ts),
            )
        return {'resolution_id': resolution_id, 'community_id': community_id, 'vote': vote}

    def signed_vote_audit(self, resolution_id, *, require_complete=True):
        """Verify original accepted vote proofs against the frozen seat keys.
        The local acceptance time is committee-attested, not a voter-signed clock.
        Legacy imported snapshots without proofs remain readable but cannot pass strict audit.
        """
        with self.lock:
            row=self.db.execute('SELECT seats_json FROM union_electorates WHERE resolution_id=?',(resolution_id,)).fetchone()
            if not row:raise ValueError('signed vote audit requires a frozen electorate')
            seats=json.loads(row[0]); latest={};events=[]
            bounds=self.db.execute('SELECT created_at,voting_deadline FROM union_resolutions WHERE resolution_id=?',(resolution_id,)).fetchone()
            for cid,ordinal,raw,proof_json,at,rationale in self.db.execute('SELECT community_id,revision,statement_json,proof_json,cast_at,rationale FROM union_signed_votes WHERE resolution_id=? ORDER BY community_id,revision',(resolution_id,)):
                stmt=json.loads(raw);proof=json.loads(proof_json)
                if stmt.get('schema') not in ('ziokt.union-vote.v1','ziokt.union-vote.v2'):raise ValueError('unknown signed union vote schema')
                expected={'schema':stmt['schema'],'resolution_id':resolution_id,'community_id':cid,'vote':stmt.get('vote')}
                if stmt['schema'].endswith('.v2'):expected.update(revision=ordinal,rationale=rationale)
                if stmt!=expected or stmt['vote'] not in ('approve','abstain','object') or seats.get(cid)!=authority_key(proof['identity']) or not bounds[0]<=at<=bounds[1]:raise ValueError('signed union vote differs from frozen seat or ballot')
                verify_declaration_proof(stmt,proof)
                prior=latest.get(cid)
                if ordinal!=(prior['revision']+1 if prior else 1) or prior and (at<prior['cast_at'] or prior['statement']['schema'].endswith('.v2') and stmt['schema'].endswith('.v1')):raise ValueError('invalid signed union vote history')
                event={'community_id':cid,'revision':ordinal,'statement':stmt,'proof':proof,'cast_at':at,'rationale':rationale};events.append(event);latest[cid]=event
            projected={cid:(vote,rationale,at) for cid,vote,rationale,at in self.db.execute('SELECT community_id,vote,rationale,cast_at FROM union_votes WHERE resolution_id=?',(resolution_id,))}
            for cid,event in latest.items():
                if projected.get(cid)!=(event['statement']['vote'],event['rationale'],event['cast_at']):raise ValueError('signed union vote projection differs')
            missing=sorted(set(projected)-set(latest))
            if require_complete and missing:raise ValueError('legacy unsigned votes prevent strict audit')
            return {'resolution_id':resolution_id,'events':events,'legacy_unverified':missing,'verified_votes':len(latest),'complete':not missing,'legacy_unsequenced':sorted({e['community_id'] for e in events if e['statement']['schema'].endswith('.v1')})}

    def tally_resolution(self, resolution_id: str, now: int | None = None) -> dict:
        """Tally resolution with strict anti-premature-tally protection:
          - `inter_community` (unanimous no-objection):
              * ANY single `object` immediately rejects (`rejected`).
              * To pass (`passed`), requires `objections == 0`, `approvals >= min_approvals`, AND either
                all active member communities have voted OR `now >= voting_deadline`!
          - `super_community` (majority rule):
              * Before `voting_deadline`, may finalize ONLY if all active members voted OR remaining
                unvoted communities mathematically cannot change the outcome!
        """
        now_ts = int(time.time()) if now is None else int(now)
        with self.lock, transaction(self.db):
            r = self.db.execute(
                'SELECT union_id, proposal_type, status, voting_deadline, proposer_cid, title, payload_json, created_at '
                'FROM union_resolutions WHERE resolution_id=?',
                (resolution_id,),
            ).fetchone()
            if not r:
                raise ValueError('unknown resolution_id')
            uid, proposal_type, status, voting_deadline, proposer_cid, title, payload_json, created_at = r
            if status == 'open':
                self._require_authoring_union(uid)
                if now_ts < created_at:
                    raise ValueError('tally precedes the proposal')
            u = self.db.execute('SELECT category, mechanism, rule_json FROM community_unions WHERE union_id=?', (uid,)).fetchone()
            category, mechanism, rule_json = u
            rule = json.loads(rule_json)
            frozen = self.db.execute('SELECT seats_json FROM union_electorates WHERE resolution_id=?',
                                     (resolution_id,)).fetchone()
            active_cids = json.loads(frozen[0]) if frozen else self._electorate(uid, now_ts)
            votes = {
                row[0]: row[1]
                for row in self.db.execute('SELECT community_id, vote FROM union_votes WHERE resolution_id=?', (resolution_id,)).fetchall()
                if row[0] in active_cids
            }
            if frozen:self.signed_vote_audit(resolution_id,require_complete=False)
            approvals = sum(1 for v in votes.values() if v == 'approve')
            abstains = sum(1 for v in votes.values() if v == 'abstain')
            objections = sum(1 for v in votes.values() if v == 'object')
            total_eligible = len(active_cids)
            remaining = max(0, total_eligible - len(votes))
            window_closed = now_ts >= int(voting_deadline)
            all_voted = remaining == 0

            admission = frozen and proposal_type == 'membership_admission'
            if status != 'open':
                passed = status == 'passed'
            elif admission and category == 'super_community' and not (all_voted or window_closed):
                raise ValueError('voting_window_still_open: admission requires the full voting window or all votes')
            elif category == 'inter_community':
                if objections > 0:
                    passed = False
                elif all_voted or window_closed:
                    passed = approvals >= int(rule.get('min_approvals', 1))
                else:
                    raise ValueError(
                        f'voting_window_still_open: {remaining} member communities have not voted before voting_deadline={voting_deadline}; '
                        'cannot prematurely pass unanimous no-objection resolution'
                    )
            else:
                quorum_pct = float(rule.get('quorum_pct', 50))
                pass_pct = float(rule.get('pass_threshold_pct', 50))
                if proposal_type == 'charter_amendment':
                    pass_pct = max(pass_pct, 67.0)
                quorum_met = (len(votes) * 100.0 / max(1, total_eligible)) >= quorum_pct
                decisive = approvals + objections

                if not (all_voted or window_closed):
                    # Check mathematical early certainty before voting_deadline
                    worst_case_decisive = approvals + objections + remaining
                    worst_case_pass = quorum_met and (
                        (approvals > objections + remaining) if pass_pct == 50
                        else (worst_case_decisive > 0 and (approvals * 100.0 / worst_case_decisive) >= pass_pct)
                    )
                    best_case_decisive = approvals + remaining + objections
                    best_case_pass = (
                        ((approvals + remaining) > objections) if pass_pct == 50
                        else (best_case_decisive > 0 and ((approvals + remaining) * 100.0 / best_case_decisive) >= pass_pct)
                    )
                    if worst_case_pass:
                        passed = True
                    elif not best_case_pass:
                        passed = False
                    else:
                        raise ValueError(
                            f'voting_window_still_open: outcome not yet mathematically decided ({remaining} unvoted before voting_deadline={voting_deadline})'
                        )
                else:
                    if pass_pct == 50:
                        passed = quorum_met and approvals > objections
                    else:
                        passed = quorum_met and decisive > 0 and (approvals * 100.0 / decisive) >= pass_pct

            if status == 'open' and admission and passed:
                passed = admission_floor(approvals, total_eligible)
                if passed:
                    cid, signer = admission_identity({
                        'union_id': uid, 'proposer_cid': proposer_cid, 'title': title,
                        'payload': json.loads(payload_json), 'created_at': created_at,
                        'voting_deadline': voting_deadline,
                    })
                    try:
                        self._validate_applicant(uid, cid, signer, now_ts)
                    except ValueError:
                        passed = False
                    else:
                        self.db.execute("INSERT INTO union_memberships VALUES (?,?,'active',?,NULL)",
                                        (uid, cid, now_ts))
                        self.db.execute('INSERT INTO union_admissions VALUES (?,?,?)', (uid, cid, resolution_id))
            final_status = 'passed' if passed else 'rejected'
            if status == 'open':
                self.db.execute('UPDATE union_resolutions SET status=? WHERE resolution_id=?', (final_status, resolution_id))
        return {
            'resolution_id': resolution_id,
            'union_id': uid,
            'category': category,
            'mechanism': mechanism,
            'proposal_type': proposal_type,
            'eligible_communities': total_eligible,
            'approvals': approvals,
            'abstains': abstains,
            'objections': objections,
            'remaining_unvoted': remaining,
            'status': final_status,
        }

    def export_union_bundle(self, union_id: str) -> dict:
        """Read a consistent portable snapshot across SQLite connections."""
        with self.lock, self.db:
            self.db.execute('BEGIN')
            bundle = self._read_union_bundle(union_id)
            if bundle is None:
                raise ValueError('unknown union_id')
            return bundle

    def import_union_bundle(self, bundle: dict, *, expected_digest: str) -> dict:
        """Restore a digest-pinned complete snapshot into an empty union slot."""
        bundle = validate_bundle(bundle, expected_digest)
        uid = bundle['union']['union_id']
        with self.lock, transaction(self.db):
            current = self._read_union_bundle(uid)
            if not snapshot_installable(current is None, bool(current and current['bundle_digest'] == expected_digest)):
                raise ValueError('union snapshot conflicts with local state')
            if current is None:
                self._write_union_bundle(bundle)
        return {'union_id': uid, 'bundle_digest': expected_digest,
                'status': 'imported' if current is None else 'already_present',
                'members': len(bundle['members']), 'resolutions': len(bundle['resolutions'])}

    def apply_union_checkpoint(self, bundle: dict, certificate: dict, *, trust: dict) -> dict:
        """Advance one quorum-certified replica step, or acknowledge an exact replay."""
        body = validate_checkpoint(certificate, trust, self.registry.network)
        bundle = validate_bundle(bundle, body['bundle_digest'])
        uid = body['union_id']
        if uid != bundle['union']['union_id']:
            raise ValueError('checkpoint union ID mismatch')
        checkpoint = digest(body)
        height = body['height']
        with self.lock, transaction(self.db):
            current = self._read_union_bundle(uid)
            previous = self.db.execute(
                'SELECT trust_digest, height, checkpoint_digest, bundle_digest '
                'FROM union_replica_heads WHERE union_id=?', (uid,),
            ).fetchone()
            current_digest = current['bundle_digest'] if current else None
            candidate_digest = body['bundle_digest']
            status = 'applied'
            if previous:
                trust_digest, old_height, old_checkpoint, old_bundle = previous
                if body['trust_digest'] != trust_digest:
                    raise ValueError('checkpoint trust differs from the pinned replica committee')
                if current_digest != old_bundle:
                    raise ValueError('local union has diverged from the last applied checkpoint')
                if height == old_height and checkpoint == old_checkpoint:
                    status = 'already_present'
                elif not replica_can_advance(old_height, height, body['previous'] == old_checkpoint):
                    raise ValueError('stale, forked or nonconsecutive checkpoint')
                else:
                    check_snapshot_transition(current, bundle)
            elif (not replica_can_advance(0, height, body['previous'] == GENESIS)
                  or current_digest not in (None, candidate_digest)):
                raise ValueError('first checkpoint must be genesis and match any existing snapshot')
            if status == 'applied':
                if current_digest != candidate_digest:
                    if current is not None:
                        self._delete_union_bundle(uid)
                    self._write_union_bundle(bundle)
                self.db.execute('INSERT OR REPLACE INTO union_replica_heads VALUES (?,?,?,?,?)',
                                (uid, body['trust_digest'], height, checkpoint, candidate_digest))
        return {'union_id': uid, 'height': height, 'checkpoint_digest': checkpoint,
                'bundle_digest': body['bundle_digest'], 'status': status}

    def _read_union_bundle(self, union_id: str) -> dict | None:
        u = self.db.execute(
            'SELECT union_id, name, category, mechanism, scopes_json, mandates_json, rule_json, created_at '
            'FROM community_unions WHERE union_id=?',
            (union_id,),
        ).fetchone()
        if not u:
            return None
        members = [
            {'community_id': r[0], 'status': r[1], 'joined_at': r[2], 'exited_at': r[3]}
            for r in self.db.execute(
                'SELECT community_id, status, joined_at, exited_at FROM union_memberships WHERE union_id=? ORDER BY community_id',
                (union_id,),
            ).fetchall()
        ]
        resolutions = []
        for r in self.db.execute(
            'SELECT resolution_id, proposer_cid, proposal_type, target_scope, title, payload_json, voting_deadline, status, created_at '
            'FROM union_resolutions WHERE union_id=? ORDER BY created_at, rowid',
            (union_id,),
        ).fetchall():
            votes = [
                {'community_id': v[0], 'vote': v[1], 'rationale': v[2], 'cast_at': v[3]}
                for v in self.db.execute(
                    'SELECT community_id, vote, rationale, cast_at FROM union_votes WHERE resolution_id=? ORDER BY community_id',
                    (r[0],),
                ).fetchall()
            ]
            resolutions.append({
                'resolution_id': r[0], 'proposer_cid': r[1], 'proposal_type': r[2],
                'target_scope': r[3], 'title': r[4], 'payload': json.loads(r[5]),
                'voting_deadline': r[6], 'status': r[7], 'created_at': r[8], 'votes': votes,
            })
        bundle = {
            'schema': BUNDLE_V1,
            'union': {
                'union_id': u[0], 'name': u[1], 'category': u[2], 'mechanism': u[3],
                'scopes': json.loads(u[4]), 'mandates': json.loads(u[5]), 'rule': json.loads(u[6]), 'created_at': u[7],
            },
            'members': members,
            'resolutions': resolutions,
        }
        electorate = dict(self.db.execute(
            'SELECT e.resolution_id, e.seats_json FROM union_electorates e JOIN union_resolutions r '
            'USING (resolution_id) WHERE r.union_id=?', (union_id,),
        ))
        admissions = dict(self.db.execute('SELECT community_id, resolution_id FROM union_admissions '
                                          'WHERE union_id=?', (union_id,)))
        settlements = dict(self.db.execute('SELECT community_id, receipts_json FROM union_exit_settlements '
                                           'WHERE union_id=?', (union_id,)))
        if electorate or admissions or settlements:
            bundle['schema'] = BUNDLE_V2
            bundle['governance'] = {
                'electorates': {rid: json.loads(seats) for rid, seats in electorate.items()},
                'admissions': admissions,
                'exit_settlements': {cid: json.loads(receipts) for cid, receipts in settlements.items()},
            }
        bundle['bundle_digest'] = digest(bundle)
        return bundle

    def _write_union_bundle(self, bundle):
        union = bundle['union']
        uid = union['union_id']
        self.db.execute('INSERT INTO community_unions VALUES (?,?,?,?,?,?,?,?)',
                        (uid, union['name'], union['category'], union['mechanism'], json.dumps(union['scopes']),
                         json.dumps(union['mandates']), json.dumps(union['rule'], sort_keys=True), union['created_at']))
        self.db.executemany('INSERT INTO union_memberships VALUES (?,?,?,?,?)',
                            ((uid, m['community_id'], m['status'], m['joined_at'], m['exited_at'])
                             for m in bundle['members']))
        for r in bundle['resolutions']:
            rid = r['resolution_id']
            self.db.execute('INSERT INTO union_resolutions VALUES (?,?,?,?,?,?,?,?,?,?)',
                            (rid, uid, r['proposer_cid'], r['proposal_type'], r['target_scope'], r['title'],
                             json.dumps(r['payload'], sort_keys=True), r['voting_deadline'], r['status'], r['created_at']))
            self.db.executemany('INSERT INTO union_votes VALUES (?,?,?,?,?)',
                                ((rid, v['community_id'], v['vote'], v['rationale'], v['cast_at']) for v in r['votes']))
        governance = bundle.get('governance', {})
        self.db.executemany('INSERT INTO union_electorates VALUES (?,?)',
                            ((rid, json.dumps(seats, sort_keys=True))
                             for rid, seats in governance.get('electorates', {}).items()))
        self.db.executemany('INSERT INTO union_admissions VALUES (?,?,?)',
                            ((uid, cid, rid) for cid, rid in governance.get('admissions', {}).items()))
        self.db.executemany('INSERT INTO union_exit_settlements VALUES (?,?,?)',
                            ((uid, cid, json.dumps(receipts, sort_keys=True))
                             for cid, receipts in governance.get('exit_settlements', {}).items()))

    def _delete_union_bundle(self, uid):
        for table in ('union_votes', 'union_electorates'):
            self.db.execute(
                f'DELETE FROM {table} WHERE resolution_id IN (SELECT resolution_id FROM union_resolutions WHERE union_id=?)',
                (uid,),
            )
        for table in ('union_admissions', 'union_exit_settlements', 'union_resolutions',
                      'union_memberships', 'community_unions'):
            self.db.execute(f'DELETE FROM {table} WHERE union_id=?', (uid,))
