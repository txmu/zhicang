from __future__ import annotations
"""Constitutional Individual Rights & Customizable Decentralized Democracy Engine (Ziokt v1.4.5).

Foundational constitutional invariants (NON-WAIVABLE, EVEN BY SELF-SIGNATURE OR 100% UNANIMOUS VOTE):
  1. `unconditional_exit`: Every member may leave any community unilaterally at any time with zero exit penalty.
  2. `asset_and_key_sovereignty`: No charter or vote may confiscate personal Vault Chain S assets or demand private keys.
  3. `no_voluntary_servitude`: Any clause or self-signed waiver purporting irrevocable obedience, irrevocable proxy
     delegation, lifetime lock-in, or surrender of inalienable rights is VOID (`ConstitutionalViolationError`).
  4. `revocable_delegation_only`: All vote delegations MUST have bounded TTL (<= 365 days) and instant unilateral revocation.
  5. `due_process_and_auditability`: Disciplinary actions against individuals require explicit reason, notice, and audit log.
  6. `data_and_identity_portability`: Members retain full export rights to their identity proofs and public records.

Supported customizable decentralized democracy modes (freely composable per topic/action category):
  - `direct_democracy`: 1 member = 1 vote with customizable quorum & threshold.
  - `liquid_democracy`: Direct vote overrides delegated proxy; transitive revocable delegations with cycle detection.
  - `quadratic_voting`: Bounded voice credits where `k` votes cost `k^2` credits.
  - `representative_council`: Finite-term delegates (<= 365 days) with mandatory member recall trigger.
  - `consensus_with_fallback`: Zero-block consensus with documented objection review & optional supermajority fallback.
  - `sortition_jury`: Deterministic verifiable random panel selection (`SHA-256(seed || member_id)`).
"""
import hashlib
import json
import os
import stat
from pathlib import Path
import sqlite3
import threading
import time

from .anonymous_voting import (
    MAX_ELECTORATE, AnonymousBallots, current_time, transaction, validate_anonymous_rule,
)
from .federated_declaration import (
    federated_identity,
    verify_declaration_proof,
)
from .protocol import encoded, make_private
from .social_identity import digest

INALIENABLE_RIGHTS = (
    'unconditional_exit',
    'asset_and_key_sovereignty',
    'no_voluntary_servitude',
    'revocable_delegation_only',
    'due_process_and_auditability',
    'data_and_identity_portability',
)

DEMOCRACY_MODES = (
    'direct_democracy',
    'liquid_democracy',
    'quadratic_voting',
    'representative_council',
    'consensus_with_fallback',
    'sortition_jury',
)

FORBIDDEN_SERVITUDE_FLAGS = (
    'irrevocable_delegation',
    'lifetime_membership_lock',
    'waive_exit_right',
    'surrender_private_keys',
    'allow_asset_confiscation',
    'permanent_dictator',
    'secret_unreasoned_ban',
    'voluntary_servitude_waiver',
    'forbid_fork',
)

MAX_DELEGATION_TTL_SECONDS = 365 * 86400
MAX_TERM_DAYS = 365


class ConstitutionalViolationError(ValueError):
    """Raised whenever a charter, vote, delegation, or self-signed waiver violates inalienable individual rights."""


def validate_constitutional_clause(obj: dict, _depth: int = 0) -> None:
    """Recursively enforce the non-waivable Anti-Voluntary-Servitude & Individual Rights floor (depth <= 8)."""
    if _depth > 8:
        raise ConstitutionalViolationError("constitutional nesting limit exceeded")
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict,list)):
                validate_constitutional_clause(item, _depth+1)
        return
    if not isinstance(obj, dict):
        raise ConstitutionalViolationError('constitutional object must be a dict')
    for flag in FORBIDDEN_SERVITUDE_FLAGS:
        if flag in obj and type(obj[flag]) is not bool:
            raise ConstitutionalViolationError('constitutional flag must be boolean: '+flag)
        if obj.get(flag) is True:
            raise ConstitutionalViolationError(
                f'anti_servitude_violation: "{flag}" is void and unenforceable even with voluntary consent'
            )
    waived = obj.get('waived_rights', [])
    if not isinstance(waived,list) or any(not isinstance(r,str) for r in waived):
        raise ConstitutionalViolationError('waived_rights must be a list of strings')
    if isinstance(waived, list) and any(r in INALIENABLE_RIGHTS for r in waived):
        raise ConstitutionalViolationError(
            'anti_servitude_violation: inalienable individual rights cannot be waived even voluntarily'
        )
    for field in ('require_exit_approval','revocable'):
        if field in obj and type(obj[field]) is not bool:raise ConstitutionalViolationError('boolean required')
    if type(obj.get('exit_penalty_amount',0)) not in (int,type(None)):raise ConstitutionalViolationError('integer penalty required')
    if obj.get('exit_penalty_amount', 0) not in (0, None) or obj.get('require_exit_approval') is True:
        raise ConstitutionalViolationError('unconditional_exit violation: exit must be free and unilateral')
    if obj.get('revocable') is False:
        raise ConstitutionalViolationError('revocable_delegation_only violation: irrevocable delegation/commitment is void')
    for v in obj.values():
        if isinstance(v, dict):
            validate_constitutional_clause(v, _depth + 1)
        elif isinstance(v, list):
            validate_constitutional_clause(v, _depth + 1)


def validate_democracy_mode_rule(rule: dict) -> dict:
    """Validate one customizable democratic decision rule while enforcing constitutional guardrails."""
    validate_constitutional_clause(rule)
    mode = rule.get('mode')
    validate_anonymous_rule(rule)
    if mode not in DEMOCRACY_MODES:
        raise ValueError(f'unsupported democracy mode: {mode}')
    quorum_pct = rule.get('quorum_pct', 20)
    pass_pct = rule.get('pass_threshold_pct', 50)
    if not (isinstance(quorum_pct, (int, float)) and 0 < quorum_pct <= 100):
        raise ValueError('quorum_pct must be in (0, 100]')
    if not (isinstance(pass_pct, (int, float)) and 50 <= pass_pct <= 100):
        raise ValueError('pass_threshold_pct must be in [50, 100]')

    if mode == 'liquid_democracy':
        ttl = rule.get('max_delegation_ttl_seconds', 90 * 86400)
        if type(ttl) is not int or not (60 <= ttl <= MAX_DELEGATION_TTL_SECONDS):
            raise ConstitutionalViolationError('liquid_democracy max_delegation_ttl_seconds must be within [60, 365d]')
        if rule.get('direct_vote_overrides_proxy', True) is not True:
            raise ConstitutionalViolationError('liquid_democracy must always allow direct vote to override proxy')
    elif mode == 'quadratic_voting':
        credits = rule.get('voice_credits_per_member', 100)
        if type(credits) is not int or not (1 <= credits <= 10000):
            raise ValueError('voice_credits_per_member must be in [1, 10000]')
    elif mode == 'representative_council':
        if type(rule.get('require_term',False)) is not bool:raise ValueError('require_term must be boolean')
        term_days = rule.get('term_days', 90)
        if type(term_days) is not int or not (1 <= term_days <= MAX_TERM_DAYS):
            raise ConstitutionalViolationError(f'representative_council term_days must be in [1, {MAX_TERM_DAYS}] (no permanent rulers)')
        recall_pct = rule.get('recall_threshold_pct', 25)
        if not (isinstance(recall_pct, (int, float)) and 0 < recall_pct <= 50):
            raise ConstitutionalViolationError('representative_council must provide a member recall_threshold_pct in (0, 50]')
    elif mode == 'consensus_with_fallback':
        fb = rule.get('fallback_supermajority_pct', 67)
        if not (isinstance(fb, (int, float)) and 60 <= fb <= 100):
            raise ValueError('consensus fallback_supermajority_pct must be in [60, 100]')
    elif mode == 'sortition_jury':
        panel = rule.get('panel_size', 5)
        if type(panel) is not int or not (3 <= panel <= 51) or panel % 2 == 0:
            raise ValueError('sortition_jury panel_size must be an odd integer in [3, 51]')
    return rule


def validate_democracy_charter(charter: dict) -> dict:
    """Validate a community's customizable multi-mode democracy charter against inalienable individual rights."""
    if not isinstance(charter, dict) or charter.get('schema') != 'ziokt.democracy-charter.v1':
        raise ValueError('exact ziokt.democracy-charter.v1 schema required')
    validate_constitutional_clause(charter)
    if charter.get('inalienable_rights_acknowledged') is not True:
        raise ConstitutionalViolationError('charter must explicitly acknowledge inalienable_rights_acknowledged=True')
    rules = charter.get('rules_by_category')
    if not isinstance(rules, dict) or not rules or 'default' not in rules:
        raise ValueError('charter requires rules_by_category dict including a "default" rule')
    for cat, rule in rules.items():
        if not isinstance(cat, str) or not (1 <= len(cat) <= 64):
            raise ValueError('invalid rule category name')
        validate_democracy_mode_rule(rule)
    return charter


def select_sortition_panel(member_ids: list[str], seed: str, panel_size: int) -> list[str]:
    """Deterministically and verifiably select an unbiased random jury panel via SHA-256(seed || member_id)."""
    unique_members = sorted(set(member_ids))
    if len(unique_members) < panel_size:
        raise ValueError(f'not enough active members ({len(unique_members)}) for sortition panel_size={panel_size}')
    ranked = sorted(
        unique_members,
        key=lambda mid: hashlib.sha256(f'{seed}:{mid}'.encode('utf-8')).hexdigest(),
    )
    return ranked[:panel_size]


def tally_effective_votes(ballot_id, rule, eligible_count, effective_votes):
    """Apply the charter to a collection of (choice, weight) pairs."""
    votes = list(effective_votes)
    participating = len(votes)
    quorum_met = (participating * 100.0 / max(1, eligible_count)) >= float(rule.get('quorum_pct', 20))
    yes_w = sum(w for ch, w in votes if ch == 'yes')
    no_w = sum(w for ch, w in votes if ch == 'no')
    blocks = sum(1 for ch, _ in votes if ch == 'block')
    decisive_w = yes_w + no_w + blocks
    if rule['mode'] == 'consensus_with_fallback':
        consensus = blocks == 0 and yes_w > 0 and no_w == 0
        threshold = float(rule.get('fallback_supermajority_pct', 67))
        passed = quorum_met and (consensus or (decisive_w > 0 and yes_w * 100.0 / decisive_w >= threshold))
    else:
        threshold = float(rule.get('pass_threshold_pct', 50))
        if threshold == 50:
            passed = quorum_met and yes_w > no_w + blocks
        else:
            passed = quorum_met and decisive_w > 0 and yes_w * 100.0 / decisive_w >= threshold
    return {
        'ballot_id': ballot_id, 'mode': rule['mode'], 'eligible_count': eligible_count,
        'participating_count': participating, 'quorum_met': quorum_met, 'yes_weight': yes_w,
        'no_weight': no_w, 'blocks': blocks, 'status': 'passed' if passed else 'rejected',
    }


class ConstitutionalDemocracyEngine:
    """SQLite-backed engine for customizable community democracy with enforced individual rights & anti-servitude."""

    def __init__(self, db_path: Path | str):
        path = Path(db_path)
        from .governance_guard import guard_database
        guard_database(path)
        if path.is_symlink():
            raise ValueError('democracy database path must not be a symlink')
        if path.exists():
            meta = path.stat()
            if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
                    or (os.name == 'posix' and meta.st_uid != os.geteuid())):
                raise ValueError('owner-controlled democracy database required')
        else:
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            try:
                path.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                if not path.is_file() or path.is_symlink():
                    raise ValueError('owner-controlled democracy database required')
        make_private(path)
        self.db = sqlite3.connect(path, timeout=15, check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('PRAGMA foreign_keys=ON')
        self.lock = threading.RLock()
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS democracy_charters (
                community_id TEXT PRIMARY KEY,
                charter_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS community_members (
                community_id TEXT NOT NULL,
                member_id TEXT NOT NULL,
                identity_json TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'member',
                status TEXT NOT NULL CHECK(status IN ('active', 'exited')),
                joined_at INTEGER NOT NULL,
                exited_at INTEGER,
                PRIMARY KEY (community_id, member_id)
            );
            CREATE TABLE IF NOT EXISTS vote_delegations (
                community_id TEXT NOT NULL,
                delegator_id TEXT NOT NULL,
                category TEXT NOT NULL,
                delegate_id TEXT NOT NULL,
                expires INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                PRIMARY KEY (community_id, delegator_id, category)
            );
            CREATE TABLE IF NOT EXISTS democracy_ballots (
                ballot_id TEXT PRIMARY KEY,
                community_id TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                mode TEXT NOT NULL,
                rule_json TEXT NOT NULL,
                seed TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('open', 'passed', 'rejected')),
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ballot_votes (
                ballot_id TEXT NOT NULL,
                voter_id TEXT NOT NULL,
                choice TEXT NOT NULL CHECK(choice IN ('yes', 'no', 'abstain', 'block')),
                weight_units INTEGER NOT NULL DEFAULT 1,
                rationale TEXT,
                cast_at INTEGER NOT NULL,
                PRIMARY KEY (ballot_id, voter_id)
            );
            CREATE TABLE IF NOT EXISTS due_process_notices (
                notice_id TEXT PRIMARY KEY,
                community_id TEXT NOT NULL,
                target_member_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                member_reply TEXT,
                created_at INTEGER NOT NULL
            );
        ''')
        self.anonymous = AnonymousBallots(self.db)
        from .governance_finality import history_init
        history_init(self.db)
        self.db.execute('CREATE TABLE IF NOT EXISTS democracy_consumed_statements (id TEXT PRIMARY KEY)')
        self.db.execute('CREATE TABLE IF NOT EXISTS democracy_delegation_sequence (community_id TEXT,member_id TEXT,category TEXT,sequence INTEGER,PRIMARY KEY(community_id,member_id,category))')
        self.db.execute('CREATE TABLE IF NOT EXISTS democracy_membership_epoch (community_id TEXT,member_id TEXT,epoch INTEGER,PRIMARY KEY(community_id,member_id))')
        self.db.execute('CREATE TABLE IF NOT EXISTS democracy_vote_revision (ballot_id TEXT,voter_id TEXT,revision INTEGER,PRIMARY KEY(ballot_id,voter_id))')
        self.db.commit()
        from .pq_anonymous_elections import PQAnonymousElections
        self.pq_anonymous = PQAnonymousElections(self.db)

    def close(self) -> None:
        self.db.close()

    def _delegation_sequence(self,cid,mid,category,sequence):
        row=self.db.execute('SELECT sequence FROM democracy_delegation_sequence WHERE community_id=? AND member_id=? AND category=?',(cid,mid,category)).fetchone()
        if sequence is None:
            if row:raise ValueError('legacy delegation cannot replace versioned authorization')
        else:
            if sequence!=(row[0]+1 if row else 1):raise ValueError('delegation sequence must be consecutive')
            self.db.execute('INSERT OR REPLACE INTO democracy_delegation_sequence VALUES (?,?,?,?)',(cid,mid,category,sequence))

    def _consume_statement(self, statement):
        from .governance_finality import digest as canonical_digest
        try:
            self.db.execute('INSERT INTO democracy_consumed_statements VALUES (?)',(canonical_digest(statement),))
        except sqlite3.IntegrityError as exc:
            raise ValueError('replayed governance statement') from exc

    def decision_history(self, ballot_id):
        from .governance_finality import snapshot, verify_history
        with self.lock, transaction(self.db):
            verify_history(snapshot(self.db))
            records=[]
            for raw,h in self.db.execute('SELECT record_json,hash FROM governance_history ORDER BY ordinal'):
                r=json.loads(raw)
                if r['kind'] in ('public-tally','anonymous-tally') and r['body'].get('ballot_id')==ballot_id:
                    records.append(dict(r,hash=h))
            return records

    def set_charter(self, community_id: str, charter: dict, now: int | None = None) -> dict:
        validate_democracy_charter(charter)
        now_ts = int(time.time()) if now is None else int(now)
        with self.lock, transaction(self.db):
            self.db.execute(
                'INSERT OR REPLACE INTO democracy_charters VALUES (?,?,?)',
                (community_id, json.dumps(charter, sort_keys=True), now_ts),
            )
            from .governance_finality import record
            record(self.db,'charter',{'community_id':community_id,'charter':charter,'at':now_ts,'authority':'local-operator'})
        return {'community_id': community_id, 'categories': sorted(charter['rules_by_category']), 'rights_enforced': list(INALIENABLE_RIGHTS)}

    def join_member(self, community_id: str, member_identity: dict, role: str = 'member', now: int | None = None) -> dict:
        mid = federated_identity(member_identity)
        now_ts = int(time.time()) if now is None else int(now)
        with self.lock, transaction(self.db):
            previous=self.db.execute('SELECT status FROM community_members WHERE community_id=? AND member_id=?',(community_id,mid)).fetchone()
            self.db.execute('INSERT OR IGNORE INTO democracy_membership_epoch VALUES (?,?,1)',(community_id,mid))
            if previous and previous[0]=='exited':self.db.execute('UPDATE democracy_membership_epoch SET epoch=epoch+1 WHERE community_id=? AND member_id=?',(community_id,mid))
            self.db.execute(
                "INSERT OR REPLACE INTO community_members VALUES (?,?,?,?,'active',?,NULL)",
                (community_id, mid, json.dumps(member_identity, sort_keys=True), role, now_ts),
            )
            from .governance_finality import record
            record(self.db,'membership',{'community_id':community_id,'member_id':mid,'identity':member_identity,'role':role,'at':now_ts,'authority':'local-operator'})
        return {'community_id': community_id, 'member_id': mid, 'status': 'active','epoch':self.db.execute('SELECT epoch FROM democracy_membership_epoch WHERE community_id=? AND member_id=?',(community_id,mid)).fetchone()[0]}

    def exercise_unconditional_exit(self, community_id: str, member_identity: dict, exit_proof: dict, now: int | None = None, *, membership_epoch: int | None = None) -> dict:
        """Constitutional right: ANY member may exit unilaterally at any time with zero approval & zero penalty,
        automatically revoking all their outgoing delegations and exporting their portable identity record."""
        mid = federated_identity(member_identity)
        now_ts = int(time.time()) if now is None else int(now)
        stmt = {'schema': 'ziokt.unconditional-exit.v1', 'community_id': community_id, 'member_id': mid}
        if membership_epoch is not None:
            if type(membership_epoch) is not int or membership_epoch<1:raise ValueError('invalid membership epoch')
            stmt.update(schema='ziokt.unconditional-exit.v2',membership_epoch=membership_epoch)
        if verify_declaration_proof(stmt, exit_proof) != mid:
            raise ValueError('unconditional exit must be signed by the exiting member')
        with self.lock, transaction(self.db):
            if not self.db.execute("SELECT 1 FROM community_members WHERE community_id=? AND member_id=? AND status='active'",(community_id,mid)).fetchone():
                raise ValueError('active membership required')
            epoch=self.db.execute('SELECT epoch FROM democracy_membership_epoch WHERE community_id=? AND member_id=?',(community_id,mid)).fetchone()
            actual=epoch[0] if epoch else 1
            if (membership_epoch is None and actual!=1) or (membership_epoch is not None and membership_epoch!=actual):raise ValueError('exit must bind current membership epoch')
            self._consume_statement(stmt)
            self.db.execute(
                "UPDATE community_members SET status='exited', exited_at=? WHERE community_id=? AND member_id=?",
                (now_ts, community_id, mid),
            )
            self.db.execute(
                "UPDATE vote_delegations SET status='revoked' WHERE community_id=? AND (delegator_id=? OR delegate_id=?)",
                (community_id, mid, mid),
            )
            from .governance_finality import record
            record(self.db,'exit',{'statement':stmt,'proof':exit_proof,'at':now_ts})
        return {
            'community_id': community_id,
            'member_id': mid,
            'status': 'exited',
            'exit_penalty': 0,
            'delegations_revoked': True,
            'portable_exit_proof': {'statement': stmt, 'proof': exit_proof},
        }

    def delegate_vote(
        self,
        community_id: str,
        delegator_identity: dict,
        delegate_identity: dict,
        category: str,
        ttl_seconds: int,
        delegator_proof: dict,
        revocable: bool = True,
        now: int | None = None,
        *, issued_at: int | None = None, sequence: int | None = None,
    ) -> dict:
        """Set a strictly revocable, time-bounded liquid democracy delegation (irrevocable delegation is VOID)."""
        validate_constitutional_clause({'revocable': revocable})
        if type(ttl_seconds) is not int or not (60 <= ttl_seconds <= MAX_DELEGATION_TTL_SECONDS):
            raise ConstitutionalViolationError('delegation ttl_seconds must be within [60, 365 days]')
        d_id = federated_identity(delegator_identity)
        t_id = federated_identity(delegate_identity)
        if d_id == t_id:
            raise ValueError('cannot delegate vote to self')
        now_ts = int(time.time()) if now is None else int(now)
        stmt = {
            'schema': 'ziokt.vote-delegation.v1',
            'community_id': community_id,
            'delegator_id': d_id,
            'delegate_id': t_id,
            'category': category,
            'ttl_seconds': ttl_seconds,
            'revocable': True,
        }
        if issued_at is not None or sequence is not None:
            if type(issued_at) is not int or type(sequence) is not int or sequence<1 or issued_at+ttl_seconds<=now_ts or not now_ts-300<=issued_at<=now_ts:raise ValueError('invalid signed delegation time or sequence')
            stmt.update(schema='ziokt.vote-delegation.v2',issued_at=issued_at,expires_at=issued_at+ttl_seconds,sequence=sequence)
        if verify_declaration_proof(stmt, delegator_proof) != d_id:
            raise ValueError('vote delegation must be signed by delegator')
        with self.lock, transaction(self.db):
            row=self.db.execute('SELECT charter_json FROM democracy_charters WHERE community_id=?',(community_id,)).fetchone()
            if row:
                rules=json.loads(row[0])['rules_by_category']; rule=rules.get(category,rules['default'])
                if rule['mode']!='liquid_democracy' or ttl_seconds>rule.get('max_delegation_ttl_seconds',90*86400):
                    raise ValueError('delegation not allowed by category rule or TTL exceeded')
            active=self.db.execute("SELECT COUNT(*) FROM community_members WHERE community_id=? AND member_id IN (?,?) AND status='active'",(community_id,d_id,t_id)).fetchone()[0]
            if active!=2:raise ValueError('delegator and delegate must both be active')
            self._delegation_sequence(community_id,d_id,category,sequence)
            self._consume_statement(stmt)
            self.db.execute(
                "INSERT OR REPLACE INTO vote_delegations VALUES (?,?,?,?,?,'active')",
                (community_id, d_id, category, t_id, (issued_at if issued_at is not None else now_ts) + ttl_seconds),
            )
            from .governance_finality import record
            record(self.db,'delegate',{'statement':stmt,'proof':delegator_proof,'at':now_ts,'expires':(issued_at if issued_at is not None else now_ts)+ttl_seconds})
        return {'community_id': community_id, 'delegator_id': d_id, 'delegate_id': t_id, 'category': category, 'revocable': True}

    def revoke_vote_delegation(self, community_id: str, delegator_identity: dict, category: str, proof: dict, *, sequence: int | None = None, now: int | None = None) -> dict:
        d_id = federated_identity(delegator_identity)
        stmt = {'schema': 'ziokt.vote-delegation-revoke.v1', 'community_id': community_id, 'delegator_id': d_id, 'category': category}
        if sequence is not None:
            if type(sequence) is not int or sequence<1:raise ValueError('invalid sequence')
            stmt.update(schema='ziokt.vote-delegation-revoke.v2',sequence=sequence)
        if verify_declaration_proof(stmt, proof) != d_id:
            raise ValueError('delegation revocation must be signed by delegator')
        with self.lock, transaction(self.db):
            self._delegation_sequence(community_id,d_id,category,sequence)
            self._consume_statement(stmt)
            self.db.execute(
                "UPDATE vote_delegations SET status='revoked' WHERE community_id=? AND delegator_id=? AND category=?",
                (community_id, d_id, category),
            )
            from .governance_finality import record
            record(self.db,'revoke-delegation',{'statement':stmt,'proof':proof,'at':int(time.time()) if now is None else int(now)})
        return {'delegator_id': d_id, 'category': category, 'status': 'revoked'}

    def open_ballot(
        self, community_id: str, category: str, title: str, payload: dict | None = None,
        seed: str = '', now: int | None = None, *, anonymous_issuer_key: str | None = None, issuer_only: bool = False,
    ) -> dict:
        """Open a charter-governed ballot, freezing an electorate for anonymous rules."""
        if payload is not None:
            validate_constitutional_clause(payload)
        now_ts = current_time(now)
        with self.lock, transaction(self.db):
            row = self.db.execute('SELECT charter_json FROM democracy_charters WHERE community_id=?', (community_id,)).fetchone()
            if not row:
                raise ValueError('no democracy charter configured for community')
            charter = json.loads(row[0])
            rule = charter['rules_by_category'].get(category) or charter['rules_by_category']['default']
            anonymous = rule.get('ballot_privacy') == 'anonymous'
            if anonymous:
                raise ValueError('N/O new anonymous ballots require pq_anonymous.open; legacy RSA creation disabled')
            if anonymous != (anonymous_issuer_key is not None) or (issuer_only and not anonymous):
                raise ValueError('anonymous ballots require their own issuer key and an anonymous charter rule')
            identity = {'community_id': community_id, 'category': category, 'title': title, 'ts': now_ts, 'seed': seed}
            identity.update(payload=payload, rule=rule)
            if anonymous:
                identity.update(issuer_key=anonymous_issuer_key)
            bid = digest(identity)
            eff_seed = seed or bid
            self.db.execute(
                "INSERT INTO democracy_ballots VALUES (?,?,?,?,?,?,?,'open',?)",
                (bid, community_id, category, title, rule['mode'], json.dumps(rule, sort_keys=True), eff_seed, now_ts),
            )
            from .governance_finality import record, canon
            self.db.execute("INSERT INTO governance_manifest VALUES (?,?)", (bid, canon(dict(identity, effective_seed=eff_seed)).decode()))
            record(self.db, "ballot-open", {"ballot_id":bid,"manifest":dict(identity, effective_seed=eff_seed)})
            manifest = None
            if anonymous:
                members = [r[0] for r in self.db.execute(
                    "SELECT member_id FROM community_members WHERE community_id=? AND status='active' "
                    "AND (? != 'representative_council' OR role='representative') ORDER BY member_id LIMIT ?",
                    (community_id, rule['mode'], MAX_ELECTORATE + 1),
                )]
                if rule['mode']=='representative_council' and rule.get('require_term'):
                    from .personnel import representative_ids
                    members=sorted(representative_ids(self.db,community_id,category,rule,now_ts))
                if rule['mode'] == 'sortition_jury':
                    # The seed is supplied by the community and can be independently checked.
                    if not seed:
                        raise ValueError('anonymous sortition requires an explicit public seed')
                    if len(members) > MAX_ELECTORATE:
                        raise ValueError('anonymous sortition candidate roster exceeds ballot limit')
                    members = select_sortition_panel(members, eff_seed, int(rule.get('panel_size', 5)))
                manifest = self.anonymous.open(
                    bid, community_id, category, title, rule, eff_seed, anonymous_issuer_key, now_ts, members, payload,
                    issuer_only=issuer_only,
                )
        result = {'ballot_id': bid, 'mode': rule['mode'], 'category': category, 'seed': eff_seed}
        if manifest is not None:
            result['anonymous_manifest'] = manifest
        return result

    def open_pq_ballot(self, community_id, category, title, payload, roster, network, nonce, *, seed=''):
        """Experimental single-vote PQ path. Roster is operator-pinned ML-DSA keys;
        keys must be independently bound to member IDs, not inferred from classic keys.
        """
        validate_constitutional_clause(payload)
        with self.lock:
            row=self.db.execute('SELECT charter_json FROM democracy_charters WHERE community_id=?',(community_id,)).fetchone()
            if not row:raise ValueError('no charter')
            rules=json.loads(row[0])['rules_by_category'];rule=rules.get(category,rules['default'])
            if rule.get('ballot_privacy')!='anonymous' or rule['mode'] not in ('direct_democracy','representative_council','sortition_jury','quadratic_voting','consensus_with_fallback'):raise ValueError('unsupported PQ anonymous charter mode')
            now=self.pq_anonymous.clock()
            eligible=[x[0] for x in self.db.execute("SELECT member_id FROM community_members WHERE community_id=? AND status='active' AND (?!='representative_council' OR role='representative') ORDER BY member_id",(community_id,rule['mode']))]
            if rule['mode']=='representative_council' and rule.get('require_term'):
                from .personnel import representative_ids
                eligible=sorted(representative_ids(self.db,community_id,category,rule,now))
            if rule['mode']=='sortition_jury':
                if not seed:raise ValueError('public jury seed required')
                eligible=select_sortition_panel(eligible,seed,rule.get('panel_size',5))
            if set(eligible)!=set(roster):raise ValueError('PQ roster must equal eligible native membership')
            enroll=now+rule['enrollment_window_seconds'];commit=enroll+rule['commit_window_seconds']
            manifest={'profile':'experimental-pq-ring-v2','generation':'F','network':network,'community':community_id,'category':category,'nonce':nonce,'payload':{'title':title,'mandate':payload,'jury_seed':seed},'roster':roster,'rule':rule,'start':now,'enroll_end':enroll,'commit_end':commit,'reveal_end':commit+rule['reveal_window_seconds'],'quorum_pct':rule.get('quorum_pct',20),'threshold_pct':rule.get('pass_threshold_pct',50),'verifier_sha256':self.pq_anonymous.verifier()[1]}
            return self.pq_anonymous.open(manifest)

    def adopt_anonymous_ballot(self, pinned_manifest: dict) -> dict:
        """Initialize a separate tally-only database from an authenticated manifest."""
        with self.lock, transaction(self.db):
            return self.anonymous.adopt_tally(pinned_manifest)

    def anonymous_ballot_manifest(self, ballot_id: str) -> dict:
        with self.lock:
            return self.anonymous.manifest(ballot_id)

    def anonymous_electorate(self, ballot_id: str) -> list[str]:
        """Return the frozen roster to a local election auditor."""
        with self.lock:
            self.anonymous.manifest(ballot_id)
            return [row[0] for row in self.db.execute(
                'SELECT member_id FROM anonymous_electors WHERE ballot_id=? ORDER BY member_id', (ballot_id,),
            )]

    def issue_anonymous_credential(self, ballot_id: str, member_id: str, blinded_request: str,
                                   member_proof: dict, issuer_private_key, *, now: int | None = None) -> dict:
        with self.lock, transaction(self.db):
            return self.anonymous.issue(
                ballot_id, member_id, blinded_request, member_proof, issuer_private_key, current_time(now),
            )

    def commit_anonymous_vote(self, ballot_id: str, commitment: dict, *, now: int | None = None) -> dict:
        with self.lock, transaction(self.db):
            return self.anonymous.commit(ballot_id, commitment, current_time(now))

    def reveal_anonymous_vote(self, ballot_id: str, reveal: dict, *, now: int | None = None) -> dict:
        with self.lock, transaction(self.db):
            return self.anonymous.reveal(ballot_id, reveal, current_time(now))

    def cancel_anonymous_ballot(self, ballot_id: str) -> dict:
        """Local administrator operation for withdrawing an election before finalization."""
        with self.lock, transaction(self.db):
            return self.anonymous.cancel(ballot_id)

    def export_anonymous_audit(self, ballot_id: str) -> dict:
        with self.lock:
            return self.anonymous.audit(ballot_id)

    def cast_vote(
        self,
        ballot_id: str,
        voter_identity: dict,
        choice: str,
        voter_proof: dict,
        weight_units: int = 1,
        rationale: str = '',
        now: int | None = None,
        *, revision: int | None = None,
    ) -> dict:
        vid = federated_identity(voter_identity)
        if choice not in ('yes', 'no', 'abstain', 'block'):
            raise ValueError('choice must be yes, no, abstain, or block')
        if type(weight_units) is not int or weight_units < 1:
            raise ValueError('weight_units must be integer >= 1')
        now_ts = int(time.time()) if now is None else int(now)
        stmt = {'schema': 'ziokt.ballot-vote.v1', 'ballot_id': ballot_id, 'voter_id': vid, 'choice': choice, 'weight_units': weight_units}
        if revision is not None:
            if type(revision) is not int or revision<1:raise ValueError('positive revision required')
            stmt.update(schema='ziokt.ballot-vote.v2',revision=revision,rationale=rationale)
        if verify_declaration_proof(stmt, voter_proof) != vid:
            raise ValueError('vote must be signed by voter')
        with self.lock, transaction(self.db):
            b = self.db.execute('SELECT community_id, mode, rule_json, status FROM democracy_ballots WHERE ballot_id=?', (ballot_id,)).fetchone()
            if not b or b[3] != 'open':
                raise ValueError('ballot not open')
            cid, mode, rule_json, _ = b
            rule = json.loads(rule_json)
            if rule.get('ballot_privacy') == 'anonymous':
                raise ValueError('anonymous ballot requires a credential and commitment')
            m = self.db.execute(
                "SELECT role FROM community_members WHERE community_id=? AND member_id=? AND status='active'",
                (cid, vid),
            ).fetchone()
            if not m:
                raise ValueError('only active community members may vote')
            if mode == 'quadratic_voting':
                credits = int(rule.get('voice_credits_per_member', 100))
                if weight_units * weight_units > credits:
                    raise ValueError(f'quadratic cost {weight_units**2} exceeds voice_credits_per_member={credits}')
            elif weight_units != 1:
                raise ValueError(f'mode {mode} enforces weight_units=1 (1 member = 1 vote)')
            self._consume_statement(stmt)
            if revision is not None:
                previous=self.db.execute('SELECT revision FROM democracy_vote_revision WHERE ballot_id=? AND voter_id=?',(ballot_id,vid)).fetchone()
                if revision!=(previous[0]+1 if previous else 1):raise ValueError('vote revision must be consecutive')
                self.db.execute('INSERT OR REPLACE INTO democracy_vote_revision VALUES (?,?,?)',(ballot_id,vid,revision))
            elif self.db.execute('SELECT 1 FROM democracy_vote_revision WHERE ballot_id=? AND voter_id=?',(ballot_id,vid)).fetchone():
                raise ValueError('legacy vote cannot replace v2 vote')
            from .governance_finality import record
            record(self.db, 'vote', {'statement':stmt,'proof':voter_proof,'identity':voter_identity,'accepted_at':now_ts,'rationale_unsigned':rationale})
            self.db.execute(
                'INSERT OR REPLACE INTO ballot_votes VALUES (?,?,?,?,?,?)',
                (ballot_id, vid, choice, weight_units, rationale, now_ts),
            )
        return {'ballot_id': ballot_id, 'voter_id': vid, 'choice': choice, 'weight_units': weight_units}

    def tally_ballot(self, ballot_id: str, now: int | None = None) -> dict:
        """Tally a ballot according to its configured democracy mode (direct, liquid, quadratic, council, consensus, sortition)."""
        now_ts = current_time(now)
        with self.lock, transaction(self.db):
            b = self.db.execute(
                'SELECT community_id, category, mode, rule_json, seed, status FROM democracy_ballots WHERE ballot_id=?',
                (ballot_id,),
            ).fetchone()
            if not b:
                raise ValueError('unknown ballot_id')
            cid, category, mode, rule_json, seed, _ = b
            rule = json.loads(rule_json)
            if rule.get('ballot_privacy') == 'anonymous':
                result=self.anonymous.tally(ballot_id, now_ts)
                from .governance_finality import record
                record(self.db,'anonymous-tally',{'ballot_id':ballot_id,'as_of':now_ts,'result':result})
                return result
            active_members = [
                (r[0], r[1])
                for r in self.db.execute(
                    "SELECT member_id, role FROM community_members WHERE community_id=? AND status='active'", (cid,)
                ).fetchall()
            ]
            active_ids = {m[0] for m in active_members}
            direct_votes = {
                r[0]: (r[1], int(r[2]))
                for r in self.db.execute(
                    'SELECT voter_id, choice, weight_units FROM ballot_votes WHERE ballot_id=?', (ballot_id,)
                ).fetchall()
                if r[0] in active_ids
            }

            if mode == 'sortition_jury':
                panel = set(select_sortition_panel(list(active_ids), seed, int(rule.get('panel_size', 5))))
                eligible_ids = panel
                effective_votes = {v: direct_votes[v] for v in direct_votes if v in panel}
            elif mode == 'representative_council':
                from .personnel import representative_ids
                reps = representative_ids(self.db,cid,category,rule,now_ts)
                eligible_ids = reps
                effective_votes = {v: direct_votes[v] for v in direct_votes if v in reps}
            elif mode == 'liquid_democracy':
                eligible_ids = active_ids
                # Load active non-expired delegations for this category (or 'default')
                d_rows = self.db.execute(
                    "SELECT delegator_id, delegate_id, category FROM vote_delegations "
                    "WHERE community_id=? AND status='active' AND expires>? AND category IN (?, 'default')",
                    (cid, now_ts, category),
                ).fetchall()
                del_map: dict[str, str] = {}
                for delegator, delegate, cat in d_rows:
                    if delegator in active_ids and delegate in active_ids:
                        if delegator not in del_map or cat == category:
                            del_map[delegator] = delegate

                # Resolve transitive delegations with cycle protection; direct vote ALWAYS overrides proxy!
                effective_votes: dict[str, tuple[str, int]] = {}
                for mid in active_ids:
                    if mid in direct_votes:
                        effective_votes[mid] = direct_votes[mid]
                        continue
                    cur = mid
                    visited = {cur}
                    while cur in del_map and cur not in direct_votes:
                        nxt = del_map[cur]
                        if nxt in visited:
                            break  # cycle detected -> abstain safely
                        visited.add(nxt)
                        cur = nxt
                    if cur in direct_votes:
                        effective_votes[mid] = direct_votes[cur]
            else:
                eligible_ids = active_ids
                effective_votes = direct_votes

            result = tally_effective_votes(ballot_id, rule, len(eligible_ids), effective_votes.values())
            from .governance_finality import record
            delegations=list(self.db.execute('SELECT * FROM vote_delegations WHERE community_id=? ORDER BY delegator_id,category',(cid,)))
            record(self.db,'public-tally',{'ballot_id':ballot_id,'as_of':now_ts,'rule':rule,'active_members':sorted(active_members),'eligible_ids':sorted(eligible_ids),'direct_votes':direct_votes,'effective_votes':effective_votes,'delegations':delegations,'result':result})
            self.db.execute('UPDATE democracy_ballots SET status=? WHERE ballot_id=?', (result['status'], ballot_id))
        return result

    def file_due_process_notice(self, community_id: str, target_member_id: str, reason: str, now: int | None = None) -> dict:
        """Enforce due_process_and_auditability: disciplinary proposals require a written reason & reply window."""
        if not isinstance(reason, str) or len(reason.strip()) < 10:
            raise ConstitutionalViolationError('due_process_and_auditability violation: written reason (>=10 chars) required')
        now_ts = int(time.time()) if now is None else int(now)
        nid = digest({'cid': community_id, 'target': target_member_id, 'reason': reason, 'ts': now_ts})
        with self.lock, transaction(self.db):
            self.db.execute(
                'INSERT INTO due_process_notices VALUES (?,?,?,?,NULL,?)',
                (nid, community_id, target_member_id, reason.strip(), now_ts),
            )
            from .governance_finality import record
            record(self.db,'notice',{'id':nid,'community_id':community_id,'target':target_member_id,'reason':reason.strip(),'original_reason':reason,'at':now_ts,'authority':'local-operator'})
        return {'notice_id': nid, 'target_member_id': target_member_id, 'due_process_recorded': True}

    def appoint_representative(self,community_id,category,member_identity,start,end,nonce,proof,now=None):
        from .personnel import appoint
        return appoint(self,community_id,category,member_identity,start,end,nonce,proof,now)

    def recall_representative(self,term_id,reason,nonce,proofs,now=None):
        from .personnel import recall
        return recall(self,term_id,reason,nonce,proofs,now)

    def reply_due_process_notice(self,notice_id,member_identity,response,proof,now=None):
        from .personnel import reply
        return reply(self,notice_id,member_identity,response,proof,now)

    def resolve_due_process_notice(self,notice_id,outcome,reason,now=None):
        from .personnel import resolve
        return resolve(self,notice_id,outcome,reason,now)

    def execute_passed_ballot_via_governance(
        self,
        ballot_id: str,
        governance,
        action: str,
        params: dict,
        authority_proof: dict,
        *,
        ticket_id: str | None = None,
        service_endpoint: str | None = None,
        service_id: str | None = None,
        co_approvals: list[dict] | None = None,
        execute_native: bool = False,
        proposal_nonce: str | None = None,
        now: int | None = None,
        execution_policy: str = "recorded-decision",
        resolution_id: str | None = None,
    ) -> dict:
        """Bridge a PASSED democratic ballot to CrossAppGovernanceEngine & real native service execution.
        NEVER assumes a passed vote auto-executes external services:
          - Rejects ballots that have not passed (`status != 'passed'`).
          - Tier-1 (`delegatable`) actions require a valid `ticket_id` and delegate signature.
          - Tier-2 (`native_confirmation_required`) actions open a governance proposal and ONLY mark
            `confirmed_executed` if the target native service executes & signs its `native_receipt`.
        """
        validate_constitutional_clause(params)
        if execution_policy not in ('recorded-decision','live-at-dispatch','native-only/advisory'):
            raise ValueError('unknown execution policy')
        if execution_policy=='native-only/advisory':raise ValueError('advisory decision has no dispatch authority')
        if execution_policy=='live-at-dispatch':self.tally_ballot(ballot_id,now)
        historical=self.decision_history(ballot_id)
        passed=[r for r in historical if r['body']['result']['status']=='passed']
        selected=next((r for r in passed if r['hash']==resolution_id),None) if resolution_id else (passed[-1] if passed else None)
        if resolution_id and selected is None:raise ValueError('unknown or non-passing historical decision')
        with self.lock:
            row = self.db.execute(
                'SELECT community_id, status, mode, rule_json FROM democracy_ballots WHERE ballot_id=?', (ballot_id,)
            ).fetchone()
            if not row:
                raise ValueError('unknown ballot_id')
            cid, status, mode, rule_json = row
            if status != 'passed' and not (execution_policy=='recorded-decision' and selected is not None):
                raise ValueError(f'ballot {ballot_id} has status={status}; only passed ballots may dispatch to governance')

        from .cross_app_governance import GOVERNANCE_POLICY_MATRIX
        spec = GOVERNANCE_POLICY_MATRIX.get(action)
        if not spec:
            raise ValueError(f'unknown governance action: {action}')
        bound=self.db.execute('SELECT body FROM governance_manifest WHERE ballot_id=?',(ballot_id,)).fetchone()
        if json.loads(rule_json).get('ballot_privacy') == 'anonymous' or bound:
            expected = {'action': action, 'params': params}
            if spec['tier'] == 'native_confirmation_required':
                expected.update(service_endpoint=service_endpoint, service_id=service_id)
                from .native_action_authorization import native_coordinate
                native_coordinate(service_endpoint, service_id)
            if proposal_nonce is not None or encoded(json.loads(bound[0])['payload'] if bound else self.anonymous_ballot_manifest(ballot_id)['payload']) != encoded(expected):
                raise ValueError('dispatched action must match the exact ballot mandate')
        audited_params = dict(params, _ballot_id=ballot_id, _democracy_mode=mode)

        if spec['tier'] == 'delegatable':
            if not ticket_id:
                raise ValueError('delegatable action requires a valid delegation ticket_id')
            return governance.execute_delegated_action(ticket_id, action, audited_params, authority_proof, now=now)

        # Tier-2: open native confirmation proposal first
        prop = governance.propose_native_action(
            cid, action, audited_params, authority_proof,
            now=now, service_endpoint=service_endpoint, service_id=service_id, co_approvals=co_approvals,
            proposal_nonce=proposal_nonce,
        )
        if execute_native:
            res = governance.execute_and_confirm_native_action(prop['proposal_id'], now=now)
            res['ballot_id'] = ballot_id
            return res
        prop['ballot_id'] = ballot_id
        return prop
