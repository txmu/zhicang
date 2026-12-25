from __future__ import annotations
"""Cross-App Governance Policy Matrix, Native Service Authorization & Conflict Engine.

Covers all built-in ecosystem services (ETP Forum, Netnews, WATChat, Shadow Chat, Mail,
Corium Assets/Vault/Forum/Cooperative/NNS/OpenCI/Governance/Custom Templates, Ziokt Community,
Ziokt Library & Site) plus extensible `ext:*` custom services:
  1. `delegatable` (14 operations): Scoped, time-bounded, revocable DelegationTicket.
  2. `native_confirmation_required` (29 operations): Community proposes; target native system MUST
     authorize, apply its native rules, and sign the v2 result receipt.
  3. `manual_resolution_required` (6 conflict types): Quarantined (`escalated_manual`), never auto-resolved.
"""
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import threading
import time

from .constitutional_democracy import validate_constitutional_clause
from .federated_declaration import (
    DeclarationRegistry,
    federated_identity,
    sign_declaration,
    verify_declaration_proof,
)
from .native_action_authorization import (
    NativeService, bounded_native_object, native_proposal_statement, verify_native_permit, verify_native_receipt,
)
from .protocol import encoded
from .social_identity import digest

GOVERNANCE_POLICY_MATRIX: dict[str, dict] = {
    # --- Tier 1: Delegatable (14 operations) ---
    'community.announcement.publish': {'tier': 'delegatable', 'target_service': 'community', 'description': 'Publish community-level signed announcement'},
    'community.catalog.sync': {'tier': 'delegatable', 'target_service': 'community', 'description': 'Synchronize read-only community view catalog metadata'},
    'etp_forum.thread.pin_recommendation': {'tier': 'delegatable', 'target_service': 'etp_forum', 'description': 'Suggest non-destructive featured/pinned thread label'},
    'netnews.digest.mirror': {'tier': 'delegatable', 'target_service': 'netnews', 'description': 'Mirror read-only Netnews group digest index'},
    'watchat.notice.broadcast': {'tier': 'delegatable', 'target_service': 'watchat', 'description': 'Broadcast non-administrative community notice in WATChat'},
    'shadow_chat.notice.relay': {'tier': 'delegatable', 'target_service': 'shadow_chat', 'description': 'Relay non-administrative community notice into Shadow Chat'},
    'mail.newsletter.announce': {'tier': 'delegatable', 'target_service': 'mail', 'description': 'Send opt-in community newsletter announcement via Mail'},
    'corium_forum.digest.index': {'tier': 'delegatable', 'target_service': 'corium_forum', 'description': 'Sync read-only digest index of Corium Forum discussions'},
    'corium_cooperative.charter.mirror': {'tier': 'delegatable', 'target_service': 'corium_cooperative', 'description': 'Mirror read-only public charter snapshot of Corium Cooperative'},
    'corium_nns.directory.cache': {'tier': 'delegatable', 'target_service': 'corium_nns', 'description': 'Refresh read-only Corium NNS namespace directory cache'},
    'corium_openci.status.badge_sync': {'tier': 'delegatable', 'target_service': 'corium_openci', 'description': 'Sync read-only Corium OpenCI build/verification status badges'},
    'corium_custom_template.schema.inspect': {'tier': 'delegatable', 'target_service': 'corium_custom_template', 'description': 'Index read-only schema & metadata of on-chain Corium custom templates'},
    'corium_governance.proposal.announce': {'tier': 'delegatable', 'target_service': 'corium_governance', 'description': 'Mirror read-only Corium on-chain governance proposal summaries'},
    'ziokt_library_site.catalog.publish': {'tier': 'delegatable', 'target_service': 'ziokt_library_site', 'description': 'Publish read-only catalog metadata for Ziokt Library & static site/blog'},

    # --- Tier 2: Native Confirmation Required (29 operations) ---
    'etp_forum.post.delete': {'tier': 'native_confirmation_required', 'target_service': 'etp_forum', 'description': 'Delete or redact an ETP Forum post'},
    'etp_forum.member.ban': {'tier': 'native_confirmation_required', 'target_service': 'etp_forum', 'description': 'Ban a member on ETP Forum'},
    'etp_forum.moderator.change': {'tier': 'native_confirmation_required', 'target_service': 'etp_forum', 'description': 'Add or remove ETP Forum moderator'},
    'netnews.article.cancel': {'tier': 'native_confirmation_required', 'target_service': 'netnews', 'description': 'Issue Netnews cancel control message'},
    'netnews.group.policy_update': {'tier': 'native_confirmation_required', 'target_service': 'netnews', 'description': 'Modify Netnews newsgroup moderation/retention policy'},
    'watchat.member.kick': {'tier': 'native_confirmation_required', 'target_service': 'watchat', 'description': 'Kick or ban participant from WATChat room'},
    'watchat.channel.key_rotate': {'tier': 'native_confirmation_required', 'target_service': 'watchat', 'description': 'Rotate WATChat encrypted channel keys'},
    'shadow_chat.room.kick': {'tier': 'native_confirmation_required', 'target_service': 'shadow_chat', 'description': 'Remove participant from Shadow Chat room'},
    'shadow_chat.session.key_ratchet_reset': {'tier': 'native_confirmation_required', 'target_service': 'shadow_chat', 'description': 'Reset Shadow Chat encrypted room ratchet keys'},
    'mail.account.revoke': {'tier': 'native_confirmation_required', 'target_service': 'mail', 'description': 'Suspend or revoke Mail account access'},
    'mail.routing.modify': {'tier': 'native_confirmation_required', 'target_service': 'mail', 'description': 'Change Mail domain/alias routing rules'},
    'corium_assets.title.seal': {'tier': 'native_confirmation_required', 'target_service': 'corium_assets', 'description': 'Permanently seal Corium ZKN/ZKC on Chain A'},
    'corium_assets.title.move': {'tier': 'native_confirmation_required', 'target_service': 'corium_assets', 'description': 'Move sovereign title on Vault Chain S'},
    'corium_assets.escrow.settle': {'tier': 'native_confirmation_required', 'target_service': 'corium_assets', 'description': 'Settle or refund Corium market escrow'},
    'corium_assets.template.activate': {'tier': 'native_confirmation_required', 'target_service': 'corium_assets', 'description': 'Activate Corium on-chain app template'},
    'corium_vault_chain.title.export': {'tier': 'native_confirmation_required', 'target_service': 'corium_vault_chain', 'description': 'Export sovereign title bundle from personal air-gapped vault chain S'},
    'corium_forum.post.moderate': {'tier': 'native_confirmation_required', 'target_service': 'corium_forum', 'description': 'Hide or moderate a Corium native Forum post'},
    'corium_forum.board.policy_change': {'tier': 'native_confirmation_required', 'target_service': 'corium_forum', 'description': 'Change Corium native Forum board rules'},
    'corium_cooperative.member.admit_or_expel': {'tier': 'native_confirmation_required', 'target_service': 'corium_cooperative', 'description': 'Admit or expel member in Corium Cooperative'},
    'corium_cooperative.treasury.authorize': {'tier': 'native_confirmation_required', 'target_service': 'corium_cooperative', 'description': 'Authorize Corium Cooperative controlled asset action'},
    'corium_nns.domain.transfer': {'tier': 'native_confirmation_required', 'target_service': 'corium_nns', 'description': 'Transfer .corix / NNS domain ownership'},
    'corium_nns.record.update': {'tier': 'native_confirmation_required', 'target_service': 'corium_nns', 'description': 'Modify authoritative Corium NNS resolution records'},
    'corium_openci.pipeline.approve': {'tier': 'native_confirmation_required', 'target_service': 'corium_openci', 'description': 'Approve Corium OpenCI release pipeline'},
    'corium_openci.validator_policy.update': {'tier': 'native_confirmation_required', 'target_service': 'corium_openci', 'description': 'Update Corium OpenCI work-weight/validator policy'},
    'corium_governance.proposal.vote': {'tier': 'native_confirmation_required', 'target_service': 'corium_governance', 'description': 'Cast binding vote on Corium on-chain governance proposal'},
    'corium_custom_template.state.mutate': {'tier': 'native_confirmation_required', 'target_service': 'corium_custom_template', 'description': 'Execute state-mutating transaction on a Corium custom on-chain template'},
    'corium_custom_template.upgrade': {'tier': 'native_confirmation_required', 'target_service': 'corium_custom_template', 'description': 'Upgrade an on-chain Corium custom app template via chain governance'},
    'ziokt_community.member.role_change': {'tier': 'native_confirmation_required', 'target_service': 'ziokt_community', 'description': 'Promote/demote/ban member in Ziokt native Community'},
    'ziokt_library_site.root.rebind': {'tier': 'native_confirmation_required', 'target_service': 'ziokt_library_site', 'description': 'Rebind published root hash for Ziokt Library/Static Site'},
}

MANUAL_CONFLICT_TYPES = {
    'service_claim_conflict': 'Two or more active communities hold incompatible exclusive/co-managed ownership claims on the same service coordinate',
    'revocation_race_conflict': 'Community declaration was revoked while delegated tickets or native proposals were still open',
    'membership_divergence_conflict': 'Member ban/admission status diverged across bound native services',
    'asset_authority_conflict': 'Corium on-chain title/escrow state conflicts with declared community role authority',
    'cooperative_charter_conflict': 'Corium on-chain Cooperative membership/charter diverges from federated community declaration',
    'shadow_chat_identity_conflict': 'Shadow Chat encrypted identity fingerprint mismatches declared community service identity',
    'declaration_equivocation_conflict': 'Same community authority signed two conflicting declaration revisions during a partition',
    'co_managed_authority_conflict': 'Co-managing communities submitted contradictory management proposals on a shared service',
}

MANUAL_DECISIONS = {'keep_a', 'keep_b', 'revoke_both', 'reconcile_native', 'dismiss_with_audit'}


def get_policy_matrix() -> dict:
    return {
        'schema': 'ziokt.cross-app-governance-policy.v1',
        'operations': GOVERNANCE_POLICY_MATRIX,
        'manual_conflict_types': MANUAL_CONFLICT_TYPES,
        'native_execution_contract': 'ziokt.native-confirmation-receipt.v2',
    }


def sign_governance_payload(payload: dict, signer_identity: dict, private_key) -> dict:
    """Reuse declaration/Social Identity cryptographic proof for governance tickets & receipts."""
    return sign_declaration(payload, signer_identity, private_key)


class CrossAppGovernanceEngine:
    """SQLite-backed cross-app governance engine enforcing delegation, native confirmation, real executor bridges, and manual conflicts."""

    def __init__(self, db_path: Path | str, declaration_registry: DeclarationRegistry):
        self.registry = declaration_registry
        self._native_services: dict[tuple[str, str, str], NativeService] = {}
        path = Path(db_path)
        from .governance_guard import guard_database
        guard_database(path)
        if path.is_symlink():
            raise ValueError('governance database path must not be a symlink')
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=15, check_same_thread=False)
        path.chmod(0o600)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.lock = threading.RLock()
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS delegation_tickets (
                ticket_id TEXT PRIMARY KEY,
                community_id TEXT NOT NULL,
                delegate_id TEXT NOT NULL,
                allowed_actions_json TEXT NOT NULL,
                expires INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                envelope BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS delegated_executions (
                exec_id TEXT PRIMARY KEY,
                ticket_id TEXT NOT NULL,
                community_id TEXT NOT NULL,
                action TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                executed_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS delegation_revocations (
                ticket_id TEXT PRIMARY KEY,
                envelope BLOB NOT NULL,
                revoked_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS delegated_execution_proofs (
                exec_id TEXT PRIMARY KEY,
                request_digest TEXT NOT NULL UNIQUE,
                envelope BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS native_confirm_proposals (
                proposal_id TEXT PRIMARY KEY,
                community_id TEXT NOT NULL,
                action TEXT NOT NULL,
                target_service TEXT NOT NULL,
                params_json TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending_native_confirmation', 'confirmed_executed', 'rejected_conflict')),
                created_at INTEGER NOT NULL,
                native_receipt_json TEXT,
                confirmed_at INTEGER,
                service_coordinate TEXT,
                co_approvals_json TEXT
            );
            CREATE TABLE IF NOT EXISTS native_signed_proposals (
                proposal_id TEXT PRIMARY KEY,
                signer_id TEXT NOT NULL,
                co_signers_json TEXT NOT NULL,
                approval_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS native_co_approval_proofs (
                proposal_id TEXT NOT NULL,
                community_id TEXT NOT NULL,
                proof_json TEXT NOT NULL,
                PRIMARY KEY (proposal_id, community_id)
            );
            CREATE TABLE IF NOT EXISTS manual_conflicts (
                conflict_id TEXT PRIMARY KEY,
                conflict_type TEXT NOT NULL,
                community_id TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('escalated_manual', 'resolved_manual')),
                created_at INTEGER NOT NULL,
                resolution_json TEXT,
                resolved_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS native_execution_journal (
                proposal_id TEXT PRIMARY KEY,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                attempt_state TEXT NOT NULL CHECK(attempt_state IN ('in_flight', 'confirmed', 'failed_recoverable')),
                last_error TEXT,
                updated_at INTEGER NOT NULL
            );
        ''')

    def close(self) -> None:
        self.db.close()

    def _require_active_community(self, community_id: str, now: int) -> dict:
        decl = self.registry.get(community_id, now=now)
        if not decl:
            raise ValueError('unknown community_id')
        if decl['state'] != 'active':
            raise ValueError(f'community declaration is {decl["state"]}; governance operations blocked')
        return decl

    def issue_delegation_ticket(self, envelope: dict, now: int | None = None) -> dict:
        now_ts = int(time.time()) if now is None else int(now)
        if not isinstance(envelope, dict) or set(envelope) != {'ticket', 'proof'}:
            raise ValueError('delegation envelope requires exact keys: ticket, proof')
        ticket = envelope['ticket']
        req = {'schema', 'community_id', 'delegate', 'allowed_actions', 'issued', 'expires', 'nonce'}
        if not isinstance(ticket, dict) or set(ticket) != req or ticket['schema'] != 'ziokt.delegation-ticket.v1':
            raise ValueError('exact delegation ticket schema required')
        decl = self._require_active_community(ticket['community_id'], now_ts)
        signer_id = verify_declaration_proof(ticket, envelope['proof'])
        if signer_id != decl['authority_id']:
            raise ValueError('only community authority may issue delegation tickets')
        delegate_id = federated_identity(ticket['delegate'])
        actions = ticket['allowed_actions']
        if not isinstance(actions, list) or not (1 <= len(actions) <= 16):
            raise ValueError('non-empty bounded allowed_actions required')
        for act in actions:
            spec = GOVERNANCE_POLICY_MATRIX.get(act)
            if not spec:
                raise ValueError(f'unknown governance action: {act}')
            if spec['tier'] != 'delegatable':
                raise ValueError(f'action "{act}" cannot be delegated (tier={spec["tier"]}; requires native confirmation)')
        if type(ticket['issued']) is not int or ticket['issued'] > now_ts or ticket['issued'] < 0:
            raise ValueError('invalid ticket issue time')
        if type(ticket['expires']) is not int or ticket['expires'] <= now_ts or ticket['expires'] <= ticket['issued']:
            raise ValueError('delegation ticket must expire in the future')
        if not isinstance(ticket['nonce'], str) or not 1 <= len(ticket['nonce']) <= 256:
            raise ValueError('invalid ticket nonce')
        tid = digest(ticket)
        with self.lock, self.db:
            self.db.execute('BEGIN IMMEDIATE')
            prior = self.db.execute('SELECT status, envelope FROM delegation_tickets WHERE ticket_id=?', (tid,)).fetchone()
            if prior:
                if json.loads(prior[1])['ticket'] != ticket:
                    raise ValueError('ticket digest collision or stored ticket corruption')
                if prior[0] == 'revoked' or self.db.execute('SELECT 1 FROM delegation_revocations WHERE ticket_id=?', (tid,)).fetchone():
                    raise ValueError('delegation ticket revoked; issue a new signed ticket with a new nonce')
            else:
                self.db.execute(
                    "INSERT INTO delegation_tickets VALUES (?,?,?,?,?,'active',?)",
                    (tid, ticket['community_id'], delegate_id, json.dumps(sorted(set(actions))), ticket['expires'], encoded(envelope)),
                )
        return {'ticket_id': tid, 'community_id': ticket['community_id'], 'delegate_id': delegate_id, 'status': 'active'}

    def revoke_delegation_ticket(self, ticket_id: str, revocation_envelope: dict, *, now: int | None = None) -> dict:
        now_ts=int(time.time()) if now is None else int(now)
        if not isinstance(revocation_envelope, dict) or set(revocation_envelope) != {'statement', 'proof'}:
            raise ValueError('revocation envelope requires statement and proof')
        stmt = revocation_envelope['statement']
        if not isinstance(stmt, dict) or stmt.get('action') != 'revoke_ticket' or stmt.get('ticket_id') != ticket_id:
            raise ValueError('invalid ticket revocation statement')
        with self.lock, self.db:
            self.db.execute('BEGIN IMMEDIATE')
            row = self.db.execute('SELECT community_id FROM delegation_tickets WHERE ticket_id=?', (ticket_id,)).fetchone()
            if not row:
                raise ValueError('unknown ticket_id')
            decl = self.registry.get(row[0],now=now_ts)
            if not decl or verify_declaration_proof(stmt, revocation_envelope['proof']) != decl['authority_id']:
                raise ValueError('only community authority may revoke delegation ticket')
            self.db.execute("UPDATE delegation_tickets SET status='revoked' WHERE ticket_id=?", (ticket_id,))
            self.db.execute('INSERT OR IGNORE INTO delegation_revocations VALUES (?,?,?)',
                            (ticket_id, encoded(revocation_envelope), now_ts))
        return {'ticket_id': ticket_id, 'status': 'revoked'}

    def execute_delegated_action(self, ticket_id: str, action: str, params: dict, delegate_proof: dict, now: int | None = None, *, request_nonce: str | None = None) -> dict:
        if not isinstance(params, dict):
            raise ValueError('delegated parameters must be an object')
        validate_constitutional_clause(params)
        if request_nonce is not None and (not isinstance(request_nonce, str) or not 1 <= len(request_nonce) <= 256):
            raise ValueError('invalid execution request nonce')
        now_ts = int(time.time()) if now is None else int(now)
        spec = GOVERNANCE_POLICY_MATRIX.get(action)
        if not spec:
            raise ValueError(f'unknown governance action: {action}')
        if spec['tier'] != 'delegatable':
            raise ValueError(f'action "{action}" requires native system confirmation and cannot run via delegation')
        with self.lock, self.db:
            self.db.execute('BEGIN IMMEDIATE')
            row = self.db.execute(
                'SELECT community_id, delegate_id, allowed_actions_json, expires, status, envelope FROM delegation_tickets WHERE ticket_id=?',
                (ticket_id,),
            ).fetchone()
            if not row:
                raise ValueError('unknown delegation ticket')
            cid, delegate_id, allowed_json, expires, status, raw = row
            if status != 'active':
                raise ValueError('delegation ticket revoked')
            if expires <= now_ts:
                raise ValueError('delegation ticket expired')
            decl = self._require_active_community(cid, now_ts)
            envelope = json.loads(raw)
            ticket = envelope['ticket']
            # Verify original signed ticket rather than trusting mutable projection columns.
            if (digest(ticket) != ticket_id or ticket['community_id'] != cid or
                federated_identity(ticket['delegate']) != delegate_id or ticket['expires'] != expires or
                sorted(set(ticket['allowed_actions'])) != json.loads(allowed_json) or
                verify_declaration_proof(ticket, envelope['proof']) != decl['authority_id'] or
                ticket['issued'] > now_ts):
                raise ValueError('delegation ticket projection or original authority mismatch')
            if self.db.execute('SELECT 1 FROM delegation_revocations WHERE ticket_id=?', (ticket_id,)).fetchone():
                raise ValueError('delegation ticket revoked')
            if action not in set(ticket['allowed_actions']):
                raise ValueError(f'action "{action}" not within ticket scope')
            stmt = {'ticket_id': ticket_id, 'community_id': cid, 'action': action, 'params': params}
            if request_nonce is not None:
                stmt.update(schema='ziokt.delegated-execution.v2', nonce=request_nonce)
            if verify_declaration_proof(stmt, delegate_proof) != delegate_id:
                raise ValueError('execution request must be signed by ticket delegate')
            request_digest = digest(stmt)
            prior = self.db.execute('SELECT exec_id FROM delegated_execution_proofs WHERE request_digest=?', (request_digest,)).fetchone()
            if prior:
                return {'exec_id': prior[0], 'status': 'executed_delegated', 'action': action, 'community_id': cid, 'replay': True}
            # Legacy requests do not carry a nonce. A previously recorded identical action is
            # conservatively treated as already accepted, not silently re-executed.
            if request_nonce is None:
                for old_id, old_params in self.db.execute('SELECT exec_id,payload_json FROM delegated_executions WHERE ticket_id=? AND action=?', (ticket_id, action)):
                    if json.loads(old_params) == params:
                        return {'exec_id': old_id, 'status': 'executed_delegated', 'action': action, 'community_id': cid, 'replay': True, 'legacy_unverified': True}
            exec_id = digest({'schema':'ziokt.delegated-execution-id.v2', 'request_digest':request_digest})
            self.db.execute('INSERT INTO delegated_executions VALUES (?,?,?,?,?,?)',
                            (exec_id, ticket_id, cid, action, json.dumps(params, sort_keys=True), now_ts))
            self.db.execute('INSERT INTO delegated_execution_proofs VALUES (?,?,?)',
                            (exec_id, request_digest, encoded({'statement':stmt, 'proof':delegate_proof})))
        return {'exec_id': exec_id, 'status': 'executed_delegated', 'action': action, 'community_id': cid, 'replay': False}

    def _co_managers_for(self, target_service: str, endpoint: str | None, service_id: str | None, now_ts: int) -> list[dict]:
        if not endpoint or not service_id:
            return []
        users = self.registry.communities_using_service(target_service, endpoint, service_id, now=now_ts)
        return [u for u in users if u['relation'] == 'co_managed']

    @staticmethod
    def _declared_binding(declaration, coordinate):
        return next((s for s in declaration['statement']['services']
                     if (s['service_type'], s['endpoint'], s['service_id']) == coordinate), None)

    def register_native_service(self, service: NativeService) -> None:
        """Load an independently trusted service key and allowlist from local operator configuration."""
        if not isinstance(service, NativeService):
            raise ValueError('operator-configured NativeService required')
        for action in service.actions:
            spec = GOVERNANCE_POLICY_MATRIX.get(action)
            if not spec or (spec['tier'], spec['target_service']) != ('native_confirmation_required', service.target_service):
                raise ValueError('native action is outside the configured service policy')
        with self.lock:
            if service.coordinate in self._native_services:
                raise ValueError('native service coordinate already registered')
            self._native_services[service.coordinate] = NativeService(
                *service.coordinate, service.authority, service.actions, service.adapter,
            )

    def propose_native_action(
        self, community_id: str, action: str, params: dict, authority_proof: dict,
        now: int | None = None, service_endpoint: str | None = None, service_id: str | None = None,
        co_approvals: list[dict] | None = None, *, proposal_nonce: str | None = None,
    ) -> dict:
        """Record a community request. The target service separately authorizes execution."""
        now_ts = int(time.time()) if now is None else int(now)
        spec = GOVERNANCE_POLICY_MATRIX.get(action)
        if not spec:
            raise ValueError(f'unknown governance action: {action}')
        if spec['tier'] != 'native_confirmation_required':
            raise ValueError(f'action "{action}" is not a native_confirmation_required action')
        stmt = native_proposal_statement(
            community_id, action, params, service_endpoint, service_id, nonce=proposal_nonce,
        )
        params = stmt['params']
        validate_constitutional_clause(params)
        decl = self._require_active_community(community_id, now_ts)
        if verify_declaration_proof(stmt, authority_proof) != decl['authority_id']:
            raise ValueError('proposal must be signed by community authority')

        target_service = spec['target_service']
        bound = stmt['schema'] == 'ziokt.native-proposal.v2'
        coordinate = (target_service, service_endpoint, service_id) if bound else None
        if bound and self._declared_binding(decl, coordinate) is None:
            raise ValueError('native proposal must name a declared target service coordinate')
        if not bound:
            for svc in decl['statement']['services']:
                if svc['service_type'] == target_service and svc.get('relation') == 'co_managed':
                    peers = self._co_managers_for(svc['service_type'], svc['endpoint'], svc['service_id'], now_ts)
                    if len(peers) > 1:
                        raise ValueError('service_coordinate_required_for_comanaged_service')
        coord = '|'.join(coordinate) if bound else None
        co_managers = self._co_managers_for(target_service, service_endpoint, service_id, now_ts)
        co_mgr_ids = {u['community_id'] for u in co_managers}
        signers = {community_id: decl['authority_id']}
        signed_approvals = {community_id: authority_proof}
        if len(co_mgr_ids) > 1:
            if community_id not in co_mgr_ids:
                raise ValueError('co_managed_quorum_required: proposing community is not a co-manager')
            for item in co_approvals or []:
                if not isinstance(item, dict) or set(item) != {'community_id', 'proof'}:
                    raise ValueError('co_approvals entry requires community_id and proof')
                c_cid = item['community_id']
                if c_cid not in co_mgr_ids:
                    raise ValueError(f'co-approver {c_cid} is not a co_managed steward of this service')
                c_decl = self._require_active_community(c_cid, now_ts)
                if verify_declaration_proof(stmt, item['proof']) != c_decl['authority_id']:
                    raise ValueError(f'invalid co-approval signature from {c_cid}')
                signers[c_cid] = c_decl['authority_id']
                signed_approvals[c_cid] = item['proof']
            if len(signers) * 2 <= len(co_mgr_ids):
                raise ValueError(f'co_managed_quorum_required: {len(signers)}/{len(co_mgr_ids)} co-managers approved')

        pid = digest(stmt) if bound else digest({'stmt': stmt, 'ts': now_ts})
        conflict_id = None
        with self.lock, self.db:
            self.db.execute('BEGIN IMMEDIATE')
            previous = self.db.execute('SELECT status, co_approvals_json FROM native_confirm_proposals WHERE proposal_id=?',
                                       (pid,)).fetchone()
            if previous is not None:
                return self._proposal_result(pid, action, target_service, previous[0], json.loads(previous[1]))
            if len(co_mgr_ids) > 1:
                pending = self.db.execute(
                    "SELECT proposal_id, community_id, params_json FROM native_confirm_proposals "
                    "WHERE service_coordinate=? AND action=? AND status='pending_native_confirmation'",
                    (coord, action),
                ).fetchall()
                for other_pid, other_cid, other_params_json in pending:
                    other_params = json.loads(other_params_json)
                    if other_params == params:
                        continue
                    conflict = self._record_conflict_locked(
                        'co_managed_authority_conflict', community_id, {
                            'service_coordinate': coord, 'action': action,
                            'existing_proposal': {'proposal_id': other_pid, 'community_id': other_cid, 'params': other_params},
                            'conflicting_proposal': {'community_id': community_id, 'params': params,
                                                     'co_approved_by': sorted(signers)},
                        }, now_ts,
                    )
                    self.db.execute("UPDATE native_confirm_proposals SET status='rejected_conflict' WHERE proposal_id=?",
                                    (other_pid,))
                    conflict_id = conflict['conflict_id']
            if conflict_id is None:
                self.db.execute(
                    "INSERT INTO native_confirm_proposals VALUES (?,?,?,?,?,'pending_native_confirmation',?,NULL,NULL,?,?)",
                    (pid, community_id, action, target_service, encoded(params).decode(), now_ts, coord,
                     json.dumps(sorted(signers))),
                )
                if bound:
                    self.db.execute('INSERT INTO native_signed_proposals VALUES (?,?,?,?)', (
                        pid, decl['authority_id'], json.dumps(signers, sort_keys=True),
                        encoded({'statement': stmt, 'proof': authority_proof}).decode(),
                    ))
                    self.db.executemany('INSERT INTO native_co_approval_proofs VALUES (?,?,?)', [(pid, manager, encoded(proof).decode()) for manager,proof in signed_approvals.items()])
        if conflict_id is not None:
            raise ValueError(f'co_managed_authority_conflict escalated for manual review: {conflict_id}')
        return self._proposal_result(pid, action, target_service, 'pending_native_confirmation', sorted(signers))

    @staticmethod
    def _proposal_result(pid, action, service, status, approvers):
        return {
            'proposal_id': pid, 'status': status, 'action': action, 'target_service': service,
            'co_approved_by': approvers, 'executed': status == 'confirmed_executed',
        }

    def _native_row(self, proposal_id):
        row = self.db.execute(
            'SELECT p.community_id, p.action, p.target_service, p.params_json, p.status, p.service_coordinate, '
            's.signer_id, s.co_signers_json, p.native_receipt_json, s.approval_json '
            'FROM native_confirm_proposals p LEFT JOIN native_signed_proposals s USING (proposal_id) WHERE proposal_id=?',
            (proposal_id,),
        ).fetchone()
        if row is None:
            raise ValueError('unknown proposal_id')
        return row

    def _native_context(self, proposal_id, row):
        cid, action, target, params, _, coordinate, signer, _, _, approval = row
        if not coordinate or not signer:
            raise ValueError('native_signed_coordinate_required: re-propose with a signed v2 service coordinate')
        _, endpoint, service_id = coordinate.split('|', 2)
        original = json.loads(approval)
        statement = original['statement']
        expected = native_proposal_statement(cid, action, json.loads(params), endpoint, service_id, nonce=statement.get('nonce'))
        if encoded(statement) != encoded(expected) or digest(statement) != proposal_id or verify_declaration_proof(statement,original['proof']) != signer:
            raise ValueError('stored native approval does not match original signed proposal')
        return {
            'proposal_id': proposal_id, 'idempotency_key': proposal_id, 'community_id': cid,
            'action': action, 'target_service': target, 'service_endpoint': endpoint, 'service_id': service_id,
            'params': bounded_native_object(json.loads(params)), 'community_approval': json.loads(approval),
        }

    def native_proposal_context(self, proposal_id: str) -> dict:
        """Read a signed proposal for a separately operated native service."""
        with self.lock:
            return self._native_context(proposal_id, self._native_row(proposal_id))

    def _registered_service(self, context):
        coordinate = context['target_service'], context['service_endpoint'], context['service_id']
        service = self._native_services.get(coordinate)
        if service is None or context['action'] not in service.actions:
            raise ValueError('native_service_not_configured: register the target authority and allowed action')
        return service

    def _live_error(self, context, row, service, now):
        cid = context['community_id']
        decl = self.registry.get(cid, now=now)
        if decl is None or decl['state'] != 'active' or decl['authority_id'] != row[6]:
            return 'revocation_race_conflict'
        binding = self._declared_binding(decl, service.coordinate)
        if binding is None:
            return 'native_service_binding_changed'
        authority = decl['statement']['authority']
        if (authority['algorithm'], authority['public_key']) == (service.authority['algorithm'], service.authority['public_key']):
            return 'native_authority_must_be_independent'
        if binding.get('service_counter_proof') and binding['service_identity'] != service.authority:
            return 'native_service_binding_changed'
        live = self._co_managers_for(*service.coordinate, now)
        if len(live) > 1:
            signers = json.loads(row[7])
            proofs = dict(self.db.execute('SELECT community_id,proof_json FROM native_co_approval_proofs WHERE proposal_id=?', (context['proposal_id'],)))
            approval = context['community_approval']
            proofs.setdefault(cid, encoded(approval['proof']).decode())
            valid = set()
            for item in live:
                manager = item['community_id']
                if manager not in signers or manager not in proofs:
                    continue
                current = self.registry.get(manager, now=now)
                try:
                    if current and current['state']=='active' and current['authority_id']==signers[manager] and verify_declaration_proof(approval['statement'],json.loads(proofs[manager]))==signers[manager]:
                        valid.add(manager)
                except (ValueError, TypeError, KeyError):
                    continue
            if cid not in valid or len(valid) * 2 <= len(live):
                return 'co_managed_quorum_lost_before_confirmation'
        return None

    def _reject_live_conflict(self, context, error, now):
        conflict = self._record_conflict_locked('revocation_race_conflict', context['community_id'], {
            'proposal_id': context['proposal_id'], 'action': context['action'], 'reason': error,
        }, now)
        self.db.execute("UPDATE native_confirm_proposals SET status='rejected_conflict' WHERE proposal_id=?",
                        (context['proposal_id'],))
        return f'{error}: escalated for manual review ({conflict["conflict_id"]})'

    def confirm_native_action(self, proposal_id: str, native_receipt: dict, *, now: int | None = None) -> dict:
        """Verify a scoped v2 receipt against locally configured native authority."""
        now_ts = int(time.time()) if now is None else int(now)
        error = None
        with self.lock, self.db:
            self.db.execute('BEGIN IMMEDIATE')
            row = self._native_row(proposal_id)
            if row[4] == 'confirmed_executed' and row[8] is not None:
                if encoded(native_receipt) != encoded(json.loads(row[8])):
                    raise ValueError('native receipt differs from the recorded receipt')
                return self._execution_result(proposal_id, row[2], replay=True)
            if row[4] != 'pending_native_confirmation':
                raise ValueError(f'proposal already finalized as {row[4]}')
            context = self._native_context(proposal_id, row)
            service = self._registered_service(context)
            verify_native_receipt(context, native_receipt, federated_identity(service.authority), now=now_ts)
            error = self._live_error(context, row, service, now_ts)
            if error is not None:
                error = self._reject_live_conflict(context, error, now_ts)
            else:
                self.db.execute(
                    "UPDATE native_confirm_proposals SET status='confirmed_executed', native_receipt_json=?, confirmed_at=? WHERE proposal_id=?",
                    (encoded(native_receipt).decode(), now_ts, proposal_id),
                )
                self.db.execute(
                    "UPDATE native_execution_journal SET attempt_state='confirmed', last_error=NULL, updated_at=? WHERE proposal_id=?",
                    (now_ts, proposal_id),
                )
        if error is not None:
            raise ValueError(error)
        return self._execution_result(proposal_id, row[2], replay=False)

    @staticmethod
    def _execution_result(proposal_id, target_service, *, replay):
        return {'proposal_id': proposal_id, 'status': 'confirmed_executed', 'target_service': target_service,
                'executed': True, 'idempotent_replay': replay}

    def execute_and_confirm_native_action(self, proposal_id: str, *, now: int | None = None) -> dict:
        """Require the registered target's signed permit before invoking its native adapter."""
        now_ts = int(time.time()) if now is None else int(now)
        with self.lock:
            row = self._native_row(proposal_id)
            if row[4] == 'confirmed_executed':
                return self._execution_result(proposal_id, row[2], replay=True)
            if row[4] != 'pending_native_confirmation':
                raise ValueError(f'proposal already finalized as {row[4]}')
            context = self._native_context(proposal_id, row)
            service = self._registered_service(context)
        adapter = service.adapter
        if adapter is None:
            raise ValueError('native_adapter_required: target service must supply authorization and execution')

        # A confirmed native commit can outlive the original permit or coordinator process.
        prior = adapter.lookup(deepcopy(context))
        if prior is not None:
            result = self.confirm_native_action(proposal_id, prior, now=now)
            return dict(result, recovered_from_crash=True)
        with self.lock:
            error = self._live_error(context, row, service, now_ts)
        if error is not None:
            raise ValueError(error)
        permit = adapter.authorize(deepcopy(context), now=now_ts)
        checked_at = int(time.time()) if now is None else now_ts
        verify_native_permit(context, permit, federated_identity(service.authority), now=checked_at)

        with self.lock, self.db:
            self.db.execute('BEGIN IMMEDIATE')
            row = self._native_row(proposal_id)
            if row[4] == 'confirmed_executed':
                return self._execution_result(proposal_id, row[2], replay=True)
            if row[4] != 'pending_native_confirmation':
                raise ValueError(f'proposal already finalized as {row[4]}')
            error = self._live_error(context, row, service, checked_at)
            if error is not None:
                raise ValueError(error)
            self.db.execute(
                "INSERT INTO native_execution_journal VALUES (?,1,'in_flight',NULL,?) "
                "ON CONFLICT(proposal_id) DO UPDATE SET attempt_count=attempt_count+1, "
                "attempt_state='in_flight', last_error=NULL, updated_at=excluded.updated_at",
                (proposal_id, checked_at),
            )
            attempts = self.db.execute('SELECT attempt_count FROM native_execution_journal WHERE proposal_id=?',
                                       (proposal_id,)).fetchone()[0]

        try:
            execution_time = int(time.time()) if now is None else now_ts
            verify_native_permit(context, permit, federated_identity(service.authority), now=execution_time)
            native_receipt = adapter.execute(deepcopy(context), deepcopy(permit), now=execution_time)
            return self.confirm_native_action(proposal_id, native_receipt, now=now)
        except Exception as exc:
            with self.lock, self.db:
                self.db.execute(
                    "UPDATE native_execution_journal SET attempt_state='failed_recoverable', last_error=?, updated_at=? "
                    "WHERE proposal_id=? AND attempt_count=? AND attempt_state='in_flight'",
                    (type(exc).__name__, int(time.time()) if now is None else now_ts, proposal_id, attempts),
                )
            raise

    def _record_conflict_locked(self, conflict_type: str, community_id: str, evidence: dict, now_ts: int) -> dict:
        if conflict_type not in MANUAL_CONFLICT_TYPES:
            raise ValueError(f'unknown manual conflict type: {conflict_type}')
        cid = digest({'conflict_type': conflict_type, 'community_id': community_id, 'evidence': evidence})
        self.db.execute(
            "INSERT OR IGNORE INTO manual_conflicts VALUES (?,?,?,?,'escalated_manual',?,NULL,NULL)",
            (cid, conflict_type, community_id, json.dumps(evidence, sort_keys=True), now_ts),
        )
        return {'conflict_id': cid, 'conflict_type': conflict_type, 'status': 'escalated_manual'}

    def escalate_conflict(self, conflict_type: str, community_id: str, evidence: dict, now: int | None = None) -> dict:
        now_ts = int(time.time()) if now is None else int(now)
        with self.lock:
            res = self._record_conflict_locked(conflict_type, community_id, evidence, now_ts)
            self.db.commit()
        return res

    def scan_declaration_conflicts(self, now: int | None = None) -> list[dict]:
        now_ts = int(time.time()) if now is None else int(now)
        detected = self.registry.detect_service_claim_conflicts(now=now_ts)
        equivs = self.registry.list_equivocations()
        escalated = []
        with self.lock:
            for item in detected:
                primary_cid = item['claimants'][0]['community_id']
                escalated.append(self._record_conflict_locked('service_claim_conflict', primary_cid, item, now_ts))
            for eq in equivs:
                escalated.append(self._record_conflict_locked('declaration_equivocation_conflict', eq['community_id'], eq, now_ts))
            self.db.commit()
        return escalated

    def resolve_manual_conflict(self, conflict_id: str, resolution_envelope: dict, human_reviewer_identity: dict, now: int | None = None) -> dict:
        now_ts = int(time.time()) if now is None else int(now)
        if not isinstance(resolution_envelope, dict) or set(resolution_envelope) != {'resolution', 'proof'}:
            raise ValueError('resolution_envelope requires exact keys: resolution, proof')
        res = resolution_envelope['resolution']
        if (res.get('schema') != 'ziokt.manual-conflict-resolution.v1'
                or res.get('conflict_id') != conflict_id
                or res.get('decision') not in MANUAL_DECISIONS
                or not isinstance(res.get('rationale'), str) or len(res['rationale'].strip()) < 8
                or res.get('automated') is not False):
            raise ValueError('conflict requires explicit human manual resolution (automated=False and rationale required)')
        reviewer_id = federated_identity(human_reviewer_identity)
        if verify_declaration_proof(res, resolution_envelope['proof']) != reviewer_id:
            raise ValueError('manual resolution must be signed by designated human reviewer')
        with self.lock:
            row = self.db.execute('SELECT status FROM manual_conflicts WHERE conflict_id=?', (conflict_id,)).fetchone()
            if not row:
                raise ValueError('unknown conflict_id')
            if row[0] != 'escalated_manual':
                raise ValueError(f'conflict already {row[0]}')
            self.db.execute(
                "UPDATE manual_conflicts SET status='resolved_manual', resolution_json=?, resolved_at=? WHERE conflict_id=?",
                (json.dumps(resolution_envelope, sort_keys=True), now_ts, conflict_id),
            )
            self.db.commit()
        return {'conflict_id': conflict_id, 'status': 'resolved_manual', 'decision': res['decision'], 'reviewer_id': reviewer_id}

    def summary(self, community_id: str | None = None) -> dict:
        with self.lock:
            if community_id:
                tickets = self.db.execute(
                    'SELECT ticket_id, delegate_id, allowed_actions_json, status FROM delegation_tickets WHERE community_id=?',
                    (community_id,),
                ).fetchall()
                props = self.db.execute(
                    'SELECT proposal_id, action, target_service, status FROM native_confirm_proposals WHERE community_id=?',
                    (community_id,),
                ).fetchall()
                confs = self.db.execute(
                    'SELECT conflict_id, conflict_type, status, evidence_json FROM manual_conflicts WHERE community_id=?',
                    (community_id,),
                ).fetchall()
            else:
                tickets = self.db.execute('SELECT ticket_id, delegate_id, allowed_actions_json, status FROM delegation_tickets').fetchall()
                props = self.db.execute('SELECT proposal_id, action, target_service, status FROM native_confirm_proposals').fetchall()
                confs = self.db.execute('SELECT conflict_id, conflict_type, status, evidence_json FROM manual_conflicts').fetchall()
        return {
            'policy_tiers': {
                'delegatable': sum(1 for v in GOVERNANCE_POLICY_MATRIX.values() if v['tier'] == 'delegatable'),
                'native_confirmation_required': sum(1 for v in GOVERNANCE_POLICY_MATRIX.values() if v['tier'] == 'native_confirmation_required'),
                'manual_conflict_types': len(MANUAL_CONFLICT_TYPES),
            },
            'delegation_tickets': [
                {'ticket_id': r[0], 'delegate_id': r[1], 'allowed_actions': json.loads(r[2]), 'status': r[3]}
                for r in tickets
            ],
            'native_proposals': [
                {'proposal_id': r[0], 'action': r[1], 'target_service': r[2], 'status': r[3]}
                for r in props
            ],
            'manual_conflicts': [
                {'conflict_id': r[0], 'conflict_type': r[1], 'status': r[2], 'evidence': json.loads(r[3])}
                for r in confs
            ],
        }
