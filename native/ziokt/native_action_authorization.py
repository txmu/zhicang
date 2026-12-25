"""Native service authority, signed action permits and transactional execution."""

from collections.abc import Callable, Mapping
from contextlib import closing
from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sqlite3
import time

from .federated_declaration import federated_identity, sign_declaration, verify_declaration_proof
from .protocol import encoded, strict_json
from .social_identity import digest

NATIVE_PERMIT = 'ziokt.native-action-permit.v1'
NATIVE_RECEIPT = 'ziokt.native-confirmation-receipt.v2'
MAX_JSON_BYTES = 16 * 1024
MAX_PERMIT_SECONDS = 60


def bounded_native_object(value: dict) -> dict:
    if not isinstance(value, dict):
        raise ValueError('native action requires a bounded JSON object')
    return strict_json(encoded(value), MAX_JSON_BYTES)


def native_coordinate(service_endpoint: str, service_id: str) -> tuple[str, str]:
    if (not isinstance(service_endpoint, str) or not 1 <= len(service_endpoint) <= 256
            or any(c.isspace() or ord(c) < 32 or c == '|' for c in service_endpoint)
            or not isinstance(service_id, str) or not re.fullmatch('[A-Za-z0-9._:@#/-]{1,128}', service_id)):
        raise ValueError('explicit native service_endpoint and service_id required')
    return service_endpoint, service_id


def native_proposal_statement(community_id, action, params, service_endpoint=None, service_id=None, *, nonce=None):
    """Canonical community approval. A coordinate-free request is an inert legacy proposal."""
    stmt = {'schema': 'ziokt.native-proposal.v1', 'community_id': community_id,
            'action': action, 'params': bounded_native_object(params)}
    if service_endpoint is not None or service_id is not None:
        endpoint, service = native_coordinate(service_endpoint, service_id)
        stmt.update(schema='ziokt.native-proposal.v2', service_endpoint=endpoint, service_id=service)
    if nonce is not None:
        if (stmt['schema'] != 'ziokt.native-proposal.v2' or not isinstance(nonce, str)
                or not re.fullmatch('[A-Za-z0-9_-]{1,64}', nonce)):
            raise ValueError('native proposal nonce requires a signed coordinate and a bounded identifier')
        stmt['nonce'] = nonce
    return stmt


def native_action_binding(context: dict) -> dict:
    if context['proposal_id'] != context['idempotency_key']:
        raise ValueError('native idempotency key must be the proposal ID')
    return {
        **{name: context[name] for name in ('proposal_id', 'community_id', 'action', 'target_service',
                                           'service_endpoint', 'service_id')},
        'params_sha256': digest(bounded_native_object(context['params'])),
    }


def native_community_signer(context: dict) -> str:
    """Verify the submitted community request for use in the target's own ACL."""
    envelope = context.get('community_approval')
    if not isinstance(envelope, dict) or set(envelope) != {'statement', 'proof'}:
        raise ValueError('signed community request required')
    statement = envelope['statement']
    if not isinstance(statement, dict):
        raise ValueError('invalid signed community request')
    expected = native_proposal_statement(
        context['community_id'], context['action'], context['params'],
        context['service_endpoint'], context['service_id'], nonce=statement.get('nonce'),
    )
    if encoded(statement) != encoded(expected) or digest(expected) != context['proposal_id']:
        raise ValueError('signed community request does not match native execution context')
    return verify_declaration_proof(statement, envelope['proof'])


def sign_native_permit(context: dict, identity: dict, private_key, *, now: int) -> dict:
    permit = {
        'schema': NATIVE_PERMIT, **native_action_binding(context),
        'issued_at': now, 'expires_at': now + MAX_PERMIT_SECONDS,
    }
    return {'permit': permit, 'proof': sign_declaration(permit, identity, private_key)}


def verify_native_permit(context: dict, envelope: dict, authority_id: str, *, now: int) -> None:
    if not isinstance(envelope, dict) or set(envelope) != {'permit', 'proof'}:
        raise ValueError('signed native authorization permit required')
    permit = envelope['permit']
    required = {'schema': NATIVE_PERMIT, **native_action_binding(context)}
    if (not isinstance(permit, dict) or set(permit) != set(required) | {'issued_at', 'expires_at'}
            or any(permit[k] != v for k, v in required.items())):
        raise ValueError('native authorization permit does not match action, service or parameters')
    issued, expires = permit['issued_at'], permit['expires_at']
    if (type(issued) is not int or type(expires) is not int
            or not 0 <= issued <= now < expires <= issued + MAX_PERMIT_SECONDS):
        raise ValueError('native authorization permit expired or outside its validity window')
    if verify_declaration_proof(permit, envelope['proof']) != authority_id:
        raise ValueError('native authorization permit must be signed by configured service authority')


def sign_native_receipt(context: dict, permit: dict, result: dict, identity: dict, private_key, *, now: int) -> dict:
    verify_native_permit(context, permit, federated_identity(identity), now=now)
    receipt = {
        'schema': NATIVE_RECEIPT, **native_action_binding(context),
        'confirmed': True, 'committed_at': now, 'authorization': permit, 'result': bounded_native_object(result),
    }
    return {'receipt': receipt, 'proof': sign_declaration(receipt, identity, private_key)}


def verify_native_receipt(context: dict, envelope: dict, authority_id: str, *, now: int) -> None:
    if not isinstance(envelope, dict) or set(envelope) != {'receipt', 'proof'}:
        raise ValueError('signed native receipt required')
    receipt = envelope['receipt']
    required = {'schema': NATIVE_RECEIPT, **native_action_binding(context)}
    if (not isinstance(receipt, dict)
            or set(receipt) != set(required) | {'confirmed', 'committed_at', 'authorization', 'result'}
            or any(receipt[k] != v for k, v in required.items()) or receipt['confirmed'] is not True):
        raise ValueError('native receipt fields do not match the authorized proposal')
    committed = receipt['committed_at']
    if type(committed) is not int or not 0 <= committed <= now:
        raise ValueError('invalid native receipt commit time')
    bounded_native_object(receipt['result'])
    if verify_declaration_proof(receipt, envelope['proof']) != authority_id:
        raise ValueError('native receipt must be signed by configured target native service authority')
    verify_native_permit(context, receipt['authorization'], authority_id, now=committed)


@dataclass(frozen=True)
class NativeService:
    """Operator-provisioned trust binding. Adapterless bindings can verify offline receipts."""

    target_service: str
    service_endpoint: str
    service_id: str
    authority: dict
    actions: frozenset[str]
    adapter: object | None = None

    def __post_init__(self):
        native_coordinate(self.service_endpoint, self.service_id)
        federated_identity(self.authority)
        object.__setattr__(self, 'authority', deepcopy(self.authority))
        if not isinstance(self.actions, (set, frozenset, tuple, list)) or not self.actions or any(
            not isinstance(action, str) for action in self.actions
        ):
            raise ValueError('native service requires an explicit action allowlist')
        object.__setattr__(self, 'actions', frozenset(self.actions))
        if isinstance(self.adapter, SQLiteNativeAdapter) and self.adapter.coordinate != self.coordinate:
            raise ValueError('native SQLite adapter belongs to another service coordinate')
        if self.adapter is not None and not all(
            callable(getattr(self.adapter, name, None)) for name in ('authorize', 'execute', 'lookup')
        ):
            raise ValueError('native adapter must provide authorize, execute and authoritative lookup')

    @property
    def coordinate(self):
        return self.target_service, self.service_endpoint, self.service_id


@dataclass(frozen=True)
class NativeOperation:
    """Target-native callbacks, with write permission granted only in the apply transaction."""

    check: Callable[[sqlite3.Connection, dict], bool]
    apply: Callable[[sqlite3.Connection, dict], dict]


class SQLiteNativeAdapter:
    """Reference adapter for native SQLite services with transactional ACL and idempotency.

    An operation's check validates live authority and business parameters. Apply
    uses the supplied connection without committing or calling external services.
    Other native backends must provide the same atomicity at their own write boundary.
    """

    def __init__(self, path: Path | str, authority: dict, private_key,
                 operations: Mapping[str, NativeOperation], *, coordinate: tuple[str, str, str], clock=time.time):
        self.path = Path(path).absolute()
        self.coordinate = (coordinate[0], *native_coordinate(*coordinate[1:]))
        self.clock = clock
        self.authority = deepcopy(authority)
        self.authority_id = federated_identity(self.authority)
        self.private_key = private_key
        self.operations = dict(operations)
        if not self.path.is_file() or self.path.is_symlink():
            raise ValueError('existing native SQLite database required')
        if not self.operations or any(
            not isinstance(op, NativeOperation) or not callable(op.check) or not callable(op.apply)
            for op in self.operations.values()
        ):
            raise ValueError('native SQLite operations require validation and apply functions')
        with closing(self._connect(writable=True)) as db, db:
            db.execute('''
                CREATE TABLE IF NOT EXISTS ziokt_governance_native_receipts (
                    proposal_id TEXT PRIMARY KEY,
                    receipt_json TEXT NOT NULL
                )
            ''')

    def _connect(self, *, writable=False):
        mode = 'rw' if writable else 'ro'
        db = sqlite3.connect(self.path.as_uri() + '?mode=' + mode, uri=True, timeout=15)
        db.execute('PRAGMA foreign_keys=ON')
        if writable:
            db.execute('PRAGMA synchronous=FULL')
        else:
            db.execute('PRAGMA query_only=ON')
        return db

    @staticmethod
    def _receipt(db, proposal_id):
        row = db.execute('SELECT receipt_json FROM ziokt_governance_native_receipts WHERE proposal_id=?',
                         (proposal_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def lookup(self, context: dict) -> dict | None:
        self._operation(context)
        with closing(self._connect()) as db:
            return self._receipt(db, context['idempotency_key'])

    def _operation(self, context):
        if (context['target_service'], context['service_endpoint'], context['service_id']) != self.coordinate:
            raise ValueError('native request targets a different service coordinate')
        op = self.operations.get(context['action'])
        if op is None:
            raise ValueError('action not enabled by native service')
        return op

    @staticmethod
    def _check(op, db, context):
        # Run native validation on a read-only view of the current transaction.
        db.execute('PRAGMA query_only=ON')
        try:
            if op.check(db, deepcopy(context)) is not True:
                raise ValueError('native_authorization_denied: native permission or parameter check failed')
        finally:
            db.execute('PRAGMA query_only=OFF')

    def authorize(self, context: dict, *, now: int) -> dict:
        native_community_signer(context)
        op = self._operation(context)
        with closing(self._connect()) as db:
            self._check(op, db, context)
        return sign_native_permit(context, self.authority, self.private_key, now=int(self.clock()))

    def execute(self, context: dict, permit: dict, *, now: int) -> dict:
        native_community_signer(context)
        op = self._operation(context)
        verify_native_permit(context, permit, self.authority_id, now=int(self.clock()))
        with closing(self._connect(writable=True)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            existing = self._receipt(db, context['idempotency_key'])
            if existing is not None:
                verify_native_receipt(context, existing, self.authority_id, now=int(self.clock()))
                return existing
            self._check(op, db, context)
            verify_native_permit(context, permit, self.authority_id, now=int(self.clock()))
            result = op.apply(db, deepcopy(context))
            receipt = sign_native_receipt(context, permit, result, self.authority, self.private_key,
                                          now=int(self.clock()))
            db.execute('INSERT INTO ziokt_governance_native_receipts VALUES (?,?)',
                       (context['idempotency_key'], encoded(receipt).decode()))
            return receipt
