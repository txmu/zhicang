#!/usr/bin/env python3
"""Native Corium Sovereign Market Transaction Engine (v1.5.4).

v1.5.4 adds witness-attested monotonic timeout abort (`timeout_abort`) for solo-S liveness
and optional seller liveness bond (`seller_bond`) slashing on timeout_abort, backed by
Lean-generated production guards in `consensus_hold.py` (`formal/SovereignMarket.lean`).

Executed directly inside `corix_v108.sh` block application for the 5 native market tx types:
  - sovereign_order_open   (on Vault Chain S: locks real `bridge_title_heads` row)
  - sovereign_escrow_fund  (on Public Chain A: verifies S canonical inclusion + finality + >2/3 quorum proof
                            AND optional/default `finality_policy` external witness/checkpoint quorum;
                            escrows real `zkn`/`zkc` payment asset)
  - sovereign_order_commit (on Vault Chain S: verifies A canonical inclusion + finality + >2/3 quorum proof,
                            atomically transfers `bridge_title_heads` to buyer)
  - sovereign_order_cancel (on Vault Chain S: at/after deadline if uncommitted, unlocks title & marks aborted)
  - sovereign_escrow_settle(on Public Chain A: verifies S canonical inclusion + finality + >2/3 quorum decision proof
                            AND `finality_policy` external witness/checkpoint quorum; releases real `zkn`/`zkc`
                            to seller or refunds buyer)

Also provides:
  - `NonEquivocationWitness`: stateful independent witness / mutually-agreed checkpoint co-signer that signs
    at most ONE history per `(chain_id, asset_id, title_version, stage)` — neutralizing solo-S double-selling
    without granting Chain A stake holders any governance or veto power over S.
  - `detect_solo_s_equivocation`: deterministic fraud proof detector for two conflicting solo-S signed histories.

Reuses `bridge_assets` (`context`, `client`, `quorum`, `validators`, `path_root`, `native_right`, `native_owner`,
`availability`) and `settlement_assets` (`head`, `moved`, `replace_head`) without modifying any formally
hash-pinned file.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

CORIUM_ROOT = Path(__file__).resolve().parent
if str(CORIUM_ROOT) not in sys.path:
    sys.path.insert(0, str(CORIUM_ROOT))

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import bridge_assets as B
from consensus_hold import (
    market_bond_slashed,
    market_settle_allowed,
    market_timeout_eligible,
    market_witness_quorum,
    market_witness_slot_writable,
)
import settlement_assets as T

HANDLED_TX_TYPES = (
    'sovereign_order_open',
    'sovereign_escrow_fund',
    'sovereign_order_commit',
    'sovereign_order_cancel',
    'sovereign_escrow_settle',
)

PROOF_SCHEMA = 'corium.sovereign-market-proof.v2'
DOMAIN_OPEN = 'corium/sovereign-market/order-open/v2'
DOMAIN_FUND = 'corium/sovereign-market/escrow-fund/v2'
DOMAIN_DECISION = 'corium/sovereign-market/order-decision/v2'

HEIGHT_PROOF_SCHEMA = 'corium.chain-height-proof.v1'
TIMEOUT_ABORT_SCHEMA = 'corium.sovereign-market-timeout-abort.v1'

DOMAIN_HEIGHT_PROOF = 'corium/sovereign-market/chain-height/v1'
DOMAIN_SELLER_BOND_CONSENT = 'corium/sovereign-market/seller-bond-consent/v1'

DOMAIN_WITNESS_OPEN = 'corium/sovereign-market/external-witness-open/v1'
DOMAIN_WITNESS_DECISION = 'corium/sovereign-market/external-witness-decision/v1'
DOMAIN_WITNESS_TIMEOUT_ABORT = 'corium/sovereign-market/external-witness-timeout-abort/v1'
DOMAIN_CHECKPOINT_OPEN = 'corium/sovereign-market/agreed-checkpoint-open/v1'
DOMAIN_CHECKPOINT_DECISION = 'corium/sovereign-market/agreed-checkpoint-decision/v1'
DOMAIN_CHECKPOINT_TIMEOUT_ABORT = 'corium/sovereign-market/agreed-checkpoint-timeout-abort/v1'

FINALITY_MODES = ('independent_witnesses', 'mutually_agreed_checkpoint')


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def validate_finality_policy(policy: dict) -> dict:
    """Validate buyer/seller-negotiated external finality policy for air-gapped / solo-S chains."""
    B.require(isinstance(policy, dict), 'finality_policy must be an object')
    mode = policy.get('mode')
    B.require(mode in FINALITY_MODES, f'finality_policy.mode must be one of {FINALITY_MODES}')
    if mode == 'independent_witnesses':
        B.require(set(policy) == {'mode', 'witnesses'}, 'independent_witnesses requires exact keys: mode, witnesses')
        B.validators(policy['witnesses'])
    else:
        B.require(set(policy) == {'mode', 'checkpoint_authorities'},
                  'mutually_agreed_checkpoint requires exact keys: mode, checkpoint_authorities')
        B.validators(policy['checkpoint_authorities'])
    return policy


def _external_domain_and_authorities(policy: dict, stage: str) -> tuple[str, list[dict]]:
    validate_finality_policy(policy)
    B.require(stage in ('open', 'decision', 'timeout_abort'), 'external finality applies to open, decision, or timeout_abort stage')
    if policy['mode'] == 'independent_witnesses':
        if stage == 'open':
            return DOMAIN_WITNESS_OPEN, policy['witnesses']
        if stage == 'timeout_abort':
            return DOMAIN_WITNESS_TIMEOUT_ABORT, policy['witnesses']
        return DOMAIN_WITNESS_DECISION, policy['witnesses']
    if stage == 'open':
        return DOMAIN_CHECKPOINT_OPEN, policy['checkpoint_authorities']
    if stage == 'timeout_abort':
        return DOMAIN_CHECKPOINT_TIMEOUT_ABORT, policy['checkpoint_authorities']
    return DOMAIN_CHECKPOINT_DECISION, policy['checkpoint_authorities']


def _verify_witness_quorum(authorities: list[dict], votes: list[dict], domain: str, body: dict) -> int:
    """Verify external witness/checkpoint quorum and enforce the formally generated quorum guard."""
    B.quorum(authorities, votes, domain, body)
    by = {x['id']: int(x['weight']) for x in authorities}
    total_w = sum(by.values())
    signed_w = sum(by[v['id']] for v in votes)
    B.require(market_witness_quorum(signed_w, total_w), 'external witness quorum guard rejected')
    return signed_w


def order_digest(order: dict) -> str:
    required = {
        'schema', 'source_chain_id', 'settlement_chain_id', 'asset_id', 'title_version',
        'seller_owner', 'buyer_owner', 'pay_token_id', 'buyer_account_a',
        'seller_payout_account_a', 'buyer_refund_account_a', 'deadline_height_s', 'nonce',
    }
    optional = {
        'pay_asset_kind', 'finality_policy', 'decision_deadline_a',
        'seller_bond_asset_kind', 'seller_bond_token_id', 'seller_bond_account_a',
    }
    B.require(isinstance(order, dict) and required.issubset(set(order)) and set(order).issubset(required | optional)
              and order['schema'] == 'corium.native-market-order.v1',
              'exact native market order schema required')
    B.require(order.get('pay_asset_kind', 'zkn') in ('zkn', 'zkc'), 'pay_asset_kind must be zkn or zkc')
    if 'finality_policy' in order and order['finality_policy'] is not None:
        validate_finality_policy(order['finality_policy'])
    if 'decision_deadline_a' in order and order['decision_deadline_a'] is not None:
        B.require(type(order['decision_deadline_a']) is int and order['decision_deadline_a'] >= 1,
                  'positive decision_deadline_a required')
        B.require(order.get('finality_policy') is not None,
                  'decision_deadline_a requires finality_policy for monotonic witness timeout_abort')
    bond_fields = {'seller_bond_token_id', 'seller_bond_account_a'}
    present_bond = {k for k in bond_fields if order.get(k) is not None}
    if present_bond:
        B.require(present_bond == bond_fields, 'seller_bond requires both seller_bond_token_id and seller_bond_account_a')
        B.require(order.get('seller_bond_asset_kind', 'zkn') in ('zkn', 'zkc'), 'seller_bond_asset_kind must be zkn or zkc')
        B.require(order.get('decision_deadline_a') is not None, 'seller_bond requires decision_deadline_a')
    B.require(type(order['title_version']) is int and order['title_version'] >= 0, 'non-negative title_version required')
    B.require(type(order['deadline_height_s']) is int and order['deadline_height_s'] >= 1, 'positive deadline_height_s required')
    return B.hashed('corium/native-market-order/v1', order)


def escrow_account_for(od: str) -> str:
    return hashlib.sha256(('corium-sovereign-escrow:' + od).encode('utf-8')).hexdigest()


def ensure_tables(db: sqlite3.Connection) -> None:
    existing_orders = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sovereign_market_orders'"
    ).fetchone()
    if existing_orders:
        cols = {row[1] for row in db.execute('PRAGMA table_info(sovereign_market_orders)').fetchall()}
        if not {'order_json', 'status', 'settlement_chain_id', 'open_height'}.issubset(cols):
            cnt = db.execute('SELECT COUNT(*) FROM sovereign_market_orders').fetchone()[0]
            if cnt == 0:
                db.execute('DROP TABLE sovereign_market_orders')
            else:
                db.execute('ALTER TABLE sovereign_market_orders RENAME TO sovereign_market_orders_legacy')

    db.executescript('''
        CREATE TABLE IF NOT EXISTS sovereign_market_orders (
            order_digest TEXT PRIMARY KEY,
            asset_id TEXT NOT NULL,
            settlement_chain_id TEXT NOT NULL,
            title_version INTEGER NOT NULL CHECK(title_version >= 0),
            seller_owner TEXT NOT NULL,
            buyer_owner TEXT NOT NULL,
            pay_token_id TEXT NOT NULL,
            deadline_height_s INTEGER NOT NULL CHECK(deadline_height_s >= 1),
            status TEXT NOT NULL CHECK(status IN ('open', 'committed', 'aborted')),
            order_json TEXT NOT NULL,
            open_height INTEGER NOT NULL CHECK(open_height >= 0),
            decision_height INTEGER,
            UNIQUE(asset_id, title_version, status)
        );
        CREATE TABLE IF NOT EXISTS sovereign_escrow_locks (
            order_digest TEXT PRIMARY KEY,
            settlement_chain_id TEXT NOT NULL,
            pay_asset_kind TEXT NOT NULL DEFAULT 'zkn' CHECK(pay_asset_kind IN ('zkn', 'zkc')),
            pay_token_id TEXT NOT NULL,
            escrow_account TEXT NOT NULL,
            buyer_account_a TEXT NOT NULL,
            seller_payout_account_a TEXT NOT NULL,
            buyer_refund_account_a TEXT NOT NULL,
            fund_height INTEGER NOT NULL CHECK(fund_height >= 0),
            status TEXT NOT NULL CHECK(status IN ('funded', 'paid_out', 'refunded')),
            settled_decision TEXT CHECK(settled_decision IS NULL OR settled_decision IN ('committed', 'aborted', 'timeout_abort')),
            settled_to TEXT,
            settled_height INTEGER,
            finality_policy_json TEXT,
            decision_deadline_a INTEGER,
            asset_id TEXT,
            title_version INTEGER,
            seller_bond_kind TEXT,
            seller_bond_token_id TEXT,
            seller_bond_account_a TEXT,
            bond_settled_to TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_sovereign_orders_asset
            ON sovereign_market_orders(asset_id, title_version, status);
    ''')
    # Migrate legacy sovereign_escrow_locks CHECK constraint if it lacks 'timeout_abort'
    tbl_sql_row = db.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='sovereign_escrow_locks'"
    ).fetchone()
    if tbl_sql_row and 'timeout_abort' not in (tbl_sql_row[0] or ''):
        old_cols = [row[1] for row in db.execute('PRAGMA table_info(sovereign_escrow_locks)').fetchall()]
        db.execute('ALTER TABLE sovereign_escrow_locks RENAME TO sovereign_escrow_locks_v153')
        db.executescript('''
            CREATE TABLE sovereign_escrow_locks (
                order_digest TEXT PRIMARY KEY,
                settlement_chain_id TEXT NOT NULL,
                pay_asset_kind TEXT NOT NULL DEFAULT 'zkn' CHECK(pay_asset_kind IN ('zkn', 'zkc')),
                pay_token_id TEXT NOT NULL,
                escrow_account TEXT NOT NULL,
                buyer_account_a TEXT NOT NULL,
                seller_payout_account_a TEXT NOT NULL,
                buyer_refund_account_a TEXT NOT NULL,
                fund_height INTEGER NOT NULL CHECK(fund_height >= 0),
                status TEXT NOT NULL CHECK(status IN ('funded', 'paid_out', 'refunded')),
                settled_decision TEXT CHECK(settled_decision IS NULL OR settled_decision IN ('committed', 'aborted', 'timeout_abort')),
                settled_to TEXT,
                settled_height INTEGER,
                finality_policy_json TEXT,
                decision_deadline_a INTEGER,
                asset_id TEXT,
                title_version INTEGER,
                seller_bond_kind TEXT,
                seller_bond_token_id TEXT,
                seller_bond_account_a TEXT,
                bond_settled_to TEXT
            );
        ''')
        cols_csv = ', '.join(old_cols)
        db.execute(f'INSERT INTO sovereign_escrow_locks ({cols_csv}) SELECT {cols_csv} FROM sovereign_escrow_locks_v153')
        db.execute('DROP TABLE sovereign_escrow_locks_v153')
    lock_cols = {row[1] for row in db.execute('PRAGMA table_info(sovereign_escrow_locks)').fetchall()}
    for col_name, col_ddl in (
        ('pay_asset_kind', "TEXT NOT NULL DEFAULT 'zkn'"),
        ('finality_policy_json', 'TEXT'),
        ('decision_deadline_a', 'INTEGER'),
        ('asset_id', 'TEXT'),
        ('title_version', 'INTEGER'),
        ('seller_bond_kind', 'TEXT'),
        ('seller_bond_token_id', 'TEXT'),
        ('seller_bond_account_a', 'TEXT'),
        ('bond_settled_to', 'TEXT'),
    ):
        if col_name not in lock_cols:
            db.execute(f'ALTER TABLE sovereign_escrow_locks ADD COLUMN {col_name} {col_ddl}')


def has_active_market_lock(db: sqlite3.Connection, asset_id: str) -> bool:
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sovereign_market_orders'").fetchone():
        return False
    cols = {row[1] for row in db.execute('PRAGMA table_info(sovereign_market_orders)').fetchall()}
    if 'status' not in cols:
        return False
    return db.execute(
        "SELECT 1 FROM sovereign_market_orders WHERE asset_id=? AND status='open' LIMIT 1",
        (asset_id,),
    ).fetchone() is not None


def _latest_timestamp(db: sqlite3.Connection) -> int:
    row = db.execute('SELECT timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
    return int(row[0]) if row else 0


def _merkle_tree_and_path(leaves: list[str], target_index: int) -> tuple[str, list[dict]]:
    """Build deterministic binary Merkle root and inclusion path compatible with `bridge_assets.path_root`."""
    B.require(len(leaves) > 0 and 0 <= target_index < len(leaves), 'merkle target out of range')
    level = [B.digest(x) for x in leaves]
    idx = target_index
    path = []
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if idx % 2 == 0:
            path.append({'hash': level[idx + 1], 'left': False})
        else:
            path.append({'hash': level[idx - 1], 'left': True})
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(B.hashed('node', [level[i], level[i + 1]]))
        level = next_level
        idx //= 2
    return level[0], path


def _find_canonical_tx(db: sqlite3.Connection, allowed_types: tuple[str, ...], matcher) -> tuple[dict, str, list[dict], int]:
    """Locate a finalized canonical transaction in `blocks` + `transactions` and build its Merkle inclusion proof."""
    tip_row = db.execute('SELECT MAX(height) FROM blocks').fetchone()
    B.require(tip_row is not None and tip_row[0] is not None, 'canonical chain empty')
    tip_height = int(tip_row[0])

    placeholders = ','.join('?' for _ in allowed_types)
    rows = db.execute(
        f"SELECT hash, type, data, block_height FROM transactions "
        f"WHERE type IN ({placeholders}) AND block_height IS NOT NULL ORDER BY block_height DESC, hash DESC",
        allowed_types,
    ).fetchall()
    for tx_hash, tx_type, raw_data, block_height in rows:
        try:
            payload = json.loads(raw_data)
        except (ValueError, TypeError):
            continue
        if not matcher(tx_type, payload):
            continue
        blk = db.execute(
            'SELECT height, hash, previous_hash, transactions FROM blocks WHERE height=?',
            (int(block_height),),
        ).fetchone()
        B.require(blk is not None, 'canonical block missing for transaction')
        b_height, b_hash, b_prev, b_txs_raw = blk
        b_txs = json.loads(b_txs_raw)
        tx_hashes = [t if isinstance(t, str) else t['hash'] for t in b_txs if isinstance(t, str) or (isinstance(t, dict) and 'hash' in t)]
        B.require(tx_hash in tx_hashes, 'transaction hash not present in canonical block body')
        tx_idx = tx_hashes.index(tx_hash)
        tx_root, tx_path = _merkle_tree_and_path(tx_hashes, tx_idx)
        return (
            {
                'block_height': int(b_height),
                'block_hash': b_hash,
                'previous_hash': b_prev,
                'tx_hash': tx_hash,
                'tx_type': tx_type,
                'tx_root': tx_root,
                'tip_height': tip_height,
                'confirmations': tip_height - int(b_height) + 1,
            },
            tx_type,
            tx_path,
            int(b_height),
        )
    raise ValueError(f'no canonical mined transaction found for types={allowed_types}')


def build_market_proof(
    db: sqlite3.Connection,
    network: str,
    proof_kind: str,
    od: str,
    validator_keys: list,
    min_confirmations: int = 1,
) -> dict:
    """Build a canonical, Merkle-proven, finality-checked, validator-signed market proof directly from chain DB."""
    ensure_tables(db)
    B.require(type(min_confirmations) is int and min_confirmations >= 1, 'min_confirmations must be >= 1')
    B.require(isinstance(validator_keys, list) and len(validator_keys) >= 1, 'at least one validator key required')
    local_chain_id, _ = B.context(db, network)

    if proof_kind == 'open':
        row = db.execute(
            'SELECT asset_id, title_version, status FROM sovereign_market_orders WHERE order_digest=?', (od,)
        ).fetchone()
        B.require(row is not None, 'order not found in canonical state')
        asset_id, title_version = row[0], int(row[1])
        inc, _, tx_path, _ = _find_canonical_tx(
            db, ('sovereign_order_open',),
            lambda _t, p: isinstance(p.get('order'), dict) and order_digest(p['order']) == od,
        )
        domain = DOMAIN_OPEN
        body = {
            'schema': PROOF_SCHEMA,
            'chain_id': local_chain_id,
            'order_digest': od,
            'asset_id': asset_id,
            'title_version': title_version,
            **inc,
        }
    elif proof_kind == 'fund':
        row = db.execute(
            'SELECT pay_asset_kind, pay_token_id, escrow_account, buyer_account_a FROM sovereign_escrow_locks WHERE order_digest=?',
            (od,),
        ).fetchone()
        B.require(row is not None, 'escrow lock not found in canonical state')
        pay_kind, pay_tok, escrow_acct, buyer_a = row
        inc, _, tx_path, _ = _find_canonical_tx(
            db, ('sovereign_escrow_fund',),
            lambda _t, p: isinstance(p.get('order'), dict) and order_digest(p['order']) == od,
        )
        domain = DOMAIN_FUND
        body = {
            'schema': PROOF_SCHEMA,
            'chain_id': local_chain_id,
            'order_digest': od,
            'pay_asset_kind': pay_kind,
            'pay_token_id': pay_tok,
            'escrow_account': escrow_acct,
            'buyer_account_a': buyer_a,
            **inc,
        }
    elif proof_kind == 'decision':
        row = db.execute(
            'SELECT asset_id, title_version, status FROM sovereign_market_orders WHERE order_digest=?', (od,)
        ).fetchone()
        B.require(row is not None and row[2] in ('committed', 'aborted'), 'order not finalized on S')
        asset_id, title_version, decision = row[0], int(row[1]), row[2]
        target_tx_type = 'sovereign_order_commit' if decision == 'committed' else 'sovereign_order_cancel'
        inc, _, tx_path, _ = _find_canonical_tx(
            db, (target_tx_type,),
            lambda _t, p: p.get('order_digest') == od,
        )
        domain = DOMAIN_DECISION
        body = {
            'schema': PROOF_SCHEMA,
            'chain_id': local_chain_id,
            'order_digest': od,
            'asset_id': asset_id,
            'title_version': title_version,
            'decision': decision,
            **inc,
        }
    else:
        raise ValueError(f'unsupported proof_kind: {proof_kind}')

    B.require(
        body['confirmations'] >= min_confirmations,
        f'insufficient canonical confirmations: {body["confirmations"]} < {min_confirmations}',
    )
    sigs = [B.signature(k, domain, body) for k in validator_keys]
    return {'body': body, 'tx_path': tx_path, 'signatures': sigs}


def build_chain_height_proof(
    db: sqlite3.Connection,
    network: str,
    validator_keys: list,
    min_confirmations: int = 1,
) -> dict:
    """Build a canonical >2/3 validator-signed Chain A height proof for witness timeout_abort."""
    chain_id, _ = B.context(db, network)
    tip_row = db.execute('SELECT height, hash, previous_hash, timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
    B.require(tip_row is not None, 'no blocks found on chain')
    tip_height = int(tip_row[0])
    target_height = tip_height - max(0, int(min_confirmations) - 1)
    B.require(target_height >= 1, 'insufficient chain height for requested min_confirmations')
    blk = db.execute('SELECT height, hash, previous_hash, timestamp FROM blocks WHERE height=?', (target_height,)).fetchone()
    B.require(blk is not None, 'canonical block not found at target height')
    body = {
        'schema': HEIGHT_PROOF_SCHEMA,
        'chain_id': chain_id,
        'block_height': int(blk[0]),
        'block_hash': blk[1],
        'previous_hash': blk[2],
        'timestamp': int(blk[3]),
        'tip_height': tip_height,
        'confirmations': tip_height - int(blk[0]) + 1,
    }
    signatures = [B.signature(k, DOMAIN_HEIGHT_PROOF, body) for k in validator_keys]
    return {'body': body, 'signatures': signatures}


def timeout_abort_body(
    order_digest_hex: str,
    settlement_chain_id: str,
    source_chain_id: str,
    asset_id: str,
    title_version: int,
    decision_deadline_a: int,
) -> dict:
    return {
        'schema': TIMEOUT_ABORT_SCHEMA,
        'decision': 'timeout_abort',
        'order_digest': B.digest(order_digest_hex),
        'settlement_chain_id': B.digest(settlement_chain_id),
        'source_chain_id': B.digest(source_chain_id),
        'asset_id': B.digest(asset_id),
        'title_version': int(title_version),
        'decision_deadline_a': int(decision_deadline_a),
    }


def sign_seller_bond_consent(order: dict, seller_key_a) -> dict:
    """Sign Chain A seller consent to atomically lock `seller_bond_token_id` in escrow."""
    od = order_digest(order)
    B.require(order.get('seller_bond_token_id') is not None, 'order has no seller_bond_token_id')
    pub_pem = B.DNA.public_key(seller_key_a)
    acct_id = hashlib.sha256(pub_pem.encode('utf-8')).hexdigest()
    B.require(acct_id == order['seller_bond_account_a'], 'seller_key_a does not match order.seller_bond_account_a')
    consent_body = {
        'order_digest': od,
        'source_chain_id': order['source_chain_id'],
        'seller_bond_asset_kind': order.get('seller_bond_asset_kind', 'zkn'),
        'seller_bond_token_id': order['seller_bond_token_id'],
        'seller_bond_account_a': order['seller_bond_account_a'],
        'decision_deadline_a': order['decision_deadline_a'],
    }
    sig = B.signature(seller_key_a, DOMAIN_SELLER_BOND_CONSENT, consent_body)
    return {'public_key': pub_pem, 'signature': sig['signature'], 'id': sig['id']}


def _verify_seller_bond_consent(order: dict, od: str, consent: dict) -> None:
    B.require(isinstance(consent, dict) and {'public_key', 'signature'}.issubset(set(consent)),
              'valid seller_bond_consent with public_key and signature required')
    pub_pem = consent['public_key']
    acct_id = hashlib.sha256(pub_pem.encode('utf-8')).hexdigest()
    B.require(acct_id == order['seller_bond_account_a'], 'seller_bond_consent key does not match seller_bond_account_a')
    consent_body = {
        'order_digest': od,
        'source_chain_id': order['source_chain_id'],
        'seller_bond_asset_kind': order.get('seller_bond_asset_kind', 'zkn'),
        'seller_bond_token_id': order['seller_bond_token_id'],
        'seller_bond_account_a': order['seller_bond_account_a'],
        'decision_deadline_a': order['decision_deadline_a'],
    }
    try:
        B.public_key(pub_pem).verify(
            bytes.fromhex(consent['signature']),
            B.signing_bytes(DOMAIN_SELLER_BOND_CONSENT, consent_body),
            ec.ECDSA(hashes.SHA256()),
        )
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise ValueError('invalid seller_bond_consent signature') from exc


class NonEquivocationWitness:
    """Independent witness or mutually-agreed checkpoint notary for air-gapped solo-S chains.

    Enforces strict single-history non-equivocation per `(chain_id, asset_id, title_version, stage)`:
    once attested for one `order_digest`, any conflicting history signed by the solo-S operator
    for the same `(chain_id, asset_id, title_version, stage)` is permanently rejected.
    """

    def __init__(self, signing_key, db_path: str = ':memory:', mode: str = 'independent_witnesses'):
        B.require(mode in FINALITY_MODES, f'unsupported witness mode: {mode}')
        self.key = signing_key
        self.mode = mode
        self.public_key_pem = B.DNA.public_key(signing_key)
        self.witness_id = hashlib.sha256(self.public_key_pem.encode('utf-8')).hexdigest()
        self.db = sqlite3.connect(db_path)
        self.db.execute('''
            CREATE TABLE IF NOT EXISTS witness_attestations (
                chain_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                title_version INTEGER NOT NULL,
                stage TEXT NOT NULL,
                order_digest TEXT NOT NULL,
                tx_hash TEXT NOT NULL,
                block_hash TEXT NOT NULL,
                decision TEXT,
                signature_json TEXT NOT NULL,
                PRIMARY KEY (chain_id, asset_id, title_version, stage)
            )
        ''')
        self.db.commit()

    def descriptor(self, weight: int = 1) -> dict:
        return {'id': self.witness_id, 'public_key': self.public_key_pem, 'weight': weight}

    def attest(self, proof: dict, s_validators: list[dict], stage: str, min_confirmations: int = 1) -> dict:
        """Verify solo-S Merkle proof + signature, enforce non-equivocation, and return witness signature."""
        B.require(stage in ('open', 'decision'), 'witness stage must be open or decision')
        B.require(isinstance(proof, dict) and {'body', 'tx_path', 'signatures'}.issubset(set(proof)),
                  'valid canonical proof required')
        body = proof['body']
        B.require(body.get('schema') == PROOF_SCHEMA, 'canonical proof schema v2 required')
        expected_tx = ('sovereign_order_open',) if stage == 'open' else ('sovereign_order_commit', 'sovereign_order_cancel')
        B.require(body.get('tx_type') in expected_tx, 'proof tx_type mismatch for witness stage')
        B.require(B.path_root(B.digest(body.get('tx_hash')), proof['tx_path']) == B.digest(body.get('tx_root')),
                  'witness rejected invalid Merkle inclusion proof')
        B.require(type(body.get('confirmations')) is int and body['confirmations'] >= min_confirmations,
                  'witness rejected insufficient confirmations')
        s_domain = DOMAIN_OPEN if stage == 'open' else DOMAIN_DECISION
        B.quorum(s_validators, proof['signatures'], s_domain, body)

        chain_id = B.digest(body['chain_id'])
        asset_id = B.digest(body['asset_id'])
        title_version = int(body['title_version'])
        od = B.digest(body['order_digest'])
        tx_hash = B.digest(body['tx_hash'])
        block_hash = B.digest(body['block_hash'])
        decision = body.get('decision')

        existing = self.db.execute(
            'SELECT order_digest, tx_hash, decision, signature_json FROM witness_attestations '
            'WHERE chain_id=? AND asset_id=? AND title_version=? AND stage=?',
            (chain_id, asset_id, title_version, stage),
        ).fetchone()
        if existing is not None:
            prev_od, prev_tx, prev_dec, prev_sig = existing
            writable = market_witness_slot_writable(False, prev_od == od, prev_tx == tx_hash, prev_dec == decision)
            if writable:
                return json.loads(prev_sig)
            raise ValueError(
                f'equivocation conflict: witness already attested order {prev_od[:12]}.. ({prev_dec}) '
                f'for ({chain_id[:12]}.., {asset_id[:12]}.., v{title_version}, {stage}); refusing {od[:12]}.. ({decision})'
            )
        B.require(market_witness_slot_writable(True, False, False, False), 'witness slot guard failed')

        if self.mode == 'independent_witnesses':
            ext_domain = DOMAIN_WITNESS_OPEN if stage == 'open' else DOMAIN_WITNESS_DECISION
        else:
            ext_domain = DOMAIN_CHECKPOINT_OPEN if stage == 'open' else DOMAIN_CHECKPOINT_DECISION
        sig = B.signature(self.key, ext_domain, body)
        self.db.execute(
            'INSERT INTO witness_attestations VALUES (?,?,?,?,?,?,?,?,?)',
            (chain_id, asset_id, title_version, stage, od, tx_hash, block_hash, decision, json.dumps(sig, sort_keys=True)),
        )
        self.db.commit()
        return sig

    def attest_timeout_abort(
        self,
        order_digest_hex: str,
        settlement_chain_id: str,
        source_chain_id: str,
        asset_id: str,
        title_version: int,
        decision_deadline_a: int,
        chain_a_height_proof: dict,
        a_validators: list[dict],
        min_confirmations: int = 1,
    ) -> dict:
        """Monotonically lock the `'decision'` slot as `'timeout_abort'` after Chain A passes `decision_deadline_a`.

        Prevents solo-S seller ghosting from permanently freezing Buyer's escrow on Chain A while
        mathematically excluding any conflicting `committed` decision via the write-once primary key.
        """
        B.require(isinstance(chain_a_height_proof, dict) and {'body', 'signatures'}.issubset(set(chain_a_height_proof)),
                  'valid Chain A height proof required')
        hbody = chain_a_height_proof['body']
        B.require(hbody.get('schema') == HEIGHT_PROOF_SCHEMA, 'chain height proof schema v1 required')
        B.require(B.digest(hbody.get('chain_id')) == B.digest(source_chain_id), 'height proof source_chain_id mismatch')
        b_height = hbody.get('block_height')
        tip_height = hbody.get('tip_height')
        confirmations = hbody.get('confirmations')
        B.require(type(b_height) is int and b_height >= 1 and type(tip_height) is int and tip_height >= b_height,
                  'invalid Chain A height proof bounds')
        B.require(type(confirmations) is int and confirmations == tip_height - b_height + 1 and confirmations >= min_confirmations,
                  'insufficient Chain A height proof confirmations')
        B.quorum(a_validators, chain_a_height_proof['signatures'], DOMAIN_HEIGHT_PROOF, hbody)
        B.require(
            market_timeout_eligible(b_height, int(decision_deadline_a), True, False),
            f'cannot attest timeout_abort before decision_deadline_a ({b_height} < {decision_deadline_a})',
        )

        s_cid = B.digest(settlement_chain_id)
        aid = B.digest(asset_id)
        tv = int(title_version)
        od = B.digest(order_digest_hex)
        t_body = timeout_abort_body(od, s_cid, source_chain_id, aid, tv, int(decision_deadline_a))
        t_tx_tag = B.hashed('corium/timeout-abort-tx/v1', t_body)

        existing = self.db.execute(
            'SELECT order_digest, tx_hash, decision, signature_json FROM witness_attestations '
            'WHERE chain_id=? AND asset_id=? AND title_version=? AND stage=?',
            (s_cid, aid, tv, 'decision'),
        ).fetchone()
        if existing is not None:
            prev_od, prev_tx, prev_dec, prev_sig = existing
            if market_witness_slot_writable(False, prev_od == od, prev_tx == t_tx_tag, prev_dec == 'timeout_abort'):
                return json.loads(prev_sig)
            raise ValueError(
                f'equivocation conflict: witness already attested decision {prev_dec} for order {prev_od[:12]}..; '
                f'refusing timeout_abort for {od[:12]}..'
            )
        B.require(market_witness_slot_writable(True, False, False, False), 'witness slot guard failed')

        ext_domain = DOMAIN_WITNESS_TIMEOUT_ABORT if self.mode == 'independent_witnesses' else DOMAIN_CHECKPOINT_TIMEOUT_ABORT
        sig = B.signature(self.key, ext_domain, t_body)
        self.db.execute(
            'INSERT INTO witness_attestations VALUES (?,?,?,?,?,?,?,?,?)',
            (s_cid, aid, tv, 'decision', od, t_tx_tag, B.digest(hbody['block_hash']), 'timeout_abort', json.dumps(sig, sort_keys=True)),
        )
        self.db.commit()
        return sig

    def close(self) -> None:
        self.db.close()


def detect_solo_s_equivocation(proof_a: dict, proof_b: dict, s_validators: list[dict], stage: str = 'open') -> dict:
    """Deterministically prove that a solo-S operator signed two conflicting histories for the same asset version."""
    B.require(stage in ('open', 'decision'), 'stage must be open or decision')
    domain = DOMAIN_OPEN if stage == 'open' else DOMAIN_DECISION
    for p in (proof_a, proof_b):
        B.require(B.path_root(B.digest(p['body']['tx_hash']), p['tx_path']) == B.digest(p['body']['tx_root']),
                  'invalid Merkle inclusion in candidate proof')
        B.quorum(s_validators, p['signatures'], domain, p['body'])

    ba, bb = proof_a['body'], proof_b['body']
    B.require(ba['chain_id'] == bb['chain_id'], 'proofs are not from the same settlement chain S')
    B.require(ba['asset_id'] == bb['asset_id'] and ba['title_version'] == bb['title_version'],
              'proofs do not target the same (asset_id, title_version)')
    conflict = (ba['order_digest'] != bb['order_digest']) or (ba['tx_hash'] != bb['tx_hash']) or (ba.get('decision') != bb.get('decision'))
    B.require(conflict, 'proofs are identical; no equivocation detected')
    return {
        'schema': 'corium.equivocation-fraud-proof.v1',
        'equivocation_detected': True,
        'chain_id': ba['chain_id'],
        'asset_id': ba['asset_id'],
        'title_version': ba['title_version'],
        'stage': stage,
        'branch_a': {'order_digest': ba['order_digest'], 'tx_hash': ba['tx_hash'], 'block_hash': ba['block_hash']},
        'branch_b': {'order_digest': bb['order_digest'], 'tx_hash': bb['tx_hash'], 'block_hash': bb['block_hash']},
    }


def _verify_seller_ed25519(seller_owner: str, domain: str, body: dict, pub_hex: str, sig_hex: str) -> None:
    expected_owner = T.owner_id(pub_hex)
    B.require(expected_owner == seller_owner or pub_hex == seller_owner, 'seller key does not match title owner')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), (domain + '\n').encode('utf-8') + canonical(body)
        )
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise ValueError('invalid seller Ed25519 signature') from exc


def _verify_canonical_market_proof(
    db: sqlite3.Connection,
    remote_chain_id: str,
    expected_tx_types: tuple[str, ...],
    domain: str,
    proof: dict,
    min_confirmations: int = 1,
    finality_policy: dict | None = None,
    external_stage: str | None = None,
) -> dict:
    """Verify canonical tx Merkle inclusion, block finality anchor, >2/3 remote validator quorum,
    and (when `finality_policy` is set) >2/3 mutually-chosen external witness or checkpoint quorum."""
    B.require(isinstance(proof, dict) and {'body', 'tx_path', 'signatures'}.issubset(set(proof))
              and set(proof).issubset({'body', 'tx_path', 'signatures', 'external_attestations'}),
              'canonical proof requires body, tx_path, and signatures')
    body = proof['body']
    B.require(isinstance(body, dict) and body.get('schema') == PROOF_SCHEMA,
              'canonical proof schema v2 required')
    B.require(body.get('chain_id') == remote_chain_id, 'remote proof chain_id mismatch')
    B.require(body.get('tx_type') in expected_tx_types, f'unexpected remote tx_type: {body.get("tx_type")}')

    B.digest(body.get('block_hash'))
    B.digest(body.get('previous_hash'))
    tx_hash = B.digest(body.get('tx_hash'))
    tx_root = B.digest(body.get('tx_root'))
    B.require(B.path_root(tx_hash, proof['tx_path']) == tx_root,
              'remote transaction Merkle inclusion proof failed')

    b_height = body.get('block_height')
    tip_height = body.get('tip_height')
    confirmations = body.get('confirmations')
    B.require(type(b_height) is int and b_height >= 1, 'valid remote block_height required')
    B.require(type(tip_height) is int and tip_height >= b_height, 'remote tip_height must be >= block_height')
    B.require(type(confirmations) is int and confirmations == tip_height - b_height + 1 and confirmations >= min_confirmations,
              'remote block finality confirmations check failed')

    now = _latest_timestamp(db)
    c = B.client(db, remote_chain_id, now, active=True)
    B.require(b_height >= int(c['height']), 'remote block_height predates trusted client anchor')
    B.quorum(c['validators'], proof['signatures'], domain, body)

    if finality_policy is not None:
        B.require(external_stage in ('open', 'decision'), 'external_stage required when finality_policy is active')
        ext_sigs = proof.get('external_attestations')
        B.require(isinstance(ext_sigs, list) and len(ext_sigs) >= 1,
                  f'external finality quorum required by policy mode={finality_policy.get("mode")}')
        ext_domain, authorities = _external_domain_and_authorities(finality_policy, external_stage)
        _verify_witness_quorum(authorities, ext_sigs, ext_domain, body)

    return body


def apply_transaction(db: sqlite3.Connection, network: str, tx_type: str, tx_hash: str, sender_id: str, height: int, payload: dict) -> dict:
    ensure_tables(db)
    local_chain_id, _ = B.context(db, network)

    if tx_type == 'sovereign_order_open':
        order = payload['order']
        od = order_digest(order)
        B.require(order['settlement_chain_id'] == local_chain_id, 'order targets another settlement chain')
        B.require(order['deadline_height_s'] > height, 'deadline_height_s must exceed current height')
        current = T.head(db, order['asset_id'])
        B.require(current is not None, 'sovereign title not registered on settlement chain')
        state = current['state']
        B.require(state['owner'] == order['seller_owner'], 'seller does not own title on S')
        B.require(state['sequence'] == order['title_version'], 'stale title_version on S')
        _verify_seller_ed25519(
            order['seller_owner'], 'corium/sovereign-order-open/v1',
            {'order_digest': od, 'order': order},
            payload['seller_public_key'], payload['seller_signature'],
        )
        existing = db.execute(
            "SELECT order_digest FROM sovereign_market_orders WHERE asset_id=? AND title_version=? AND status='open'",
            (order['asset_id'], order['title_version']),
        ).fetchone()
        B.require(existing is None, 'exclusive lock conflict: active order already exists for title_version')
        db.execute(
            """INSERT INTO sovereign_market_orders
               (order_digest, asset_id, settlement_chain_id, title_version, seller_owner, buyer_owner,
                pay_token_id, deadline_height_s, status, order_json, open_height)
               VALUES (?,?,?,?,?,?,?,?,'open',?,?)""",
            (od, order['asset_id'], local_chain_id, order['title_version'], order['seller_owner'],
             order['buyer_owner'], order['pay_token_id'], order['deadline_height_s'],
             json.dumps(order, sort_keys=True), height),
        )
        return {'status': 'open', 'order_digest': od, 'height': height}

    if tx_type == 'sovereign_escrow_fund':
        order = payload['order']
        od = order_digest(order)
        B.require(order['source_chain_id'] == local_chain_id, 'escrow targets another source chain')
        fp = order.get('finality_policy')
        open_body = _verify_canonical_market_proof(
            db, order['settlement_chain_id'], ('sovereign_order_open',), DOMAIN_OPEN, payload['open_proof'],
            finality_policy=fp, external_stage='open' if fp is not None else None,
        )
        B.require(open_body.get('order_digest') == od and open_body.get('title_version') == order['title_version'],
                  'open proof order_digest/title_version mismatch')
        if 'asset_id' in open_body:
            B.require(open_body['asset_id'] == order['asset_id'], 'open proof asset_id mismatch')
        B.require(db.execute('SELECT 1 FROM sovereign_escrow_locks WHERE order_digest=?', (od,)).fetchone() is None,
                  'order already escrowed on A')
        pay_kind = order.get('pay_asset_kind', 'zkn')
        pay_tok = order['pay_token_id']
        B.require(not B.availability(db, pay_kind, pay_tok)['bridge_locked'], f'payment {pay_kind} asset is bridge-locked or sealed')
        cur_owner, cur_nonce, _ = B.native_right(db, network, pay_kind, pay_tok)
        B.require(cur_owner == order['buyer_account_a'] and sender_id == order['buyer_account_a'],
                  f'sender does not own payment {pay_kind} asset on Chain A')
        deadline_a = order.get('decision_deadline_a')
        if deadline_a is not None:
            B.require(type(deadline_a) is int and deadline_a > height, 'decision_deadline_a must exceed fund height on Chain A')
        escrow_acct = escrow_account_for(od)
        bond_tok = order.get('seller_bond_token_id')
        bond_kind = order.get('seller_bond_asset_kind', 'zkn') if bond_tok is not None else None
        bond_acct = order.get('seller_bond_account_a') if bond_tok is not None else None
        if bond_tok is not None:
            B.require(not (bond_kind == pay_kind and bond_tok == pay_tok), 'seller bond asset must be distinct from buyer payment asset')
            _verify_seller_bond_consent(order, od, payload.get('seller_bond_consent'))
            B.require(not B.availability(db, bond_kind, bond_tok)['bridge_locked'], f'seller bond {bond_kind} asset is bridge-locked or sealed')
            bond_owner, bond_nonce, _ = B.native_right(db, network, bond_kind, bond_tok)
            B.require(bond_owner == bond_acct, f'seller_bond_account_a does not own bond {bond_kind} asset on Chain A')
            B.native_owner(db, bond_kind, bond_tok, escrow_acct, int(bond_nonce) + 1)

        B.native_owner(db, pay_kind, pay_tok, escrow_acct, int(cur_nonce) + 1)
        fp_json = json.dumps(fp, sort_keys=True) if fp is not None else None
        db.execute(
            """INSERT INTO sovereign_escrow_locks
               (order_digest, settlement_chain_id, pay_asset_kind, pay_token_id, escrow_account, buyer_account_a,
                seller_payout_account_a, buyer_refund_account_a, fund_height, status, finality_policy_json,
                decision_deadline_a, asset_id, title_version, seller_bond_kind, seller_bond_token_id, seller_bond_account_a)
               VALUES (?,?,?,?,?,?,?,?,?,'funded',?,?,?,?,?,?,?)""",
            (od, order['settlement_chain_id'], pay_kind, pay_tok, escrow_acct, order['buyer_account_a'],
             order['seller_payout_account_a'], order['buyer_refund_account_a'], height, fp_json,
             deadline_a, order['asset_id'], int(order['title_version']), bond_kind, bond_tok, bond_acct),
        )
        res = {'status': 'funded', 'order_digest': od, 'pay_token_id': pay_tok, 'escrow_account': escrow_acct}
        if bond_tok is not None:
            res['seller_bond_token_id'] = bond_tok
        return res

    if tx_type == 'sovereign_order_commit':
        od = payload['order_digest']
        row = db.execute(
            'SELECT order_json, status, deadline_height_s FROM sovereign_market_orders WHERE order_digest=?', (od,)
        ).fetchone()
        B.require(row is not None, 'order not found on S')
        order = json.loads(row[0])
        if row[1] == 'committed':
            return {'status': 'committed', 'order_digest': od, 'idempotent': True}
        B.require(row[1] == 'open', f'order already finalized as {row[1]}')
        B.require(height < int(row[2]), 'cannot commit at or after deadline_height_s')
        fund_body = _verify_canonical_market_proof(
            db, order['source_chain_id'], ('sovereign_escrow_fund',), DOMAIN_FUND, payload['fund_proof']
        )
        B.require(
            fund_body.get('order_digest') == od
            and fund_body.get('pay_asset_kind', 'zkn') == order.get('pay_asset_kind', 'zkn')
            and fund_body.get('pay_token_id') == order['pay_token_id']
            and fund_body.get('escrow_account') == escrow_account_for(od)
            and fund_body.get('buyer_account_a') == order['buyer_account_a'],
            'deposit proof does not match order escrow terms',
        )
        current = T.head(db, order['asset_id'])
        B.require(current is not None and current['state']['sequence'] == order['title_version'],
                  'title head changed unexpectedly')
        updated = T.moved(
            current['state'],
            order['buyer_owner'],
            current['state']['location'],
            current['state_id'],
            current['state']['sequence'] + 1,
        )
        T.replace_head(db, current, updated, tx_hash, height)
        db.execute(
            "UPDATE sovereign_market_orders SET status='committed', decision_height=? WHERE order_digest=? AND status='open'",
            (height, od),
        )
        return {'status': 'committed', 'order_digest': od, 'new_owner': order['buyer_owner'], 'new_sequence': updated['sequence']}

    if tx_type == 'sovereign_order_cancel':
        od = payload['order_digest']
        row = db.execute(
            'SELECT status, deadline_height_s FROM sovereign_market_orders WHERE order_digest=?', (od,)
        ).fetchone()
        B.require(row is not None, 'order not found on S')
        if row[0] == 'aborted':
            return {'status': 'aborted', 'order_digest': od, 'idempotent': True}
        B.require(row[0] == 'open', f'order already finalized as {row[0]}')
        B.require(height >= int(row[1]), 'cannot cancel before deadline_height_s')
        db.execute(
            "UPDATE sovereign_market_orders SET status='aborted', decision_height=? WHERE order_digest=? AND status='open'",
            (height, od),
        )
        return {'status': 'aborted', 'order_digest': od}

    if tx_type == 'sovereign_escrow_settle':
        dec_proof = payload['decision_proof']
        B.require(isinstance(dec_proof, dict) and isinstance(dec_proof.get('body'), dict), 'decision_proof body required')
        dec_body_raw = dec_proof['body']
        od = dec_body_raw.get('order_digest')
        decision = dec_body_raw.get('decision')
        B.require(decision in ('committed', 'aborted', 'timeout_abort'), 'decision must be committed, aborted, or timeout_abort')
        row = db.execute(
            """SELECT settlement_chain_id, pay_asset_kind, pay_token_id, escrow_account, seller_payout_account_a,
                      buyer_refund_account_a, status, settled_decision, settled_to, finality_policy_json,
                      decision_deadline_a, asset_id, title_version,
                      seller_bond_kind, seller_bond_token_id, seller_bond_account_a, bond_settled_to
               FROM sovereign_escrow_locks WHERE order_digest=?""",
            (od,),
        ).fetchone()
        B.require(row is not None, 'no escrow found on Chain A for order')
        (
            s_chain_id, pay_kind, pay_tok, escrow_acct, seller_a, buyer_a, status, prev_dec, prev_to,
            fp_json, deadline_a, lock_asset_id, lock_title_ver,
            bond_kind, bond_tok, bond_acct, prev_bond_to,
        ) = row
        fp = json.loads(fp_json) if fp_json else None

        if decision == 'timeout_abort':
            B.require(dec_body_raw.get('schema') == TIMEOUT_ABORT_SCHEMA, 'timeout_abort proof schema v1 required')
            B.require(deadline_a is not None and fp is not None, 'order does not enable witness timeout_abort')
            already_settled = status in ('paid_out', 'refunded')
            if not already_settled:
                B.require(
                    market_timeout_eligible(height, int(deadline_a), fp is not None, already_settled),
                    f'cannot settle timeout_abort before decision_deadline_a ({height} < {deadline_a})',
                )
            B.require(
                dec_body_raw.get('settlement_chain_id') == s_chain_id
                and dec_body_raw.get('source_chain_id') == local_chain_id
                and dec_body_raw.get('asset_id') == lock_asset_id
                and int(dec_body_raw.get('title_version', -1)) == int(lock_title_ver)
                and int(dec_body_raw.get('decision_deadline_a', -1)) == int(deadline_a),
                'timeout_abort proof does not match locked escrow terms',
            )
            ext_sigs = dec_proof.get('external_attestations')
            B.require(isinstance(ext_sigs, list) and len(ext_sigs) >= 1, 'external witness quorum required for timeout_abort')
            ext_domain, authorities = _external_domain_and_authorities(fp, 'timeout_abort')
            _verify_witness_quorum(authorities, ext_sigs, ext_domain, dec_body_raw)
        else:
            expected_tx = ('sovereign_order_commit',) if decision == 'committed' else ('sovereign_order_cancel',)
            _verify_canonical_market_proof(
                db, s_chain_id, expected_tx, DOMAIN_DECISION, dec_proof,
                finality_policy=fp, external_stage='decision' if fp is not None else None,
            )

        if status in ('paid_out', 'refunded'):
            res = {'status': status, 'order_digest': od, 'recipient': prev_to, 'already_settled': True}
            if prev_bond_to is not None:
                res['bond_recipient'] = prev_bond_to
            return res

        B.require(market_settle_allowed(status == 'funded', decision), 'settlement state guard rejected')
        cur_owner, cur_nonce, _ = B.native_right(db, network, pay_kind, pay_tok)
        B.require(cur_owner == escrow_acct, f'payment {pay_kind} asset not held by escrow account')
        recipient = seller_a if decision == 'committed' else buyer_a
        new_status = 'paid_out' if decision == 'committed' else 'refunded'
        B.native_owner(db, pay_kind, pay_tok, recipient, int(cur_nonce) + 1)

        bond_recipient = None
        if bond_tok is not None:
            b_owner, b_nonce, _ = B.native_right(db, network, bond_kind, bond_tok)
            B.require(b_owner == escrow_acct, f'seller bond {bond_kind} asset not held by escrow account')
            slashed = market_bond_slashed(decision, True)
            bond_recipient = buyer_a if slashed else bond_acct
            B.native_owner(db, bond_kind, bond_tok, bond_recipient, int(b_nonce) + 1)

        db.execute(
            """UPDATE sovereign_escrow_locks
               SET status=?, settled_decision=?, settled_to=?, settled_height=?, bond_settled_to=?
               WHERE order_digest=? AND status='funded'""",
            (new_status, decision, recipient, height, bond_recipient, od),
        )
        res = {
            'status': new_status, 'order_digest': od, 'recipient': recipient,
            'pay_token_id': pay_tok, 'decision': decision, 'already_settled': False,
        }
        if bond_tok is not None:
            res['seller_bond_token_id'] = bond_tok
            res['bond_recipient'] = bond_recipient
            res['bond_slashed'] = market_bond_slashed(decision, True)
        return res

    raise ValueError(f'unsupported sovereign market tx_type: {tx_type}')


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == 'proof':
        parser = argparse.ArgumentParser(description='Build canonical Merkle-proven sovereign market proof (v1.3.5)')
        parser.add_argument('--db', required=True)
        parser.add_argument('--network', required=True)
        parser.add_argument('--kind', required=True, choices=('open', 'fund', 'decision'))
        parser.add_argument('--order-digest', required=True)
        parser.add_argument('--key', action='append', required=True)
        parser.add_argument('--min-confirmations', type=int, default=1)
        args = parser.parse_args(argv[1:])
        keys = [serialization.load_pem_private_key(Path(kp).read_bytes(), password=None) for kp in args.key]
        with sqlite3.connect(args.db, timeout=15) as db:
            proof = build_market_proof(db, args.network, args.kind, args.order_digest, keys, args.min_confirmations)
        print(json.dumps(proof, sort_keys=True))
        return 0

    parser = argparse.ArgumentParser(description='Native Corium Sovereign Market Tx Executor (v1.3.5)')
    parser.add_argument('--db', required=True)
    parser.add_argument('--network', required=True)
    parser.add_argument('--tx-type', required=True)
    parser.add_argument('--tx-hash', required=True)
    parser.add_argument('--sender', required=True)
    parser.add_argument('--height', type=int, required=True)
    parser.add_argument('--payload', required=True)
    args = parser.parse_args(argv)
    payload = json.loads(args.payload)
    with sqlite3.connect(args.db, timeout=15) as db:
        res = apply_transaction(db, args.network, args.tx_type, args.tx_hash, args.sender, args.height, payload)
    print(json.dumps(res, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
